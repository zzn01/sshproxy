package main

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// shareTarget is a server the Share form offers.
type shareTarget struct {
	Name   string `json:"name"`
	Reason string `json:"reason,omitempty"` // empty: can be shared
}

// shareInfo is one recipient and the servers that let them in.
type shareInfo struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"`
}

type sharesState struct {
	Targets   []shareTarget `json:"targets"`
	Shares    []shareInfo   `json:"shares"`
	Unchecked []string      `json:"unchecked"` // shareable but not connected
}

// shareServer is a connected server whose authorized_keys can be changed.
type shareServer struct {
	name    string
	m       *sshManager
	c       *ssh.Client
	account string // the account recipients log in to; "" for the login's own
}

var openSSHVersion = regexp.MustCompile(`^SSH-2\.0-OpenSSH_(\d+)\.(\d+)`)

// openSSHVersionOK reports whether the server understands "restrict"
// (OpenSSH 7.2 or newer).
func openSSHVersionOK(version string) bool {
	m := openSSHVersion.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 7 || major == 7 && minor >= 2
}

// shareView looks at the running setup: every server with why it can't be
// shared, and the connected ones that can.
func (e *engine) shareView() (sharesState, []shareServer) {
	e.mu.Lock()
	a := e.app
	e.mu.Unlock()
	st := sharesState{Targets: []shareTarget{}, Shares: []shareInfo{}, Unchecked: []string{}}
	if a == nil {
		return st, nil
	}
	var ready []shareServer
	for _, name := range slices.Sorted(maps.Keys(a.managers)) {
		m := a.managers[name]
		c := m.client()
		jump := m.dest.Jump != nil || m.dest.ProxyCommand != ""
		reason := ""
		switch {
		case c == nil:
			reason = "not connected"
			if !jump && !m.dest.Shared {
				st.Unchecked = append(st.Unchecked, name)
			}
		case jump:
			reason = "goes through a jump host"
		case !openSSHVersionOK(string(c.ServerVersion())):
			reason = "needs OpenSSH 7.2 or newer"
		case m.dest.Shared:
			reason = "set up from a share code"
		default:
			s := shareServer{name: name, m: m, c: c}
			if m.dest.User == "root" {
				s.account = shareAccount
			}
			ready = append(ready, s)
		}
		st.Targets = append(st.Targets, shareTarget{Name: name, Reason: reason})
	}
	return st, ready
}

// shares lists the servers and the shares found on the connected ones.
func (e *engine) shares() (sharesState, error) {
	st, ready := e.shareView()
	servers := map[string][]string{}
	for _, s := range ready {
		content, err := readAuthorizedKeys(s.c, s.account)
		if err != nil {
			return sharesState{}, fmt.Errorf("%s: %w", s.name, err)
		}
		for _, n := range listShares(content) {
			servers[n] = append(servers[n], s.name)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(servers)) {
		st.Shares = append(st.Shares, shareInfo{Name: n, Servers: servers[n]})
	}
	return st, nil
}

// createShare grants name on servers and returns the code and the servers
// that couldn't be checked. again allows an existing name: its line is
// replaced where present and removed from servers not in the list.
func (e *engine) createShare(name string, servers []string, again bool) (string, []string, error) {
	if err := validShareName(name); err != nil {
		return "", nil, err
	}
	if len(servers) == 0 {
		return "", nil, errors.New("choose at least one server")
	}
	e.shareMu.Lock()
	defer e.shareMu.Unlock()
	st, ready := e.shareView()
	for _, s := range servers {
		i := slices.IndexFunc(st.Targets, func(t shareTarget) bool { return t.Name == s })
		if i < 0 {
			return "", nil, fmt.Errorf("no server named %q", s)
		}
		if r := st.Targets[i].Reason; r != "" {
			return "", nil, fmt.Errorf("%s can't be shared: %s", s, r)
		}
	}

	old := make([]string, len(ready))
	for i, s := range ready {
		content, err := readAuthorizedKeys(s.c, s.account)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %w", s.name, err)
		}
		if !again && slices.Contains(listShares(content), name) {
			return "", nil, fmt.Errorf("%q is already shared", name)
		}
		old[i] = content
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", nil, err
	}
	code := &shareCode{Name: name, Key: priv.Seed()}
	for _, s := range ready {
		if slices.Contains(servers, s.name) {
			d := s.m.dest
			hostKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.m.hostKey())))
			user := cmp.Or(s.account, d.User)
			code.Servers = append(code.Servers, sharedServer{Name: s.name, User: user, Host: d.Host, Port: d.Port, HostKey: hostKey})
		}
	}
	text, err := code.encode()
	if err != nil {
		return "", nil, err
	}

	line := shareLine(sshPub, name)
	var written []int
	for i, s := range ready {
		content := withoutShare(old[i], name)
		if slices.Contains(servers, s.name) {
			content = withShare(content, line)
		}
		if content == old[i] {
			continue
		}
		if err := writeAuthorizedKeys(s.c, s.account, content); err != nil {
			// The failed write may have landed before the session broke:
			// restore that server too.
			for _, j := range append(written, i) {
				if err := writeAuthorizedKeys(ready[j].c, ready[j].account, old[j]); err != nil {
					e.logs.logf("%s: couldn't undo sharing with %s: %v", ready[j].name, name, err)
				}
			}
			return "", nil, fmt.Errorf("%s: %w", s.name, err)
		}
		written = append(written, i)
	}
	e.logs.logf("Shared with %s", name)
	return text, st.Unchecked, nil
}

// revokeShare removes name from every connected server that has it and
// returns the servers that couldn't be checked.
func (e *engine) revokeShare(name string) (unchecked []string, err error) {
	e.shareMu.Lock()
	defer e.shareMu.Unlock()
	st, ready := e.shareView()
	for _, s := range ready {
		content, err := readAuthorizedKeys(s.c, s.account)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		if !slices.Contains(listShares(content), name) {
			continue
		}
		if err := writeAuthorizedKeys(s.c, s.account, withoutShare(content, name)); err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
	}
	e.logs.logf("Revoked %s", name)
	return st.Unchecked, nil
}

// sharePreview is what the import dialog shows before asking.
type sharePreview struct {
	Servers  []string `json:"servers"`
	Replaces bool     `json:"replaces"` // current config has servers
}

func (e *engine) previewShare(code string) (sharePreview, error) {
	c, err := decodeShareCode(code)
	if err != nil {
		return sharePreview{}, err
	}
	var p sharePreview
	for _, sv := range c.Servers {
		p.Servers = append(p.Servers, sv.Name)
	}
	// The file, not the running setup: that is still empty while starting.
	cfg, err := e.load()
	if err != nil {
		return sharePreview{}, err
	}
	p.Replaces = len(cfg.Proxies) > 0
	return p, nil
}

// importShare replaces the servers with those of a share code and drops the
// chains and rules, so everything goes through the fastest server. Host
// keys are checked first so a conflict changes nothing.
func (e *engine) importShare(code string) error {
	c, err := decodeShareCode(code)
	if err != nil {
		return err
	}
	hostKeys := make([]ssh.PublicKey, len(c.Servers))
	for i, sv := range c.Servers {
		hostKeys[i], _, _, _, _ = ssh.ParseAuthorizedKey([]byte(sv.HostKey)) // checked by decodeShareCode
		if _, err := e.auth.hostKeyKnown(net.JoinHostPort(sv.Host, sv.Port), hostKeys[i]); err != nil {
			return fmt.Errorf("%s: %w", sv.Name, err)
		}
	}

	keyPath := filepath.Join(filepath.Dir(e.path), "keys", "share")
	if err := writeShareKey(keyPath, c.Key); err != nil {
		return fmt.Errorf("save the share key: %w", err)
	}
	for i, sv := range c.Servers {
		if err := e.auth.trustHostKey(net.JoinHostPort(sv.Host, sv.Port), hostKeys[i]); err != nil {
			return fmt.Errorf("%s: %w", sv.Name, err)
		}
	}

	err = e.modify(func(cfg *appConfig) error {
		cfg.Proxies = map[string]proxySource{}
		for _, sv := range c.Servers {
			cfg.Proxies[sv.Name] = proxySource{
				SSH:      sv.User + "@" + net.JoinHostPort(sv.Host, sv.Port),
				Identity: keyPath,
				Shared:   true,
			}
		}
		cfg.Groups = map[string]groupSpec{}
		cfg.Rules = nil
		cfg.Pins = nil
		return nil
	})
	if err != nil {
		return err
	}
	e.logs.logf("Set up from the share code for %s", c.Name)
	return nil
}

// writeShareKey saves an ed25519 seed as an OpenSSH private key, replacing
// any old one.
func writeShareKey(path string, seed []byte) error {
	block, err := ssh.MarshalPrivateKey(ed25519.NewKeyFromSeed(seed), "")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
