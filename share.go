package main

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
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

// createShare grants name on servers and returns the code. again allows an
// existing name: its line is replaced where present and removed from
// servers not in the list.
func (e *engine) createShare(name string, servers []string, again bool) (string, error) {
	if err := validShareName(name); err != nil {
		return "", err
	}
	if len(servers) == 0 {
		return "", errors.New("choose at least one server")
	}
	e.shareMu.Lock()
	defer e.shareMu.Unlock()
	st, ready := e.shareView()
	for _, s := range servers {
		i := slices.IndexFunc(st.Targets, func(t shareTarget) bool { return t.Name == s })
		if i < 0 {
			return "", fmt.Errorf("no server named %q", s)
		}
		if r := st.Targets[i].Reason; r != "" {
			return "", fmt.Errorf("%s can't be shared: %s", s, r)
		}
	}

	old := make([]string, len(ready))
	for i, s := range ready {
		content, err := readAuthorizedKeys(s.c, s.account)
		if err != nil {
			return "", fmt.Errorf("%s: %w", s.name, err)
		}
		if !again && slices.Contains(listShares(content), name) {
			return "", fmt.Errorf("%q is already shared", name)
		}
		old[i] = content
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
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
		return "", err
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
			return "", fmt.Errorf("%s: %w", s.name, err)
		}
		written = append(written, i)
	}
	e.logs.logf("Shared with %s", name)
	return text, nil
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
