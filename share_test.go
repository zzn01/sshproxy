package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func (s *testServer) keys() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authKeys
}

// shareLines returns the lines of s's authorized_keys that are for name.
func shareLines(s *testServer, name string) []string {
	var lines []string
	for l := range strings.SplitSeq(s.keys(), "\n") {
		if shareName(l) == name {
			lines = append(lines, l)
		}
	}
	return lines
}

func twoServers(t *testing.T) (*engine, *testServer, *testServer) {
	t.Helper()
	e, _ := testEngine(t, (&scriptedPrompt{}).prompt, "http://127.0.0.1:1")
	a := addServer(t, e, "a")
	b := addServer(t, e, "b")
	a.setKeys("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop\n")
	return e, a, b
}

func TestOpenSSHVersionOK(t *testing.T) {
	for v, want := range map[string]bool{
		"SSH-2.0-OpenSSH_9.6":             true,
		"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4":  true,
		"SSH-2.0-OpenSSH_10.0":            true,
		"SSH-2.0-OpenSSH_7.1":             false,
		"SSH-2.0-OpenSSH_6.9":             false,
		"SSH-2.0-dropbear_2022.83":        false,
		"SSH-2.0-OpenSSH_for_Windows_9.5": false,
		"SSH-2.0-Go":                      false,
	} {
		if got := openSSHVersionOK(v); got != want {
			t.Errorf("openSSHVersionOK(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestShareTargets(t *testing.T) {
	e, _ := testEngine(t, (&scriptedPrompt{}).prompt, "http://127.0.0.1:1")
	addServer(t, e, "a")
	down := addServer(t, e, "down")
	old := addServer(t, e, "old")

	// A server behind a jump host (another test server).
	jump, behind := newTestServer(t), newTestServer(t)
	host, port, _ := net.SplitHostPort(behind.addr())
	form := sshForm{Host: host, Port: port, User: "tester", Password: "secret", Identity: "/nonexistent", Jump: "tester@" + jump.addr(), Name: "j"}
	if _, err := e.addSSH(form); err != nil {
		t.Fatal(err)
	}

	// A server set up from a share code.
	shared := newTestServer(t)
	keyPath, pub := shareKeyFile(t)
	shared.setKeys(shareLine(pub, "Me") + "\n")
	if err := e.modify(func(cfg *appConfig) error {
		cfg.Proxies["s"] = proxySource{SSH: "tester@" + shared.addr(), Identity: keyPath, Shared: true}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	old.mu.Lock()
	old.version = "SSH-2.0-dropbear_2022.83"
	old.mu.Unlock()
	old.dropAll()
	eventually(t, "reconnect to old", func() bool {
		c := e.app.managers["old"].client()
		return c != nil && strings.Contains(string(c.ServerVersion()), "dropbear")
	})
	down.ln.Close()
	down.dropAll()
	eventually(t, "down disconnected", func() bool { return e.app.managers["down"].client() == nil })

	st, err := e.shares()
	if err != nil {
		t.Fatal(err)
	}
	want := []shareTarget{
		{Name: "a"},
		{Name: "down", Reason: "not connected"},
		{Name: "j", Reason: "goes through a jump host"},
		{Name: "old", Reason: "needs OpenSSH 7.2 or newer"},
		{Name: "s", Reason: "set up from a share code"},
	}
	if !slices.Equal(st.Targets, want) {
		t.Fatalf("targets = %+v", st.Targets)
	}
	if !slices.Equal(st.Unchecked, []string{"down"}) || len(st.Shares) != 0 {
		t.Fatalf("state = %+v", st)
	}
}

func TestCreateShare(t *testing.T) {
	e, a, b := twoServers(t)
	before := a.keys()
	codeText, unchecked, err := e.createShare("Mom", []string{"a", "b"}, false)
	if err != nil || len(unchecked) != 0 {
		t.Fatal(unchecked, err)
	}
	code, err := decodeShareCode(codeText)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(code.Key))
	if err != nil {
		t.Fatal(err)
	}
	line := shareLine(signer.PublicKey(), "Mom")
	for _, s := range []*testServer{a, b} {
		if got := shareLines(s, "Mom"); !slices.Equal(got, []string{line}) {
			t.Fatalf("lines = %q, want %q", got, line)
		}
	}
	if !strings.HasPrefix(a.keys(), before) {
		t.Fatalf("other keys changed:\n%s", a.keys())
	}
	if code.Name != "Mom" || len(code.Servers) != 2 {
		t.Fatalf("code = %+v", code)
	}
	for i, s := range []*testServer{a, b} {
		sv := code.Servers[i]
		host, port, _ := net.SplitHostPort(s.addr())
		wantKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.hostKey.PublicKey())))
		if sv.Name != []string{"a", "b"}[i] || sv.User != "tester" || sv.Host != host || sv.Port != port || sv.HostKey != wantKey {
			t.Fatalf("server %d = %+v", i, sv)
		}

		hk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(sv.HostKey))
		c, err := ssh.Dial("tcp", s.addr(), &ssh.ClientConfig{
			User:            sv.User,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.FixedHostKey(hk),
		})
		if err != nil {
			t.Fatal(err)
		}
		sess, _ := c.NewSession()
		out, _ := sess.Output("cat ~/.ssh/authorized_keys")
		c.Close()
		if string(out) != "This key only works with sshproxy\n" {
			t.Fatalf("command output %q", out)
		}
	}
	if !slices.ContainsFunc(e.logs.recent(), func(l string) bool { return strings.HasSuffix(l, "Shared with Mom") }) {
		t.Fatalf("logs %q", e.logs.recent())
	}
}

func TestCreateShareRejectsBadInput(t *testing.T) {
	e, _, _ := twoServers(t)
	for _, c := range []struct {
		name    string
		servers []string
	}{
		{"has space", []string{"a"}},
		{"Mom", nil},
		{"Mom", []string{"nosuch"}},
	} {
		if _, _, err := e.createShare(c.name, c.servers, false); err == nil {
			t.Errorf("createShare(%q, %v) accepted", c.name, c.servers)
		}
	}
}

func TestCreateShareDuplicateAndAgain(t *testing.T) {
	e, a, b := twoServers(t)
	if _, _, err := e.createShare("Mom", []string{"a", "b"}, false); err != nil {
		t.Fatal(err)
	}
	keysA, keysB := a.keys(), b.keys()
	if _, _, err := e.createShare("Mom", []string{"a"}, false); err == nil || err.Error() != `"Mom" is already shared` {
		t.Fatalf("got %v", err)
	}
	if a.keys() != keysA || b.keys() != keysB {
		t.Fatal("a failed share changed the servers")
	}

	// b is down: sharing again can't take Mom off it, and says so.
	b.ln.Close()
	b.dropAll()
	eventually(t, "b disconnected", func() bool { return e.app.managers["b"].client() == nil })
	oldLine := shareLines(a, "Mom")[0]
	if _, unchecked, err := e.createShare("Mom", []string{"a"}, true); err != nil || !slices.Equal(unchecked, []string{"b"}) {
		t.Fatal(unchecked, err)
	}
	got := shareLines(a, "Mom")
	if len(got) != 1 || got[0] == oldLine || strings.Contains(a.keys(), oldLine) {
		t.Fatalf("server a lines %q", got)
	}
	if got := shareLines(b, "Mom"); len(got) != 1 {
		t.Fatalf("server b lines %q", got)
	}
}

func TestCreateShareRollsBack(t *testing.T) {
	e, a, b := twoServers(t)
	before := a.keys()
	b.failWrite.Store(true)
	if _, _, err := e.createShare("Mom", []string{"a", "b"}, false); err == nil || !strings.Contains(err.Error(), "b") {
		t.Fatalf("got %v", err)
	}
	if a.keys() != before {
		t.Fatalf("server a not rolled back:\n%s", a.keys())
	}
}

func TestCreateShareRestoresTheFailedServer(t *testing.T) {
	e, a, b := twoServers(t)
	beforeA, beforeB := a.keys(), b.keys()
	b.lostOK.Store(true) // the write lands but its success is never seen
	if _, _, err := e.createShare("Mom", []string{"a", "b"}, false); err == nil {
		t.Fatal("want an error")
	}
	if a.keys() != beforeA || b.keys() != beforeB {
		t.Fatalf("not restored:\na %q\nb %q", a.keys(), b.keys())
	}
}

func TestRevokeShare(t *testing.T) {
	e, a, b := twoServers(t)
	before := a.keys()
	if _, _, err := e.createShare("妈妈", []string{"a", "b"}, false); err != nil {
		t.Fatal(err)
	}
	st, err := e.shares()
	if err != nil {
		t.Fatal(err)
	}
	if want := []shareInfo{{Name: "妈妈", Servers: []string{"a", "b"}}}; fmt.Sprint(st.Shares) != fmt.Sprint(want) {
		t.Fatalf("shares = %+v", st.Shares)
	}
	unchecked, err := e.revokeShare("妈妈")
	if err != nil {
		t.Fatal(err)
	}
	if len(unchecked) != 0 || a.keys() != before || b.keys() != "" {
		t.Fatalf("unchecked %v, a %q, b %q", unchecked, a.keys(), b.keys())
	}
	if st, _ := e.shares(); len(st.Shares) != 0 {
		t.Fatalf("shares = %+v", st.Shares)
	}
	if !slices.ContainsFunc(e.logs.recent(), func(l string) bool { return strings.HasSuffix(l, "Revoked 妈妈") }) {
		t.Fatalf("logs %q", e.logs.recent())
	}
}

func TestShareFromRoot(t *testing.T) {
	e, _ := testEngine(t, (&scriptedPrompt{}).prompt, "http://127.0.0.1:1")
	srv := newTestServer(t)
	host, port, _ := net.SplitHostPort(srv.addr())
	if _, err := e.addSSH(sshForm{Host: host, Port: port, User: "root", Password: "secret", Identity: "/nonexistent", Name: "r"}); err != nil {
		t.Fatal(err)
	}
	const rootKeys = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop\n"
	srv.setKeys(rootKeys)

	code, _, err := e.createShare("Mom", []string{"r"}, false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeShareCode(code)
	if err != nil || c.Servers[0].User != shareAccount {
		t.Fatalf("code %+v, %v", c, err)
	}
	srv.mu.Lock()
	acct := srv.acctKeys
	srv.mu.Unlock()
	if srv.keys() != rootKeys || listShares(acct)[0] != "Mom" {
		t.Fatalf("root %q, account %q", srv.keys(), acct)
	}
	if st, err := e.shares(); err != nil || len(st.Shares) != 1 || st.Shares[0].Name != "Mom" {
		t.Fatalf("shares %+v, %v", st.Shares, err)
	}

	// The recipient logs in to the account.
	r, _ := recipient(t)
	if err := r.importShare(code); err != nil {
		t.Fatal(err)
	}
	if r.app.managers["r"].client() == nil {
		t.Fatal("recipient not connected")
	}

	if _, err := e.revokeShare("Mom"); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	acct = srv.acctKeys
	srv.mu.Unlock()
	if acct != "" || srv.keys() != rootKeys {
		t.Fatalf("after revoke: root %q, account %q", srv.keys(), acct)
	}
}

func TestSharePanelRoutes(t *testing.T) {
	e, _, _ := twoServers(t)
	p := newPanel(e, "127.0.0.1:7890", &uiPrompter{})
	w := panelRequest(t, p, "POST", "/api/shares", p.token, map[string]any{"name": "Mom", "servers": []string{"a", "b"}})
	var created struct {
		Code      string
		Unchecked []string
	}
	json.NewDecoder(w.Body).Decode(&created)
	if w.Code != 200 || !strings.HasPrefix(created.Code, shareCodePrefix) || created.Unchecked == nil {
		t.Fatalf("create: %d %+v", w.Code, created)
	}
	w = panelRequest(t, p, "GET", "/api/shares", p.token, nil)
	var st sharesState
	json.NewDecoder(w.Body).Decode(&st)
	if len(st.Shares) != 1 || st.Shares[0].Name != "Mom" || len(st.Targets) != 2 {
		t.Fatalf("shares: %d %s", w.Code, w.Body)
	}
	w = panelRequest(t, p, "DELETE", "/api/shares/Mom", p.token, nil)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"unchecked":[]}` {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
}

// recipient is an engine on a fresh machine whose logins must never ask.
func recipient(t *testing.T) (*engine, string) {
	t.Helper()
	return testEngine(t, func(q string, _ bool) (string, error) {
		t.Errorf("recipient was asked %q", q)
		return "", errNoTerminal
	}, "http://127.0.0.1:1")
}

func TestImportShare(t *testing.T) {
	o := origin(t, false)
	sharer, a, b := twoServers(t)
	if err := sharer.putGroup("main", policyFallback, []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if err := sharer.setRouting(nil, "main"); err != nil {
		t.Fatal(err)
	}
	code, _, err := sharer.createShare("Mom", []string{"a", "b"}, false)
	if err != nil {
		t.Fatal(err)
	}

	e, proxy := recipient(t)
	if err := e.importShare(code); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if e.app.managers[name].client() == nil {
			t.Fatalf("%s not connected", name)
		}
	}
	cfg, err := loadAppConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(filepath.Dir(e.path), "keys", "share")
	for name, s := range map[string]*testServer{"a": a, "b": b} {
		if p := cfg.Proxies[name]; p != (proxySource{SSH: "tester@" + s.addr(), Identity: keyPath, Shared: true, line: p.line}) {
			t.Fatalf("proxy %s = %+v", name, p)
		}
	}
	// The sharer's chains and rules stay behind.
	if len(cfg.Groups) != 0 || len(cfg.Rules) != 0 {
		t.Fatalf("groups %+v rules %+v", cfg.Groups, cfg.Rules)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(keyPath)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("key dir: %v %v", fi, err)
	}
	known, _ := os.ReadFile(e.auth.knownHosts)
	for _, s := range []*testServer{a, b} {
		line := knownhosts.Line([]string{knownhosts.Normalize(s.addr())}, s.hostKey.PublicKey())
		if !strings.Contains(string(known), line+"\n") {
			t.Fatalf("known_hosts lacks %q:\n%s", line, known)
		}
	}
	if got := get(t, proxyClient("http://"+proxy, nil), o.URL+"/shared"); got != "hello /shared" {
		t.Fatalf("got %q", got)
	}
}

func TestImportShareHostKeyConflict(t *testing.T) {
	sharer, a, _ := twoServers(t)
	code, _, err := sharer.createShare("Mom", []string{"a", "b"}, false)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := recipient(t)
	_, other, _ := ed25519.GenerateKey(nil)
	otherKey, _ := ssh.NewSignerFromKey(other)
	known := knownhosts.Line([]string{knownhosts.Normalize(a.addr())}, otherKey.PublicKey()) + "\n"
	if err := os.WriteFile(e.auth.knownHosts, []byte(known), 0o600); err != nil {
		t.Fatal(err)
	}
	var changed *hostKeyChangedError
	if err := e.importShare(code); !errors.As(err, &changed) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(e.path), "keys", "share")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key file written: %v", err)
	}
	if _, err := os.Stat(e.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config written: %v", err)
	}
	if data, _ := os.ReadFile(e.auth.knownHosts); string(data) != known {
		t.Fatalf("known_hosts changed:\n%s", data)
	}
}

func TestImportShareReplacesConfig(t *testing.T) {
	sharer, a, b := twoServers(t)
	code, _, err := sharer.createShare("Mom", []string{"a", "b"}, false)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := recipient(t)
	if p, err := e.previewShare(code); err != nil || p.Replaces || !slices.Equal(p.Servers, []string{"a", "b"}) {
		t.Fatalf("empty preview = %+v %v", p, err)
	}
	mine := newTestServer(t)
	keyPath, pub := shareKeyFile(t)
	mine.setKeys(shareLine(pub, "Me") + "\n")
	if err := e.modify(func(cfg *appConfig) error {
		cfg.Listen = "127.0.0.1:7999"
		cfg.Proxies["mine"] = proxySource{SSH: "tester@" + mine.addr(), Identity: keyPath}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if p, err := e.previewShare(code); err != nil || !p.Replaces {
		t.Fatalf("preview = %+v %v", p, err)
	}
	// While starting the running setup is still empty: the file decides.
	e.mu.Lock()
	running, app := e.cfg, e.app
	e.cfg, e.app = nil, nil
	e.mu.Unlock()
	p, err := e.previewShare(code)
	e.mu.Lock()
	e.cfg, e.app = running, app
	e.mu.Unlock()
	if err != nil || !p.Replaces {
		t.Fatalf("preview while starting = %+v %v", p, err)
	}
	if err := e.importShare(code); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadAppConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Proxies) != 2 || cfg.Proxies["a"].SSH != "tester@"+a.addr() || cfg.Proxies["b"].SSH != "tester@"+b.addr() || cfg.Listen != "127.0.0.1:7999" {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestImportBadCode(t *testing.T) {
	e, _ := recipient(t)
	if err := e.importShare("hello"); err != errBadShareCode {
		t.Fatalf("got %v", err)
	}
	if _, err := e.previewShare("hello"); err != errBadShareCode {
		t.Fatalf("preview: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Dir(e.path))
	if len(entries) != 0 {
		t.Fatalf("wrote %v", entries)
	}
}

func TestImportTurnsOnSwitches(t *testing.T) {
	var set []string
	osSetProxy = func(addr string) error { set = append(set, addr); return nil }
	osClearProxy = func(string) error { return nil }
	t.Cleanup(func() { osSetProxy, osClearProxy = setSystemProxy, clearSystemProxy })

	sharer, _, _ := twoServers(t)
	code, _, err := sharer.createShare("Mom", []string{"a"}, false)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := recipient(t)
	p := newPanel(e, "127.0.0.1:7890", &uiPrompter{})
	fake := &fakeAutostart{}
	p.autostart = fake

	w := panelRequest(t, p, "POST", "/api/share/preview", p.token, map[string]string{"code": code})
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"servers":["a"],"replaces":false}` {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	if w := panelRequest(t, p, "POST", "/api/share/import", p.token, map[string]string{"code": code}); w.Code != 200 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	if !fake.on || !slices.Equal(set, []string{"127.0.0.1:7890"}) || !p.systemProxyOn() {
		t.Fatalf("autostart %v, system proxy %v", fake.on, set)
	}
	if cfg, err := loadAppConfig(e.path); err != nil || !cfg.SystemProxy {
		t.Fatalf("config %+v %v", cfg, err)
	}
	if w := panelRequest(t, p, "POST", "/api/share/import", p.token, map[string]string{"code": "hello"}); w.Code != 400 || !strings.Contains(w.Body.String(), "isn't a complete") {
		t.Fatalf("bad code: %d %s", w.Code, w.Body)
	}
}

func TestShareClipboard(t *testing.T) {
	sharer, _, _ := twoServers(t)
	code, _, err := sharer.createShare("Mom", []string{"a"}, false)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := recipient(t)
	p := newPanel(e, "127.0.0.1:7890", &uiPrompter{})
	for _, c := range []struct {
		clipboard func() string
		want      string
	}{
		{nil, ""},
		{func() string { return "hello" }, ""},
		{func() string { return code }, code},
	} {
		p.clipboard = c.clipboard
		w := panelRequest(t, p, "GET", "/api/share/clipboard", p.token, nil)
		var got struct{ Code string }
		json.NewDecoder(w.Body).Decode(&got)
		if w.Code != 200 || got.Code != c.want {
			t.Fatalf("clipboard: %d %s", w.Code, w.Body)
		}
	}

	// A sharer who copied their own code and restarts isn't offered it,
	// even before their servers have started.
	cfg := &appConfig{path: e.path, Proxies: map[string]proxySource{"mine": {SSH: "tester@127.0.0.1:1"}}}
	if err := cfg.save(); err != nil {
		t.Fatal(err)
	}
	w := panelRequest(t, p, "GET", "/api/share/clipboard", p.token, nil)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"code":""}` {
		t.Fatalf("clipboard with servers: %d %s", w.Code, w.Body)
	}
}
