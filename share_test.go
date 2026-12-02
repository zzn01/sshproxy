package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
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
	codeText, err := e.createShare("Mom", []string{"a", "b"}, false)
	if err != nil {
		t.Fatal(err)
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
		if _, err := e.createShare(c.name, c.servers, false); err == nil {
			t.Errorf("createShare(%q, %v) accepted", c.name, c.servers)
		}
	}
}

func TestCreateShareDuplicateAndAgain(t *testing.T) {
	e, a, b := twoServers(t)
	if _, err := e.createShare("Mom", []string{"a", "b"}, false); err != nil {
		t.Fatal(err)
	}
	keysA, keysB := a.keys(), b.keys()
	if _, err := e.createShare("Mom", []string{"a"}, false); err == nil || err.Error() != `"Mom" is already shared` {
		t.Fatalf("got %v", err)
	}
	if a.keys() != keysA || b.keys() != keysB {
		t.Fatal("a failed share changed the servers")
	}

	oldLine := shareLines(a, "Mom")[0]
	if _, err := e.createShare("Mom", []string{"a"}, true); err != nil {
		t.Fatal(err)
	}
	got := shareLines(a, "Mom")
	if len(got) != 1 || got[0] == oldLine || strings.Contains(a.keys(), oldLine) {
		t.Fatalf("server a lines %q", got)
	}
	if got := shareLines(b, "Mom"); len(got) != 0 {
		t.Fatalf("server b still has %q", got)
	}
}

func TestCreateShareRollsBack(t *testing.T) {
	e, a, b := twoServers(t)
	before := a.keys()
	b.failWrite.Store(true)
	if _, err := e.createShare("Mom", []string{"a", "b"}, false); err == nil || !strings.Contains(err.Error(), "b") {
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
	if _, err := e.createShare("Mom", []string{"a", "b"}, false); err == nil {
		t.Fatal("want an error")
	}
	if a.keys() != beforeA || b.keys() != beforeB {
		t.Fatalf("not restored:\na %q\nb %q", a.keys(), b.keys())
	}
}

func TestRevokeShare(t *testing.T) {
	e, a, b := twoServers(t)
	before := a.keys()
	if _, err := e.createShare("妈妈", []string{"a", "b"}, false); err != nil {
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

func TestSharePanelRoutes(t *testing.T) {
	e, _, _ := twoServers(t)
	p := newPanel(e, "127.0.0.1:7890", &uiPrompter{})
	w := panelRequest(t, p, "POST", "/api/shares", p.token, map[string]any{"name": "Mom", "servers": []string{"a", "b"}})
	var created struct{ Code string }
	json.NewDecoder(w.Body).Decode(&created)
	if w.Code != 200 || !strings.HasPrefix(created.Code, shareCodePrefix) {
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
