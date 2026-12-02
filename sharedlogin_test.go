package main

import (
	"crypto/ed25519"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSharedProxyConfigRoundTrip(t *testing.T) {
	path := writeConfig(t, "proxies:\n  hk: {ssh: u@h:22, identity: /k, shared: true}\n")
	cfg, err := loadAppConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Proxies["hk"].Shared {
		t.Fatal("Shared not decoded")
	}
	if err := cfg.save(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "shared: true") {
		t.Fatalf("saved config lost shared:\n%s", data)
	}
}

// shareKeyFile writes a fresh ed25519 key to a temp file and returns its
// path and public key.
func shareKeyFile(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(slices.Repeat([]byte{7}, 32))
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "share")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	return path, signer.PublicKey()
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, format+"\n", args...)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestSharedLoginNeverPrompts(t *testing.T) {
	srv := newTestServer(t)
	keyPath, pub := shareKeyFile(t)
	srv.mu.Lock()
	srv.authKeys = shareLine(pub, "Mom") + "\n"
	srv.mu.Unlock()

	prompt := &scriptedPrompt{}
	auth := newAuthenticator(prompt.prompt, filepath.Join(t.TempDir(), "known_hosts"))
	auth.useAgent = false
	logs := &logBuf{}
	d := srv.dest()
	d.IdentityFiles = []string{keyPath}
	d.Shared = true
	m := newSSHManager(d, auth, logs.logf)
	t.Cleanup(func() { m.Close() })
	c, err := m.connect()
	if err != nil {
		t.Fatal(explain(err))
	}
	go m.run(c)
	eventually(t, "connected", m.connected)

	srv.mu.Lock()
	srv.authKeys = ""
	srv.mu.Unlock()
	srv.dropAll()
	eventually(t, "giving up", m.failed.Load)
	if !strings.Contains(logs.String(), errShareRevoked.Error()) {
		t.Fatalf("log lacks the revoked message:\n%s", logs)
	}
	if n := prompt.count(); n != 0 {
		t.Fatalf("prompted %d times", n)
	}
}

func TestSharedLoginInApp(t *testing.T) {
	srv := newTestServer(t)
	keyPath, pub := shareKeyFile(t)
	srv.mu.Lock()
	srv.authKeys = shareLine(pub, "Mom") + "\n"
	srv.mu.Unlock()
	prompt := &scriptedPrompt{}
	a, _ := startTestApp(t, fmt.Sprintf("proxies:\n  hk: {ssh: tester@%s, identity: %s, shared: true}\n", srv.addr(), keyPath), prompt, "")
	if a.managers["hk"] == nil || !a.managers["hk"].dest.Shared {
		t.Fatal("manager missing or not shared")
	}
	if prompt.count() != 0 {
		t.Fatal("prompted")
	}
}

func TestHostKeyRecorded(t *testing.T) {
	srv := newTestServer(t)
	auth := newAuthenticator((&scriptedPrompt{answers: []string{"secret"}}).prompt, filepath.Join(t.TempDir(), "known_hosts"))
	auth.useAgent = false
	m := newSSHManager(srv.dest(), auth, t.Logf)
	if m.hostKey() != nil {
		t.Fatal("host key before connect")
	}
	c, err := m.connect()
	if err != nil {
		t.Fatal(explain(err))
	}
	defer c.Close()
	got := m.hostKey()
	if got == nil || string(got.Marshal()) != string(srv.hostKey.PublicKey().Marshal()) {
		t.Fatalf("host key = %v", got)
	}
}

func TestRevokedShareShowsInPanel(t *testing.T) {
	e, _ := testEngine(t, (&scriptedPrompt{}).prompt, "http://127.0.0.1:1")
	srv := newTestServer(t)
	keyPath, pub := shareKeyFile(t)
	srv.setKeys(shareLine(pub, "Me") + "\n")
	if err := e.modify(func(cfg *appConfig) error {
		cfg.Proxies["s"] = proxySource{SSH: "tester@" + srv.addr(), Identity: keyPath, Shared: true}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "connected", func() bool { return e.app.managers["s"].connected() })
	p := newPanel(e, "127.0.0.1:7890", &uiPrompter{})

	srv.setKeys("")
	srv.dropAll()
	var st panelState
	eventually(t, "revoked shown", func() bool {
		v, err := p.state(nil)
		if err != nil {
			t.Fatal(err)
		}
		st = v.(panelState)
		return st.Error == errShareRevoked.Error() && st.Revoked
	})
	if strings.Contains(fmt.Sprint(st.Logs), "restart sshproxy") {
		t.Fatalf("log tells a revoked share to restart:\n%v", st.Logs)
	}
}

// A share revoked on one server while another still lets the recipient in
// (it wasn't connected when the sharer revoked) must not stop the setup.
func TestRevokedShareAtStartKeepsOthers(t *testing.T) {
	keyPath, pub := shareKeyFile(t)
	ok, gone := newTestServer(t), newTestServer(t)
	ok.setKeys(shareLine(pub, "Mom") + "\n")
	a, _ := startTestApp(t, fmt.Sprintf("proxies:\n  ok: {ssh: tester@%s, identity: %s, shared: true}\n  gone: {ssh: tester@%s, identity: %s, shared: true}\n",
		ok.addr(), keyPath, gone.addr(), keyPath), &scriptedPrompt{}, "")
	eventually(t, "revoked", a.revoked)
	if !a.managers["ok"].connected() {
		t.Fatal("the server that still accepts the key isn't connected")
	}
}
