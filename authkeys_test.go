package main

import (
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testPub(t *testing.T, seed byte) ssh.PublicKey {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(slices.Repeat([]byte{seed}, 32))
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey()
}

func TestShareLine(t *testing.T) {
	pub := testPub(t, 1)
	b64 := strings.Fields(string(ssh.MarshalAuthorizedKey(pub)))[1]
	want := `restrict,port-forwarding,command="echo This key only works with sshproxy" ssh-ed25519 ` + b64 + ` sshproxy-share:Mom`
	if got := shareLine(pub, "Mom"); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestWithShareKeepsOtherLines(t *testing.T) {
	line := shareLine(testPub(t, 1), "Mom")
	for _, in := range []string{"", "ssh-rsa AAA a@b", "ssh-rsa AAA a@b\r\n# note\n"} {
		out := withShare(in, line)
		if !strings.HasSuffix(out, "\n") {
			t.Fatalf("%q: no trailing newline: %q", in, out)
		}
		lines := strings.SplitAfter(out, "\n")
		if lines[len(lines)-2] != line+"\n" {
			t.Fatalf("%q: new line not on its own line: %q", in, out)
		}
		rest := strings.TrimSuffix(out, line+"\n")
		if in != "" && !strings.HasPrefix(rest, in) {
			t.Fatalf("%q: original lines changed: %q", in, out)
		}
	}
}

func TestWithoutShare(t *testing.T) {
	for _, name := range []string{"Mom", "妈妈"} {
		mine := shareLine(testPub(t, 1), name)
		content := "ssh-rsa AAA user@Mom\r\n" + mine + "\n" + shareLine(testPub(t, 2), name+"2") + "\nssh-rsa BBB " + name + "\n"
		want := "ssh-rsa AAA user@Mom\r\n" + shareLine(testPub(t, 2), name+"2") + "\nssh-rsa BBB " + name + "\n"
		got := withoutShare(content, name)
		if got != want {
			t.Fatalf("%s: got %q want %q", name, got, want)
		}
		if again := withoutShare(got, name); again != got {
			t.Fatalf("%s: not idempotent: %q", name, again)
		}
	}
}

func TestListShares(t *testing.T) {
	content := "ssh-rsa AAA me@x\n" + shareLine(testPub(t, 1), "Mom") + "\r\n" +
		shareLine(testPub(t, 2), "妈妈") + "\n# sshproxy-share:Comment\n" +
		shareLine(testPub(t, 3), "Mom") + "\nssh-rsa BBB Mom\n"
	got := listShares(content)
	if !slices.Equal(got, []string{"Mom", "妈妈"}) {
		t.Fatalf("got %q", got)
	}
}

func TestValidShareName(t *testing.T) {
	for _, n := range []string{"Mom", "妈妈", "old-pc"} {
		if err := validShareName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", "a b", "a\tb", "a\x00b", "a\x1bb", "a\x7fb", strings.Repeat("x", 33)} {
		if validShareName(n) == nil {
			t.Errorf("%q: want error", n)
		}
	}
}

func TestRemoteAuthorizedKeys(t *testing.T) {
	srv := newTestServer(t)
	cfg := &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.Password("secret")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	c, err := ssh.Dial("tcp", srv.addr(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if got, err := readAuthorizedKeys(c, ""); err != nil || got != "" {
		t.Fatalf("read empty: %q, %v", got, err)
	}
	if err := writeAuthorizedKeys(c, "", "x\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := readAuthorizedKeys(c, ""); err != nil || got != "x\n" {
		t.Fatalf("read: %q, %v", got, err)
	}
	// What the login shell's rc files print is not part of the file.
	srv.mu.Lock()
	srv.banner = "Welcome!\n"
	srv.mu.Unlock()
	if err := writeAuthorizedKeys(c, "", "y\n"); err != nil {
		t.Fatalf("write with banner: %v", err)
	}
	if got, err := readAuthorizedKeys(c, ""); err != nil || got != "y\n" {
		t.Fatalf("read with banner: %q, %v", got, err)
	}
	srv.mu.Lock()
	srv.banner = ""
	srv.mu.Unlock()

	priv := ed25519.NewKeyFromSeed(slices.Repeat([]byte{9}, 32))
	signer, _ := ssh.NewSignerFromKey(priv)
	srv.mu.Lock()
	srv.authKeys += shareLine(signer.PublicKey(), "Mom") + "\n"
	srv.mu.Unlock()
	rc, err := ssh.Dial("tcp", srv.addr(), &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	const msg = "this login can't change the server's keys"
	if _, err := readAuthorizedKeys(rc, ""); err == nil || err.Error() != msg {
		t.Fatalf("restricted read: %v", err)
	}
	if err := writeAuthorizedKeys(rc, "", "evil\n"); err == nil || err.Error() != msg {
		t.Fatalf("restricted write: %v", err)
	}
}

// runShell runs a key command the way sshd would, through shell -c, with
// HOME in a temp dir.
func runShell(t *testing.T, shell, home, cmd, stdin string) (string, error) {
	t.Helper()
	c := exec.Command(shell, "-c", cmd)
	if shell == "tcsh" {
		c = exec.Command(shell, "-f", "-c", cmd) // no rc files
	}
	c.Env = append(os.Environ(), "HOME="+home)
	c.Stdin = strings.NewReader(stdin)
	out, err := c.Output()
	return string(out), err
}

func TestKeyScriptsInShell(t *testing.T) {
	shells := []string{"sh"}
	if _, err := exec.LookPath("tcsh"); err == nil {
		shells = append(shells, "tcsh")
	}
	for _, shell := range shells {
		t.Run(shell, func(t *testing.T) {
			home := t.TempDir()
			keys := filepath.Join(home, ".ssh", "authorized_keys")

			// Missing file: empty, then created with the content as is.
			if out, err := runShell(t, shell, home, readKeysCommand(""), ""); err != nil || out != keysBegin+keysOK {
				t.Fatalf("read missing: %q %v", out, err)
			}
			content := "# keys\r\nssh-ed25519 AAAA one\r\nssh-ed25519 AAAA 妈妈"
			if out, err := runShell(t, shell, home, writeKeysCommand("", len(content)), content); err != nil || out != keysOK {
				t.Fatalf("write: %q %v", out, err)
			}
			if out, err := runShell(t, shell, home, readKeysCommand(""), ""); err != nil || out != keysBegin+content+keysOK {
				t.Fatalf("read back: %q %v", out, err)
			}
			if fi, err := os.Stat(keys); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("mode: %v %v", fi, err)
			}

			// Truncated input: rejected, the file is untouched.
			full := content + "\nssh-ed25519 AAAA two\n"
			if out, err := runShell(t, shell, home, writeKeysCommand("", len(full)), full[:len(full)-5]); err == nil || out != "" {
				t.Fatalf("truncated write: %q %v", out, err)
			}
			if data, _ := os.ReadFile(keys); string(data) != content {
				t.Fatalf("after truncated write: %q", data)
			}
			if _, err := os.Stat(keys + ".sshproxy"); !os.IsNotExist(err) {
				t.Fatalf("temp file left: %v", err)
			}

			// Unreadable file: the read fails instead of looking empty.
			if os.Geteuid() == 0 {
				return
			}
			if err := os.Chmod(keys, 0); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(keys, 0o600)
			if out, err := runShell(t, shell, home, readKeysCommand(""), ""); err == nil || strings.Contains(out, "sshproxy-ok") {
				t.Fatalf("unreadable read: %q %v", out, err)
			}
		})
	}
}
