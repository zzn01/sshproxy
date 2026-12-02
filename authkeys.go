package main

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const shareComment = "sshproxy-share:"

// shareAccount is the account a root login shares through, so recipients
// get an ordinary user's reach on the server rather than root's (root-only
// sockets such as docker.sock, privileged ports).
const shareAccount = "sshproxy"

// The scripts run under sh whatever the login shell is (csh, fish, ...),
// so they contain no single quotes. %[1]s is the .ssh directory.
const (
	// A file that exists but can't be read fails rather than reads as empty.
	// Whatever the login shell's rc files print comes before the start
	// marker.
	readKeysScript = "echo sshproxy-begin; if [ -e %[1]s/authorized_keys ]; then cat %[1]s/authorized_keys || exit 1; fi; echo sshproxy-ok"
	// The file is only replaced once all %[2]d bytes arrived: a dropped
	// connection must not install half a file. %[3]s and %[4]s are empty
	// for the login's own file.
	writeKeysScript = "%[3]sumask 077 && mkdir -p %[1]s && cat > %[1]s/authorized_keys.sshproxy && [ $(wc -c < %[1]s/authorized_keys.sshproxy) -eq %[2]d ] && mv %[1]s/authorized_keys.sshproxy %[1]s/authorized_keys %[4]s&& echo sshproxy-ok || { rm -f %[1]s/authorized_keys.sshproxy; exit 1; }"
	// Creates the account when missing: no password, but key logins work
	// ("*", unlike a locked "!", is accepted with UsePAM no).
	createAccountScript = "{ id %[1]s >/dev/null 2>&1 || { if command -v useradd >/dev/null; then useradd -m -s /bin/sh %[1]s; else adduser -D -s /bin/sh %[1]s; fi && echo \"%[1]s:*\" | chpasswd -e; }; } && "
	keysBegin           = "sshproxy-begin\n"
	keysOK              = "sshproxy-ok\n"
)

// shCommand runs script under sh from any login shell.
func shCommand(script string) string {
	return "sh -c '" + script + "'"
}

// keysDir is the .ssh directory of account, or of the login if account is "".
func keysDir(account string) string { return "~" + account + "/.ssh" }

func readKeysCommand(account string) string {
	return shCommand(fmt.Sprintf(readKeysScript, keysDir(account)))
}

// writeKeysCommand replaces the authorized_keys of account (the login's own
// if ""), creating the account first and handing it the file.
func writeKeysCommand(account string, size int) string {
	create, chown := "", ""
	if account != "" {
		create = fmt.Sprintf(createAccountScript, account)
		chown = fmt.Sprintf("&& chown %[1]s %[2]s %[2]s/authorized_keys ", account, keysDir(account))
	}
	return shCommand(fmt.Sprintf(writeKeysScript, keysDir(account), size, create, chown))
}

var errKeysLocked = errors.New("this login can't change the server's keys")

// shareLine is the authorized_keys line for a recipient: it only allows
// port forwarding.
func shareLine(pub ssh.PublicKey, name string) string {
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return `restrict,port-forwarding,command="echo This key only works with sshproxy" ` + key + " " + shareComment + name
}

func validShareName(name string) error {
	if n := utf8.RuneCountInString(name); n < 1 || n > 32 {
		return errors.New("a name must be 1 to 32 characters")
	}
	if strings.ContainsFunc(name, unicode.IsSpace) {
		return errors.New("a name can't contain spaces")
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("a name can't contain control characters")
	}
	return nil
}

// shareName returns the share name a line carries, or "" if none.
func shareName(line string) string {
	f := strings.Fields(strings.TrimSuffix(line, "\r"))
	if len(f) == 0 {
		return ""
	}
	name, _ := strings.CutPrefix(f[len(f)-1], shareComment)
	if name == f[len(f)-1] || strings.HasPrefix(f[0], "#") {
		return ""
	}
	return name
}

func listShares(content string) []string {
	var names []string
	for line := range strings.SplitSeq(content, "\n") {
		if n := shareName(line); n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// withoutShare drops the lines whose comment is exactly shareComment+name.
func withoutShare(content, name string) string {
	lines := strings.SplitAfter(content, "\n")
	var out strings.Builder
	for _, l := range lines {
		if shareName(strings.TrimSuffix(l, "\n")) != name || name == "" {
			out.WriteString(l)
		}
	}
	return out.String()
}

// withShare appends line on its own line, leaving every other line as is.
func withShare(content, line string) string {
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return content + line + "\n"
}

func readAuthorizedKeys(c *ssh.Client, account string) (string, error) {
	out, err := runKeysScript(c, readKeysCommand(account), "")
	if err != nil {
		return "", err
	}
	_, content, begun := strings.Cut(out, keysBegin)
	content, ok := strings.CutSuffix(content, keysOK)
	if !begun || !ok {
		return "", errKeysLocked
	}
	return content, nil
}

func writeAuthorizedKeys(c *ssh.Client, account, content string) error {
	out, err := runKeysScript(c, writeKeysCommand(account, len(content)), content)
	if err != nil {
		return err
	}
	// Not equal: the login shell's rc files may print first.
	if !strings.HasSuffix(out, keysOK) {
		return errKeysLocked
	}
	return nil
}

func runKeysScript(c *ssh.Client, cmd, stdin string) (string, error) {
	sess, err := c.NewSession()
	if err != nil {
		return "", fmt.Errorf("run on server: %w", err)
	}
	defer sess.Close()
	sess.Stdin = strings.NewReader(stdin)
	out, err := sess.Output(cmd)
	if err != nil {
		var exit *ssh.ExitError
		// EOF: a forced command ended without reading our input.
		if errors.As(err, &exit) || errors.Is(err, io.EOF) {
			return "", errKeysLocked
		}
		return "", fmt.Errorf("run on server: %w", err)
	}
	return string(out), nil
}
