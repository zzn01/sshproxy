package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

const shareCodePrefix = "sshproxy1:"

var errBadShareCode = errors.New("This isn't a complete sshproxy share code. Ask for it again.")

// shareCode is everything a recipient needs: a key and the servers it works
// on. Routing isn't included: rule lists can be far too long for a chat
// message, and they are often personal (an office network).
type shareCode struct {
	Name    string         `json:"n"` // recipient, e.g. "Mom"
	Key     []byte         `json:"k"` // ed25519 seed, 32 bytes
	Servers []sharedServer `json:"s"`
}

type sharedServer struct {
	Name    string `json:"n"`
	User    string `json:"u"`
	Host    string `json:"h"`
	Port    string `json:"p"`
	HostKey string `json:"k"` // authorized_keys format: "ssh-ed25519 AAAA..."
}

func (c *shareCode) encode() (string, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return shareCodePrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

// decodeShareCode parses a pasted share code. Whitespace added by chat apps
// is ignored; any other problem returns errBadShareCode.
func decodeShareCode(s string) (*shareCode, error) {
	s = strings.Join(strings.Fields(s), "")
	body, ok := strings.CutPrefix(s, shareCodePrefix)
	if !ok {
		return nil, errBadShareCode
	}
	data, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, errBadShareCode
	}
	var c shareCode
	if err := json.Unmarshal(data, &c); err != nil || len(c.Key) != 32 || len(c.Servers) == 0 {
		return nil, errBadShareCode
	}
	for _, sv := range c.Servers {
		if sv.Name == "" || sv.User == "" || sv.Host == "" || sv.Port == "" {
			return nil, errBadShareCode
		}
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sv.HostKey)); err != nil {
			return nil, errBadShareCode
		}
	}
	return &c, nil
}
