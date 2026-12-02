package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testHostKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func testShareCode(t *testing.T) *shareCode {
	t.Helper()
	return &shareCode{
		Name: "Mom",
		Key:  make([]byte, 32),
		Servers: []sharedServer{
			{Name: "hk", User: "root", Host: "1.2.3.4", Port: "22", HostKey: testHostKey(t)},
			{Name: "jp", User: "me", Host: "jp.example.com", Port: "2222", HostKey: testHostKey(t)},
		},
	}
}

func TestShareCodeRoundTrip(t *testing.T) {
	c := testShareCode(t)
	s, err := c.encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "sshproxy1:") || len(s) >= 1000 {
		t.Fatalf("prefix or length wrong: len %d", len(s))
	}
	got, err := decodeShareCode(s)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatalf("got %+v, want %+v", got, c)
	}
}

func TestShareCodeSurvivesChatFormatting(t *testing.T) {
	c := testShareCode(t)
	s, _ := c.encode()
	var b strings.Builder
	for i := 0; i < len(s); i += 40 {
		b.WriteString(s[i:min(i+40, len(s))])
		b.WriteString("\n")
	}
	got, err := decodeShareCode("  \n" + b.String() + "  \n")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatal("decoded code differs")
	}
}

func TestShareCodeRejectsGarbage(t *testing.T) {
	good := testShareCode(t)
	enc := func(c *shareCode) string {
		s, err := c.encode()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	valid := enc(good)
	shortKey := *good
	shortKey.Key = make([]byte, 16)
	noServers := *good
	noServers.Servers = nil
	badHostKey := *good
	badHostKey.Servers = []sharedServer{{Name: "hk", User: "u", Host: "h", Port: "22", HostKey: "nope"}}
	cases := map[string]string{
		"empty":         "",
		"hello":         "hello",
		"wrong version": "sshproxy2:" + strings.TrimPrefix(valid, shareCodePrefix),
		"bad base64":    "sshproxy1:!!!",
		"truncated":     valid[:len(valid)-10],
		"short key":     enc(&shortKey),
		"no servers":    enc(&noServers),
		"bad host key":  enc(&badHostKey),
		"not json":      shareCodePrefix + base64.RawURLEncoding.EncodeToString([]byte("hi")),
	}
	for name, s := range cases {
		if _, err := decodeShareCode(s); !errors.Is(err, errBadShareCode) {
			t.Errorf("%s: err = %v, want errBadShareCode", name, err)
		}
	}
}
