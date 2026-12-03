package httpapi

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/RogerBergling/remote/internal/config"
)

func TestICEConfigWithoutTURN(t *testing.T) {
	s := &Server{cfg: &config.Config{STUNURLs: []string{"stun:turn.example.net:3478"}}}
	ice := s.iceConfig()
	if len(ice.Servers) != 1 {
		t.Fatalf("servers = %#v", ice.Servers)
	}
	if ice.Servers[0].URLs[0] != "stun:turn.example.net:3478" {
		t.Fatalf("urls = %#v", ice.Servers[0].URLs)
	}
}

func TestICEConfigWithTURN(t *testing.T) {
	s := &Server{cfg: &config.Config{
		STUNURLs:   []string{"stun:turn.example.net:3478"},
		TURNURLs:   []string{"turns:turn.example.net:443?transport=tcp"},
		TURNSecret: "shared-secret",
		ForceRelay: true,
	}}
	ice := s.iceConfig()
	if !ice.ForceRelay {
		t.Fatal("force relay not set")
	}
	if len(ice.Servers) != 2 {
		t.Fatalf("servers = %#v", ice.Servers)
	}
	turn := ice.Servers[1]
	if len(turn.URLs) != 1 || turn.URLs[0] != "turns:turn.example.net:443?transport=tcp" {
		t.Fatalf("turn urls = %#v", turn.URLs)
	}
	if !strings.Contains(turn.Username, ":") {
		t.Fatalf("username = %q", turn.Username)
	}
	mac := hmac.New(sha1.New, []byte("shared-secret"))
	_, _ = mac.Write([]byte(turn.Username))
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if turn.Credential != want {
		t.Fatalf("credential = %q, want %q", turn.Credential, want)
	}
}

func TestICEConfigTURNWithoutSecret(t *testing.T) {
	s := &Server{cfg: &config.Config{
		TURNURLs: []string{"turn:turn.example.net:3478"},
	}}
	ice := s.iceConfig()
	if len(ice.Servers) != 0 {
		t.Fatalf("servers = %#v", ice.Servers)
	}
}
