package httpapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"
)

type iceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

type iceConfig struct {
	Servers    []iceServer `json:"ice_servers"`
	ForceRelay bool        `json:"force_relay"`
}

// iceConfig returns STUN and ephemeral TURN credentials for a browser.
// coturn is expected to use use-auth-secret with the same TURN_SECRET.
func (s *Server) iceConfig() iceConfig {
	hasTURN := len(s.cfg.TURNURLs) > 0 && s.cfg.TURNSecret != ""
	out := iceConfig{ForceRelay: s.cfg.ForceRelay && hasTURN, Servers: []iceServer{}}
	if len(s.cfg.STUNURLs) > 0 {
		out.Servers = append(out.Servers, iceServer{URLs: s.cfg.STUNURLs})
	}
	if hasTURN {
		username, credential := turnCredential(s.cfg.TURNSecret)
		out.Servers = append(out.Servers, iceServer{
			URLs:       s.cfg.TURNURLs,
			Username:   username,
			Credential: credential,
		})
	}
	return out
}

func turnCredential(secret string) (username, credential string) {
	expiry := time.Now().Add(time.Hour).Unix()
	username = fmt.Sprintf("%d:%s", expiry, randomHex(6))
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	credential = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return username, credential
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
