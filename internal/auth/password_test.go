package auth

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("hash format = %q", hash)
	}
	if !verifyPassword(hash, "correct horse battery staple") {
		t.Fatal("correct password rejected")
	}
	if verifyPassword(hash, "wrong password") {
		t.Fatal("wrong password accepted")
	}
	if verifyPassword("not-a-hash", "anything") {
		t.Fatal("invalid hash accepted")
	}
}

func TestPasswordPolicy(t *testing.T) {
	if err := validatePassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := validatePassword(strings.Repeat("a", 12)); err != nil {
		t.Fatalf("12-character password rejected: %v", err)
	}
	if err := validatePassword(strings.Repeat("a", 201)); err == nil {
		t.Fatal("overlong password accepted")
	}
}
