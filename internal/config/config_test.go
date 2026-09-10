package config

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestCookieSecretFromEnvironment(t *testing.T) {
	want := bytes.Repeat([]byte{0x5a}, 32)
	t.Setenv("COOKIE_SECRET", base64.RawURLEncoding.EncodeToString(want))

	first, err := cookieSecret()
	if err != nil {
		t.Fatal(err)
	}
	second, err := cookieSecret()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, want) || !bytes.Equal(first, second) {
		t.Fatal("configured cookie secret is not stable")
	}
}

func TestCookieSecretRejectsWeakValue(t *testing.T) {
	t.Setenv("COOKIE_SECRET", base64.RawURLEncoding.EncodeToString([]byte("too short")))
	if _, err := cookieSecret(); err == nil {
		t.Fatal("weak COOKIE_SECRET accepted")
	}
}
