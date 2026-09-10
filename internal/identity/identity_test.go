package identity

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestIdentity(t *testing.T) {
	pub, priv, e := Generate()
	if e != nil {
		t.Fatal(e)
	}
	id := PeerID(pub)
	if len(id) != 52 || id != strings.ToLower(id) {
		t.Fatalf("bad peer id %q", id)
	}
	p := []byte("payload")
	s := Sign(priv, p)
	if !Verify(pub, p, s) {
		t.Fatal("signature rejected")
	}
	if Verify(pub, []byte("other"), s) {
		t.Fatal("invalid signature accepted")
	}
	if _, e = DecodePublic(Encode(ed25519.PublicKey(pub))); e != nil {
		t.Fatal(e)
	}
}
func FuzzDecodePublic(f *testing.F) {
	f.Add("")
	f.Add("abc")
	f.Fuzz(func(t *testing.T, s string) { _, _ = DecodePublic(s) })
}
