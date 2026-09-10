package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
)

var raw = base64.RawURLEncoding

func PeerID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return lower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:]))
}
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
func Encode(b []byte) string { return raw.EncodeToString(b) }
func DecodePublic(s string) (ed25519.PublicKey, error) {
	b, e := raw.DecodeString(s)
	if e != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key")
	}
	return ed25519.PublicKey(b), nil
}
func DecodePrivate(s string) (ed25519.PrivateKey, error) {
	b, e := raw.DecodeString(s)
	if e != nil || len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key")
	}
	return ed25519.PrivateKey(b), nil
}
func Generate() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}
func Verify(pub ed25519.PublicKey, payload []byte, sig string) bool {
	b, e := raw.DecodeString(sig)
	return e == nil && len(b) == ed25519.SignatureSize && ed25519.Verify(pub, payload, b)
}
func Sign(priv ed25519.PrivateKey, payload []byte) string { return Encode(ed25519.Sign(priv, payload)) }
func Nonce() (string, error)                              { b := make([]byte, 24); _, e := rand.Read(b); return Encode(b), e }
func ValidNonce(s string) bool {
	b, e := raw.DecodeString(s)
	return e == nil && len(b) >= 16 && len(b) <= 64
}
