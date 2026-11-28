package webpush

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
)

// VAPIDKeys is the application server's P-256 key pair (RFC 8292).
type VAPIDKeys struct {
	private *ecdsa.PrivateKey
}

// GenerateVAPIDKeys creates a new random key pair.
func GenerateVAPIDKeys() (*VAPIDKeys, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &VAPIDKeys{private: k}, nil
}

// ParseVAPIDPrivateKey decodes a private key as printed by PrivateKey: the
// 32 byte P-256 scalar, base64url (padding and the standard alphabet are
// tolerated).
func ParseVAPIDPrivateKey(s string) (*VAPIDKeys, error) {
	d, err := devices.DecodeBase64(s)
	if err != nil || len(d) != 32 {
		return nil, errors.New("must be a base64url-encoded 32 byte P-256 private key")
	}
	curve := elliptic.P256()
	priv := new(ecdsa.PrivateKey)
	priv.Curve = curve
	priv.D = new(big.Int).SetBytes(d)
	if priv.D.Sign() == 0 || priv.D.Cmp(curve.Params().N) >= 0 {
		return nil, errors.New("private key out of range")
	}
	ek, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	pub := ek.PublicKey().Bytes()
	priv.X = new(big.Int).SetBytes(pub[1:33])
	priv.Y = new(big.Int).SetBytes(pub[33:65])
	return &VAPIDKeys{private: priv}, nil
}

// PrivateKey returns the 32 byte private scalar, base64url without padding.
// It is the value of the vapid_private_key setting.
func (k *VAPIDKeys) PrivateKey() string {
	return base64.RawURLEncoding.EncodeToString(k.private.D.FillBytes(make([]byte, 32)))
}

// PublicKeyBytes returns the uncompressed public point (65 bytes).
func (k *VAPIDKeys) PublicKeyBytes() []byte {
	b := make([]byte, 65)
	b[0] = 4
	k.private.X.FillBytes(b[1:33])
	k.private.Y.FillBytes(b[33:65])
	return b
}

// PublicKey returns the uncompressed public point, base64url without padding.
func (k *VAPIDKeys) PublicKey() string {
	return base64.RawURLEncoding.EncodeToString(k.PublicKeyBytes())
}

// Authorization returns the value of the Authorization header for a push to
// endpoint: "vapid t=<JWT>, k=<public key>".
func (k *VAPIDKeys) Authorization(endpoint, subject string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid endpoint URL")
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`))
	claims, err := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}{
		Aud: u.Scheme + "://" + u.Host,
		Exp: now.Add(12 * time.Hour).Unix(),
		Sub: subject,
	})
	if err != nil {
		return "", err
	}
	signingInput := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, k.private, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	jwt := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return "vapid t=" + jwt + ", k=" + k.PublicKey(), nil
}
