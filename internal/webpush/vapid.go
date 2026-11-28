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
	"os"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/fsutil"
)

// VAPIDKeys is the application server's P-256 key pair (RFC 8292).
type VAPIDKeys struct {
	private *ecdsa.PrivateKey
}

type vapidFile struct {
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey"`
}

// GenerateVAPIDKeys creates a new random key pair.
func GenerateVAPIDKeys() (*VAPIDKeys, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &VAPIDKeys{private: k}, nil
}

// LoadOrCreateVAPIDKeys reads the key pair from path, or generates and
// persists a new one if the file does not exist. The second return value
// reports whether a new key pair was created.
func LoadOrCreateVAPIDKeys(path string) (*VAPIDKeys, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		k, err := parseVAPIDFile(data)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		return k, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	k, err := GenerateVAPIDKeys()
	if err != nil {
		return nil, false, err
	}
	out, err := json.MarshalIndent(vapidFile{
		PublicKey:  k.PublicKey(),
		PrivateKey: base64.RawURLEncoding.EncodeToString(k.private.D.FillBytes(make([]byte, 32))),
	}, "", "  ")
	if err != nil {
		return nil, false, err
	}
	if err := fsutil.WriteFileAtomic(path, append(out, '\n'), 0o600); err != nil {
		return nil, false, err
	}
	return k, true, nil
}

func parseVAPIDFile(data []byte) (*VAPIDKeys, error) {
	var f vapidFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	d, err := devices.DecodeBase64(f.PrivateKey)
	if err != nil || len(d) != 32 {
		return nil, errors.New("privateKey must be a base64url 32 byte P-256 scalar")
	}
	curve := elliptic.P256()
	priv := new(ecdsa.PrivateKey)
	priv.Curve = curve
	priv.D = new(big.Int).SetBytes(d)
	if priv.D.Sign() == 0 || priv.D.Cmp(curve.Params().N) >= 0 {
		return nil, errors.New("privateKey out of range")
	}
	ek, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		return nil, fmt.Errorf("invalid privateKey: %w", err)
	}
	pub := ek.PublicKey().Bytes()
	priv.X = new(big.Int).SetBytes(pub[1:33])
	priv.Y = new(big.Int).SetBytes(pub[33:65])
	k := &VAPIDKeys{private: priv}
	if f.PublicKey != "" && f.PublicKey != k.PublicKey() {
		return nil, errors.New("publicKey does not match privateKey")
	}
	return k, nil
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
