package webpush

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
)

type subscriber struct {
	priv *ecdh.PrivateKey
	auth []byte
}

func newSubscriber(t *testing.T) subscriber {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	return subscriber{priv: priv, auth: auth}
}

func (s subscriber) device(endpoint string) devices.Device {
	return devices.Device{
		ID:       "dev-1",
		Endpoint: endpoint,
		P256dh:   base64.RawURLEncoding.EncodeToString(s.priv.PublicKey().Bytes()),
		Auth:     base64.RawURLEncoding.EncodeToString(s.auth),
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	sub := newSubscriber(t)
	for _, size := range []int{0, 1, 100, 3000, MaxPlaintext} {
		plain := bytes.Repeat([]byte{'x'}, size)
		body, err := Encrypt(plain, sub.priv.PublicKey(), sub.auth)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if got := len(body); got != headerLen+size+1+16 {
			t.Fatalf("size %d: body length %d", size, got)
		}
		out, err := Decrypt(body, sub.priv, sub.auth)
		if err != nil {
			t.Fatalf("size %d: decrypt: %v", size, err)
		}
		if !bytes.Equal(out, plain) {
			t.Fatalf("size %d: round trip mismatch", size)
		}
	}
	if _, err := Encrypt(make([]byte, MaxPlaintext+1), sub.priv.PublicKey(), sub.auth); err == nil {
		t.Fatal("expected error for oversized plaintext")
	}
}

func TestDecryptWrongKeyFails(t *testing.T) {
	sub, other := newSubscriber(t), newSubscriber(t)
	body, err := Encrypt([]byte("hello"), sub.priv.PublicKey(), sub.auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(body, other.priv, sub.auth); err == nil {
		t.Fatal("decrypt with wrong key succeeded")
	}
	if _, err := Decrypt(body, sub.priv, other.auth); err == nil {
		t.Fatal("decrypt with wrong auth succeeded")
	}
}

// verifyVAPID checks an Authorization header and returns the JWT claims.
func verifyVAPID(t *testing.T, header string, wantKey string) map[string]any {
	t.Helper()
	if !strings.HasPrefix(header, "vapid ") {
		t.Fatalf("authorization scheme: %q", header)
	}
	params := map[string]string{}
	for _, p := range strings.Split(strings.TrimPrefix(header, "vapid "), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		params[k] = v
	}
	if params["k"] != wantKey {
		t.Fatalf("k = %q, want %q", params["k"], wantKey)
	}
	parts := strings.Split(params["t"], ".")
	if len(parts) != 3 {
		t.Fatalf("malformed JWT %q", params["t"])
	}
	hdr, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var h map[string]string
	if err := json.Unmarshal(hdr, &h); err != nil || h["alg"] != "ES256" || h["typ"] != "JWT" {
		t.Fatalf("JWT header %s", hdr)
	}
	pub, _ := base64.RawURLEncoding.DecodeString(params["k"])
	x, y := new(big.Int).SetBytes(pub[1:33]), new(big.Int).SetBytes(pub[33:])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if len(sig) != 64 {
		t.Fatalf("signature length %d", len(sig))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("JWT signature does not verify")
	}
	claimsRaw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestSendDeliversDecryptablePush(t *testing.T) {
	sub := newSubscriber(t)
	keys, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"v":1,"type":"test","sent":"2026-11-27T10:00:00.000Z","part":[1,1],"items":[]}`)
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		for k, want := range map[string]string{
			"TTL":              "300",
			"Urgency":          "high",
			"Content-Encoding": "aes128gcm",
		} {
			if got := r.Header.Get(k); got != want {
				t.Errorf("header %s = %q, want %q", k, got, want)
			}
		}
		claims := verifyVAPID(t, r.Header.Get("Authorization"), keys.PublicKey())
		if claims["aud"] != srvURL {
			t.Errorf("aud = %v, want %s", claims["aud"], srvURL)
		}
		if claims["sub"] != "mailto:ops@example.org" {
			t.Errorf("sub = %v", claims["sub"])
		}
		if exp, _ := claims["exp"].(float64); int64(exp) != now.Add(12*time.Hour).Unix() {
			t.Errorf("exp = %v", claims["exp"])
		}
		body, _ := io.ReadAll(r.Body)
		got, err := Decrypt(body, sub.priv, sub.auth)
		if err != nil {
			t.Errorf("decrypt: %v", err)
		} else if !bytes.Equal(got, plain) {
			t.Errorf("plaintext = %s", got)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	srvURL = srv.URL

	s := NewSender(keys, "mailto:ops@example.org")
	s.Now = func() time.Time { return now }
	res := s.Send(context.Background(), sub.device(srv.URL+"/push/abc"), plain, Options{TTL: 5 * time.Minute, Urgency: UrgencyHigh})
	if res.Class != OK || res.Status != http.StatusCreated {
		t.Fatalf("result %+v", res)
	}
}

func TestSendClassification(t *testing.T) {
	sub := newSubscriber(t)
	keys, _ := GenerateVAPIDKeys()
	s := NewSender(keys, "mailto:ops@example.org")
	cases := map[int]Class{
		200: OK, 201: OK, 404: Gone, 410: Gone, 429: Transient, 500: Transient,
		503: Transient, 400: Permanent, 401: Permanent, 403: Permanent, 413: Permanent,
	}
	for status, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		}))
		res := s.Send(context.Background(), sub.device(srv.URL), []byte("{}"), Options{TTL: time.Minute})
		srv.Close()
		if res.Class != want || res.Status != status {
			t.Errorf("status %d: got %v/%d, want %v", status, res.Class, res.Status, want)
		}
	}
	// Network error.
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if res := s.Send(context.Background(), sub.device(url), []byte("{}"), Options{}); res.Class != Transient || res.StatusLabel() != "error" {
		t.Errorf("network error: %+v", res)
	}
}

func TestVAPIDPrivateKeyRoundTrip(t *testing.T) {
	k1, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	priv := k1.PrivateKey()
	k2, err := ParseVAPIDPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if k1.PublicKey() != k2.PublicKey() || k2.PrivateKey() != priv {
		t.Fatal("key changed in the round trip")
	}
	padded := base64.URLEncoding.EncodeToString(k1.private.D.FillBytes(make([]byte, 32)))
	if k3, err := ParseVAPIDPrivateKey(" " + padded + "\n"); err != nil || k3.PublicKey() != k1.PublicKey() {
		t.Fatalf("padded key: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(k1.PublicKey())
	if len(raw) != 65 || raw[0] != 4 {
		t.Fatalf("public key is not an uncompressed point: %d bytes", len(raw))
	}
	// The parsed key must sign verifiable tokens.
	h, err := k2.Authorization("https://push.example.org/x", "mailto:a@b", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c := verifyVAPID(t, h, k1.PublicKey()); c["aud"] != "https://push.example.org" {
		t.Fatalf("aud = %v", c["aud"])
	}

	n := elliptic.P256().Params().N.FillBytes(make([]byte, 32))
	for name, s := range map[string]string{
		"empty":     "",
		"not b64":   "!!!!",
		"short":     base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
		"long":      base64.RawURLEncoding.EncodeToString(make([]byte, 33)),
		"zero":      base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"order (N)": base64.RawURLEncoding.EncodeToString(n),
	} {
		if _, err := ParseVAPIDPrivateKey(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestRFC8291Vector decrypts the example message from RFC 8291 Appendix A,
// which shares the key derivation with Encrypt.
func TestRFC8291Vector(t *testing.T) {
	b64 := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	uaPriv, err := ecdh.P256().NewPrivateKey(b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes()); got != "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4" {
		t.Fatalf("ua_public mismatch: %s", got)
	}
	auth := b64("BTBZMqHH6r4Tts7J_aSIgg")
	body := b64("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")
	got, err := Decrypt(body, uaPriv, auth)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "When I grow up, I want to be a watermelon" {
		t.Fatalf("plaintext = %q", got)
	}
}

func TestSendTopicRetryAfterAndRedirect(t *testing.T) {
	sub := newSubscriber(t)
	keys, _ := GenerateVAPIDKeys()
	s := NewSender(keys, "mailto:ops@example.org")
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	var topic string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/topic":
			topic = r.Header.Get("Topic")
			w.WriteHeader(http.StatusCreated)
		case "/busy":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/busy-date":
			w.Header().Set("Retry-After", now.Add(time.Minute).Format(http.TimeFormat))
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/redirect":
			http.Redirect(w, r, "/topic", http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()

	if res := s.Send(context.Background(), sub.device(srv.URL+"/topic"), []byte("{}"), Options{Topic: "heartbeat"}); res.Class != OK || topic != "heartbeat" {
		t.Errorf("topic: %+v, header %q", res, topic)
	}
	if res := s.Send(context.Background(), sub.device(srv.URL+"/topic"), []byte("{}"), Options{Topic: "not valid!"}); res.Class != Permanent {
		t.Errorf("invalid topic: %+v", res)
	}
	if res := s.Send(context.Background(), sub.device(srv.URL+"/busy"), []byte("{}"), Options{}); res.Class != Transient || res.RetryAfter != 2*time.Minute {
		t.Errorf("retry-after seconds: %+v", res)
	}
	if res := s.Send(context.Background(), sub.device(srv.URL+"/busy-date"), []byte("{}"), Options{}); res.Class != Transient || res.RetryAfter != time.Minute {
		t.Errorf("retry-after date: %+v", res)
	}
	topic = ""
	if res := s.Send(context.Background(), sub.device(srv.URL+"/redirect"), []byte("{}"), Options{}); res.Class != Permanent || res.Status != http.StatusTemporaryRedirect || topic != "" {
		t.Errorf("redirect followed or misclassified: %+v", res)
	}
}
