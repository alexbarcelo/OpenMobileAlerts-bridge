// Package webpush implements Web Push message encryption (RFC 8291,
// aes128gcm content coding from RFC 8188), VAPID authentication (RFC 8292)
// and delivery to push service endpoints (RFC 8030).
package webpush

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// RecordSize is the aes128gcm record size advertised in the header. The whole
// payload is always encrypted as a single record.
const RecordSize = 4096

// MaxPlaintext is the largest plaintext that fits in one record
// (record size minus the 16 byte AEAD tag and the 1 byte padding delimiter).
const MaxPlaintext = RecordSize - 16 - 1

const (
	saltLen   = 16
	headerLen = saltLen + 4 + 1 + 65
)

// Encrypt encrypts plaintext for a subscriber identified by its P-256 public
// key (p256dh) and 16 byte authentication secret, producing an aes128gcm
// body as defined by RFC 8291.
func Encrypt(plaintext []byte, uaPublic *ecdh.PublicKey, authSecret []byte) ([]byte, error) {
	return encrypt(rand.Reader, plaintext, uaPublic, authSecret)
}

func encrypt(rnd io.Reader, plaintext []byte, uaPublic *ecdh.PublicKey, authSecret []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, fmt.Errorf("plaintext too large: %d > %d bytes", len(plaintext), MaxPlaintext)
	}
	if len(authSecret) != 16 {
		return nil, errors.New("auth secret must be 16 bytes")
	}
	asPrivate, err := ecdh.P256().GenerateKey(rnd)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rnd, salt); err != nil {
		return nil, err
	}
	asPublic := asPrivate.PublicKey().Bytes()
	cek, nonce, err := deriveKeys(asPrivate, uaPublic, asPublic, uaPublic.Bytes(), authSecret, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// Single (last) record: plaintext followed by the 0x02 delimiter.
	record := make([]byte, 0, len(plaintext)+1)
	record = append(record, plaintext...)
	record = append(record, 0x02)

	out := make([]byte, headerLen, headerLen+len(record)+gcm.Overhead())
	copy(out, salt)
	binary.BigEndian.PutUint32(out[saltLen:], RecordSize)
	out[saltLen+4] = byte(len(asPublic))
	copy(out[saltLen+5:], asPublic)
	return gcm.Seal(out, nonce, record, nil), nil
}

// Decrypt reverses Encrypt using the subscriber's private key. It exists for
// tests and tooling; the bridge itself never decrypts.
func Decrypt(body []byte, uaPrivate *ecdh.PrivateKey, authSecret []byte) ([]byte, error) {
	if len(body) < saltLen+5 {
		return nil, errors.New("body too short")
	}
	salt := body[:saltLen]
	rs := binary.BigEndian.Uint32(body[saltLen:])
	idLen := int(body[saltLen+4])
	if len(body) < saltLen+5+idLen {
		return nil, errors.New("body too short for key id")
	}
	asPublicBytes := body[saltLen+5 : saltLen+5+idLen]
	ciphertext := body[saltLen+5+idLen:]
	if uint32(len(ciphertext)) > rs {
		return nil, errors.New("multi-record bodies are not supported")
	}
	asPublic, err := ecdh.P256().NewPublicKey(asPublicBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid sender key: %w", err)
	}
	uaPublic := uaPrivate.PublicKey()
	cek, nonce, err := deriveKeys(uaPrivate, asPublic, asPublicBytes, uaPublic.Bytes(), authSecret, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	record, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	// Strip padding: trailing zeros, then the delimiter.
	i := len(record) - 1
	for i >= 0 && record[i] == 0 {
		i--
	}
	if i < 0 || record[i] != 0x02 {
		return nil, errors.New("invalid padding delimiter")
	}
	return record[:i], nil
}

// deriveKeys computes the content encryption key and nonce (RFC 8291 §3.4).
// priv/peer is either (as_private, ua_public) or (ua_private, as_public).
func deriveKeys(priv *ecdh.PrivateKey, peer *ecdh.PublicKey, asPublic, uaPublic, authSecret, salt []byte) (cek, nonce []byte, err error) {
	ecdhSecret, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	prkKey, err := hkdf.Extract(sha256.New, ecdhSecret, authSecret)
	if err != nil {
		return nil, nil, err
	}
	keyInfo := make([]byte, 0, 14+len(uaPublic)+len(asPublic))
	keyInfo = append(keyInfo, "WebPush: info\x00"...)
	keyInfo = append(keyInfo, uaPublic...)
	keyInfo = append(keyInfo, asPublic...)
	ikm, err := hkdf.Expand(sha256.New, prkKey, string(keyInfo), 32)
	if err != nil {
		return nil, nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, nil, err
	}
	cek, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, nil, err
	}
	return cek, nonce, nil
}
