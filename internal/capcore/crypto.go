package capcore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// Byte-compatible ports of capjs-core 0.1.25 crypto.js (jwtSign, jwtVerify,
// jwtSigHex, encryptGcm, decryptGcm).

const (
	// jwtHeaderJSON is the fixed header capjs-core emits.
	jwtHeaderJSON = `{"alg":"HS256","typ":"JWT"}`
	// gcmInfoFormat2 is the HMAC info string deriving the AES key for `ev`.
	gcmInfoFormat2 = "cap:fmt2-v1"

	gcmIVSize  = 12
	gcmTagSize = 16
)

var (
	b64 = base64.RawURLEncoding

	jwtHeaderB64 = b64.EncodeToString([]byte(jwtHeaderJSON))
)

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// jwtSign returns the compact HS256 JWT for the given payload JSON.
func jwtSign(payloadJSON []byte, secret []byte) string {
	sigInput := jwtHeaderB64 + "." + b64.EncodeToString(payloadJSON)
	return sigInput + "." + b64.EncodeToString(hmacSHA256(secret, sigInput))
}

// jwtVerify checks structure, header, canonical signature encoding and the
// HMAC in constant time and returns the payload JSON.
//
// Stricter than upstream: the header must equal the fixed header exactly
// (upstream only authenticates it) and the payload segment must be canonical
// unpadded base64url (Node's decoder silently skips invalid characters).
func jwtVerify(token string, secret []byte) ([]byte, bool) {
	if token == "" {
		return nil, false
	}
	first := strings.IndexByte(token, '.')
	if first < 1 {
		return nil, false
	}
	last := strings.LastIndexByte(token, '.')
	if last == first {
		return nil, false
	}
	if strings.IndexByte(token[first+1:], '.') != last-first-1 {
		return nil, false
	}
	if token[:first] != jwtHeaderB64 {
		return nil, false
	}

	sigInput := token[:last]
	expected := hmacSHA256(secret, sigInput)
	sigB64 := token[last+1:]
	// Canonical check first: sigB64 must be exactly the encoding of the
	// expected signature. Equivalent to upstream's decode+compare plus
	// canonical re-encode check, and still constant-time in the secret-derived
	// value.
	actual, err := b64.Strict().DecodeString(sigB64)
	if err != nil || !hmac.Equal(expected, actual) {
		return nil, false
	}
	payload, err := b64.Strict().DecodeString(token[first+1 : last])
	if err != nil {
		return nil, false
	}
	return payload, true
}

// jwtSigHex returns the signature segment as lower-case hex (the replay key).
func jwtSigHex(token string) (string, bool) {
	last := strings.LastIndexByte(token, '.')
	if last == -1 {
		return "", false
	}
	sig, err := b64.Strict().DecodeString(token[last+1:])
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(sig), true
}

func gcmForInfo(secret []byte, info string) (cipher.AEAD, error) {
	block, err := aes.NewCipher(hmacSHA256(secret, info))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptGCM returns base64url(iv[12] || tag[16] || ciphertext).
func encryptGCM(plaintext, secret []byte, info string, random io.Reader) (string, error) {
	aead, err := gcmForInfo(secret, info)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcmIVSize)
	if _, err := io.ReadFull(random, iv); err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, iv, plaintext, nil) // ciphertext || tag
	ct, tag := sealed[:len(sealed)-gcmTagSize], sealed[len(sealed)-gcmTagSize:]
	out := bytes.Join([][]byte{iv, tag, ct}, nil)
	return b64.EncodeToString(out), nil
}

var errGCMBlob = errors.New("capcore: invalid ev blob")

// decryptGCM reverses encryptGCM. Any failure yields errGCMBlob.
func decryptGCM(blob string, secret []byte, info string) ([]byte, error) {
	raw, err := b64.Strict().DecodeString(blob)
	if err != nil || len(raw) < gcmIVSize+gcmTagSize {
		return nil, errGCMBlob
	}
	iv, tag, ct := raw[:gcmIVSize], raw[gcmIVSize:gcmIVSize+gcmTagSize], raw[gcmIVSize+gcmTagSize:]
	aead, err := gcmForInfo(secret, info)
	if err != nil {
		return nil, errGCMBlob
	}
	sealed := make([]byte, 0, len(ct)+len(tag))
	sealed = append(append(sealed, ct...), tag...)
	pt, err := aead.Open(nil, iv, sealed, nil)
	if err != nil {
		return nil, errGCMBlob
	}
	return pt, nil
}

func randomHex(random io.Reader, n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(random, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
