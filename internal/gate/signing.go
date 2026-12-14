package gate

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/zeebo/blake3"
)

const (
	returnStateVersion  = 1
	returnStateValidFor = 15 * time.Minute
)

type returnStateClaims struct {
	Version    int    `json:"v"`
	ReturnPath string `json:"return_to"`
	ExpiresAt  int64  `json:"exp"`
}

// SafeReturnPath normalises a local return path (with optional query) and
// falls back to "/" for anything that is not a same-origin absolute path.
func SafeReturnPath(returnPath string) string {
	if returnPath == "" || returnPath[0] != '/' || strings.HasPrefix(returnPath, "//") || hasBackslashOrControl(returnPath) {
		return "/"
	}
	rawPath, query, hasQuery := strings.Cut(returnPath, "?")
	hasTrailingSlash := len(rawPath) > 1 && rawPath[len(rawPath)-1] == '/'
	cleanPath := path.Clean(rawPath)
	if cleanPath == "." || !strings.HasPrefix(cleanPath, "/") {
		return "/"
	}
	// path.Clean drops the trailing slash; restore it.
	if hasTrailingSlash && cleanPath[len(cleanPath)-1] != '/' {
		cleanPath += "/"
	}
	if hasQuery {
		return cleanPath + "?" + query
	}
	return cleanPath
}

// hasBackslashOrControl reports a backslash (treated as "/" by browsers) or
// an ASCII control character (incl. DEL).
func hasBackslashOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '\\' || c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// NewReturnState signs the (sanitised) return path into an opaque state value
// that the redeem request must echo.
func (g *Gate) NewReturnState(returnPath string) (string, error) {
	return signValue(returnStateClaims{
		Version:    returnStateVersion,
		ReturnPath: SafeReturnPath(returnPath),
		ExpiresAt:  g.now().Add(returnStateValidFor).Unix(),
	}, g.returnStateKey)
}

// errStateExpired marks a correctly signed return state whose validity passed.
var errStateExpired = errors.New("return_state ist abgelaufen")

func (g *Gate) verifyReturnState(raw string, now time.Time) (returnStateClaims, error) {
	var claims returnStateClaims
	if err := verifySignedValue(raw, g.returnStateKey, &claims); err != nil {
		return returnStateClaims{}, err
	}
	if claims.Version != returnStateVersion {
		return returnStateClaims{}, errors.New("unerwartete Return-State-Version")
	}
	if claims.ExpiresAt <= now.Unix() {
		return returnStateClaims{}, errStateExpired
	}
	if claims.ReturnPath == "" || SafeReturnPath(claims.ReturnPath) == "/" && claims.ReturnPath != "/" {
		return returnStateClaims{}, errors.New("return_state enthält ungültiges return_to")
	}
	return claims, nil
}

func signValue(payload any, key []byte) (string, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	payloadPart := base64.RawURLEncoding.EncodeToString(payloadJSON)
	mac, err := keyedMAC(key, []byte(payloadPart))
	if err != nil {
		return "", err
	}
	return payloadPart + "." + base64.RawURLEncoding.EncodeToString(mac), nil
}

func verifySignedValue(raw string, key []byte, out any) error {
	payloadPart, macPart, ok := strings.Cut(raw, ".")
	if !ok || payloadPart == "" || macPart == "" {
		return errors.New("signierter Wert hat ungültiges Format")
	}
	expectedMAC, err := keyedMAC(key, []byte(payloadPart))
	if err != nil {
		return err
	}
	mac, err := base64.RawURLEncoding.Strict().DecodeString(macPart)
	if err != nil {
		return fmt.Errorf("MAC konnte nicht dekodiert werden: %w", err)
	}
	if subtle.ConstantTimeCompare(expectedMAC, mac) != 1 {
		return errors.New("MAC ist ungültig")
	}
	payloadJSON, err := base64.RawURLEncoding.Strict().DecodeString(payloadPart)
	if err != nil {
		return fmt.Errorf("die Nutzdaten konnten nicht dekodiert werden: %w", err)
	}
	if err := json.Unmarshal(payloadJSON, out); err != nil {
		return fmt.Errorf("die Nutzdaten konnten nicht dekodiert werden: %w", err)
	}
	return nil
}

func keyedMAC(key, data []byte) ([]byte, error) {
	hasher, err := blake3.NewKeyed(key)
	if err != nil {
		return nil, err
	}
	if _, err := hasher.Write(data); err != nil {
		return nil, err
	}
	return hasher.Sum(nil), nil
}
