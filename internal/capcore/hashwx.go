package capcore

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
)

// Port of capjs-core 0.1.25 hashwx.js (mintHashwxChallenges,
// verifyHashwxSolution). Limits are identical to upstream.
const (
	protocolHashwx = "hashwx"

	hashwxChallengeSize = 32

	// Upstream defaults (DEFAULT_HASHWX_*), except difficulty (ours: 400000).
	defaultHashwxNoncesPerHash = 65536
	defaultHashwxCount         = 4
	defaultHashwxDifficulty    = 400000

	maxHashwxDifficulty    = 1_000_000_000
	maxHashwxNoncesPerHash = 1_048_576
	maxHashwxCount         = 64

	// maxSafeInteger is JavaScript's Number.MAX_SAFE_INTEGER.
	maxSafeInteger = 1<<53 - 1
)

// Hasher computes hashwx_exec(hashwx_make(seed), nonce).
type Hasher interface {
	Hash(ctx context.Context, seed [32]byte, nonce uint64) (uint64, error)
}

// hashwxProtocol implements protocol for "hashwx".
type hashwxProtocol struct {
	hasher        Hasher
	difficulty    uint64
	count         int
	noncesPerHash int
}

func (hashwxProtocol) Name() string { return protocolHashwx }

// hashwxSpec is the challenge payload sent to the client ({c,d,n}).
type hashwxSpec struct {
	C string `json:"c"`
	D uint64 `json:"d"`
	N uint64 `json:"n"`
}

// hashwxExpected is the entry stored in `ev.expected`. Field order matches
// upstream's `{ protocol: "hashwx", ...expected }`.
type hashwxExpected struct {
	Protocol string `json:"protocol"`
	C        string `json:"c"`
	D        uint64 `json:"d"`
	N        uint64 `json:"n"`
}

// hashwxExpectedIn is the decoding side of hashwxExpected. D and N are
// json.Number so non-integral values can be rejected like upstream does.
type hashwxExpectedIn struct {
	Protocol string      `json:"protocol"`
	C        string      `json:"c"`
	D        json.Number `json:"d"`
	N        json.Number `json:"n"`
}

// nonNegative converts a validated (New rejects < 1) config int to uint64;
// negative values cannot occur and map to 0.
func nonNegative(v int) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// perChallengeDifficulty mirrors Math.max(1, Math.round(difficulty / count)).
// Math.round rounds halves up, i.e. floor(x + 0.5); the quotient of two small
// integers is exact in float64 at the .5 boundary, so integer math is equal.
func perChallengeDifficulty(difficulty uint64, count int) uint64 {
	c := nonNegative(count)
	if c == 0 {
		return 1
	}
	each := (2*difficulty + c) / (2 * c)
	if each < 1 {
		return 1
	}
	return each
}

// parseNonce mirrors upstream parseNonce for the forms we accept.
//
//   - JSON string: ^[0-9]{1,20}$ and <= 2^64-1 (identical to upstream; leading
//     zeros are accepted there too).
//   - JSON number: upstream accepts any safe integer, including exponent and
//     fraction forms such as 5e0, 1e3 or 5.0 and "-0". Stricter here: only the
//     plain integer literal ^(0|[1-9][0-9]*)$ <= 2^53-1 is accepted.
//
// Everything else (null, bool, object, array, missing) is rejected.
func parseNonce(raw json.RawMessage) (uint64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var digits string
	switch {
	case raw[0] == '"':
		if err := json.Unmarshal(raw, &digits); err != nil {
			return 0, false
		}
		if len(digits) < 1 || len(digits) > 20 || !allDigits(digits) {
			return 0, false
		}
	case raw[0] >= '0' && raw[0] <= '9':
		digits = string(raw)
		if !allDigits(digits) || (len(digits) > 1 && digits[0] == '0') || len(digits) > 16 {
			return 0, false
		}
	default:
		return 0, false
	}
	v, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	if raw[0] != '"' && v > maxSafeInteger {
		return 0, false
	}
	return v, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Mint mirrors mintHashwxChallenges: count sub-challenges with a random
// 32-byte c, d = max(1, round(difficulty/count)) and n = noncesPerHash.
func (p hashwxProtocol) Mint(env mintEnv) ([]mintedEntry, error) {
	each := perChallengeDifficulty(p.difficulty, p.count)
	out := make([]mintedEntry, p.count)
	for i := range out {
		c, err := randomHex(env.random, hashwxChallengeSize)
		if err != nil {
			return nil, err
		}
		n := nonNegative(p.noncesPerHash)
		out[i] = mintedEntry{
			Payload: hashwxSpec{C: c, D: each, N: n},
			Expected: hashwxExpected{
				Protocol: protocolHashwx, C: c, D: each, N: n,
			},
		}
	}
	return out, nil
}

// hashwxSeed = SHA-256(challenge || u64le(block)).
func hashwxSeed(challenge []byte, block uint64) [32]byte {
	var buf [hashwxChallengeSize + 8]byte
	copy(buf[:], challenge)
	binary.LittleEndian.PutUint64(buf[hashwxChallengeSize:], block)
	return sha256.Sum256(buf[:])
}

// errInternal marks Hasher failures (not a bad solution).
var errInternal = errors.New("capcore: hasher failure")

// decodeHashwxExpected parses a stored expected entry; ok is false for
// malformed input (an invalid solution, not an internal failure).
func decodeHashwxExpected(raw json.RawMessage) (e hashwxExpectedIn, ok bool) {
	return e, json.Unmarshal(raw, &e) == nil
}

// decodeHashwxChallenge decodes the hex challenge; ok is false if it is
// malformed or has the wrong length.
func decodeHashwxChallenge(c string) ([]byte, bool) {
	b, err := hex.DecodeString(c)
	return b, err == nil && len(c) == hashwxChallengeSize*2
}

// Verify mirrors verifyHashwxSolution. A (false, nil) result is an invalid
// solution; a non-nil error is an internal (Hasher) failure.
func (p hashwxProtocol) Verify(ctx context.Context, expected json.RawMessage, sol Solution) (bool, error) {
	e, ok := decodeHashwxExpected(expected)
	if !ok {
		return false, nil
	}
	challenge, ok := decodeHashwxChallenge(e.C)
	if !ok {
		return false, nil
	}
	n, ok := integerInRange(e.N, 1, maxHashwxNoncesPerHash)
	if !ok {
		return false, nil
	}
	// Upstream: BigInt(d) throws for non-integers (false) and d <= 0 throws.
	d, ok := integerInRange(e.D, 1, math.MaxInt64)
	if !ok {
		return false, nil
	}
	nonce, ok := parseNonce(sol.Nonce)
	if !ok {
		return false, nil
	}
	target := math.MaxUint64 / d
	seed := hashwxSeed(challenge, nonce/n)
	got, err := p.hasher.Hash(ctx, seed, nonce)
	if err != nil {
		return false, errors.Join(errInternal, err)
	}
	return got <= target, nil
}

// integerInRange parses a decrypted JSON number that must be an integer.
func integerInRange(v json.Number, lo, hi uint64) (uint64, bool) {
	s := string(v)
	if s == "" || !allDigits(s) {
		return 0, false
	}
	x, err := strconv.ParseUint(s, 10, 64)
	if err != nil || x < lo || x > hi {
		return 0, false
	}
	return x, true
}
