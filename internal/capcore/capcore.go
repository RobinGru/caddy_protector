// Package capcore is a native Go port of the server side of Cap's capjs-core
// 0.1.25 (format 2, protocols "hashwx" and "instrumentation" at obfuscation
// level 2). Tokens and challenges are byte-compatible with the original so
// that capjs-core can validate tokens minted here and vice versa (see
// tools/capvectors).
//
// Behavior analysis and AI-agent detection (evaluate_behavior.go) run with
// the instrumentation protocol; Web Bot Auth verification, rsw and the legacy
// sha256-pow formats are out of scope. Protocols are pluggable (see protocol.go).
package capcore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Reason strings, identical to capjs-core unless noted.
const (
	ReasonMissingToken     = "missing_token"
	ReasonMissingSolutions = "missing_solutions"
	ReasonInvalidToken     = "invalid_token"
	ReasonScopeMismatch    = "scope_mismatch"
	ReasonExpired          = "expired"
	ReasonInvalidSolutions = "invalid_solutions"
	ReasonInvalidSolution  = "invalid_solution"
	ReasonAlreadyRedeemed  = "already_redeemed"

	// ReasonNonceStoreFull is specific to this port: the replay store is at
	// capacity, so the token cannot be recorded. Handlers should answer 503/429.
	ReasonNonceStoreFull = "nonce_store_full"
	// ReasonInternal is specific to this port: the Hasher failed (cancelled
	// context, pool shut down, ...). Result.Err carries the cause.
	ReasonInternal = "internal_error"
)

const (
	// maxTokenLen bounds the token before any crypto work. A format-2 token
	// with the maximum 64 hashwx entries is about 15 KiB.
	maxTokenLen = 32 * 1024

	defaultChallengeTTL = 10 * time.Minute
	defaultTokenTTL     = 20 * time.Minute
	minSecretLen        = 16
)

// Config configures a Server. Zero values select the documented defaults.
type Config struct {
	Secret        []byte        // already-derived key, >= 16 bytes required
	Difficulty    uint64        // total hashwx difficulty, default 400000, max 1e9
	Count         int           // sub-challenges, default 4, max 64
	NoncesPerHash int           // default 65536, max 1048576
	ChallengeTTL  time.Duration // default 10m
	// Rand is the randomness source for challenges, nonces and IVs. Default
	// crypto/rand; inject a deterministic reader in tests only.
	Rand io.Reader
	// Instrumentation adds the "instrumentation" protocol (client-side browser
	// checks, appended after hashwx) to every challenge. Its failures reject
	// the redeem, as in capjs-core.
	Instrumentation bool
	// BlockAutomatedBrowsers rejects redeems whose instrumentation detected
	// automation (Reason instr_automated_browser). Off, detections only appear
	// in Result.RiskFlags and Result.BlockedBy. Requires Instrumentation.
	BlockAutomatedBrowsers bool
	// Behavior sets the policy of the behavior analysis and agent detection,
	// which always run with Instrumentation (fixed: requireInteraction off,
	// threshold 0.75, no strict mode, no verified-agent exemption). Requires
	// Instrumentation unless zero.
	Behavior BehaviorPolicy
	// BehaviorReplay records trace digests to flag replayed traces. Optional:
	// without it no replay check happens. A full store fails open
	// (flag bh_replay_unchecked). Use a store separate from the nonce store.
	BehaviorReplay BehaviorReplayStore
	// TokenTTL is the validity reported in Result.Expires after a successful
	// redeem (capjs-core's tokenTtlMs). Default 20m. Addition to the contract.
	TokenTTL time.Duration
}

// Challenge is the Cap format-2 challenge object sent to the widget.
type Challenge struct {
	Token      string          `json:"token"`
	Format     int             `json:"format"`
	Challenges []ChallengeSpec `json:"challenges"`
	Expires    int64           `json:"expires"` // Unix milliseconds
	// Behavior is true when the token carries a behavior policy (upstream
	// `behavior`), i.e. with Instrumentation.
	Behavior bool `json:"behavior,omitempty"`
}

// ChallengeSpec is one sub-challenge.
type ChallengeSpec struct {
	Protocol string `json:"protocol"`
	Payload  any    `json:"payload"`
}

// Solution is one element of RedeemRequest.Solutions. It decodes any JSON
// value: non-objects are kept as Valid == false so that Redeem can answer
// "invalid_solution" at the same point capjs-core does. The fields hold the
// raw JSON of the keys the protocols read: nonce (hashwx) and instr, error,
// timeout, blocked (instrumentation).
type Solution struct {
	Nonce   json.RawMessage
	Instr   json.RawMessage
	Error   json.RawMessage
	Timeout json.RawMessage
	Blocked json.RawMessage
	valid   bool
}

// NewSolution builds a well-formed solution object from a raw JSON nonce
// (e.g. `"123"`).
func NewSolution(nonce json.RawMessage) Solution { return Solution{Nonce: nonce, valid: true} }

// UnmarshalJSON implements json.Unmarshaler.
func (s *Solution) UnmarshalJSON(data []byte) error {
	*s = Solution{}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return nil
	}
	// A map keeps key matching case-sensitive like JavaScript; struct tags
	// would also match "Nonce". Duplicate keys: last one wins (as in JS).
	var o map[string]json.RawMessage
	if err := json.Unmarshal(data, &o); err != nil {
		return err
	}
	s.Nonce, s.Instr, s.Error, s.Timeout, s.Blocked, s.valid =
		o["nonce"], o["instr"], o["error"], o["timeout"], o["blocked"], true
	return nil
}

// RedeemRequest is the decoded redeem body (see DecodeRedeemRequest).
// Solutions == nil means the field was missing, null or not an array
// ("missing_solutions").
type RedeemRequest struct {
	Token     string     `json:"token"`
	Solutions []Solution `json:"solutions"`
	// State is the opaque caller-defined "state" field, passed through
	// unchanged ("" when missing or not a string). Redeem ignores it.
	State string `json:"state"`
	// Hints are request header values for agent detection, filled by the
	// caller from the redeem HTTP request (never from the body).
	Hints Hints `json:"-"`
}

// ReasonInvalidBody is returned by callers when DecodeRedeemRequest fails.
const ReasonInvalidBody = "invalid_body"

// ErrInvalidBody means the redeem body is not a JSON object.
var ErrInvalidBody = errors.New("capcore: redeem body is not a JSON object")

// ErrTooManySolutions means the "solutions" array has more elements than any
// challenge this package mints can have (maxHashwxCount hashwx entries plus
// the instrumentation entry). Callers answer it as invalid_solutions.
var ErrTooManySolutions = errors.New("capcore: too many solutions")

// maxSolutions is the largest valid solutions count.
const maxSolutions = maxHashwxCount + 1

// DecodeRedeemRequest decodes a redeem body with capjs-core's leniency: extra
// fields are ignored ("state" is passed through), a non-string token yields an empty token
// (-> missing_token) and a non-array "solutions" yields nil (->
// missing_solutions). Only a body that is not a JSON object fails
// (-> invalid_body). Arrays as top-level value are rejected too (upstream
// reports missing_token for them). The solutions array is decoded element by
// element and aborts with ErrTooManySolutions after maxSolutions elements, so
// a body of many tiny elements cannot force a large allocation. Callers must
// bound len(data) beforehand.
func DecodeRedeemRequest(data []byte) (RedeemRequest, error) {
	var raw map[string]json.RawMessage // case-sensitive keys, like JS
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return RedeemRequest{}, ErrInvalidBody
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return RedeemRequest{}, ErrInvalidBody
	}
	var req RedeemRequest
	if len(raw["token"]) > 0 && raw["token"][0] == '"' {
		if err := json.Unmarshal(raw["token"], &req.Token); err != nil {
			return RedeemRequest{}, ErrInvalidBody
		}
	}
	if len(raw["state"]) > 0 && raw["state"][0] == '"' {
		if err := json.Unmarshal(raw["state"], &req.State); err != nil {
			return RedeemRequest{}, ErrInvalidBody
		}
	}
	if len(raw["solutions"]) > 0 && raw["solutions"][0] == '[' {
		sols, err := decodeSolutions(raw["solutions"])
		if err != nil {
			return RedeemRequest{}, err
		}
		req.Solutions = sols
	}
	return req, nil
}

// decodeSolutions streams a JSON array of solutions (already validated as
// well-formed JSON) and stops after maxSolutions elements.
func decodeSolutions(data json.RawMessage) ([]Solution, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil { // '['
		return nil, ErrInvalidBody
	}
	sols := []Solution{}
	for dec.More() {
		if len(sols) >= maxSolutions {
			return nil, ErrTooManySolutions
		}
		var sol Solution
		if err := dec.Decode(&sol); err != nil {
			return nil, ErrInvalidBody
		}
		sols = append(sols, sol)
	}
	return sols, nil
}

// Result is the outcome of Redeem.
type Result struct {
	Success bool
	Reason  string    // capjs-core reason string when !Success
	Expires time.Time // now + TokenTTL when Success
	Err     error     // internal errors only (Reason == ReasonInternal)
	// RiskFlags are the non-gating detection flags of the instrumentation
	// protocol (upstream order), set on success.
	RiskFlags []string
	// BlockedBy lists the failed gating detection checks. On success they were
	// detected but BlockAutomatedBrowsers is off; with Reason
	// instr_automated_browser they caused the rejection.
	BlockedBy []string
	// Behavior is the behavior verdict (set on success, and on the rejections
	// behavior_agent, behavior_automated, behavior_no_interaction and
	// behavior_missing). Nil when the token carries no behavior policy.
	Behavior *Behavior
	// Agent is the AI-agent summary, nil when no evidence was found.
	Agent *Agent
}

// Server mints and redeems challenges. It has no global state; time is passed
// into every call and randomness comes from Config.Rand.
type Server struct {
	cfg       Config
	store     NonceStore
	random    io.Reader
	protocols []protocol          // mint order
	byName    map[string]protocol // verification dispatch
}

// New validates cfg, applies defaults and returns a Server.
func New(cfg Config, h Hasher, store NonceStore) (*Server, error) {
	if len(cfg.Secret) < minSecretLen {
		return nil, fmt.Errorf("capcore: secret must be at least %d bytes", minSecretLen)
	}
	if h == nil || store == nil {
		return nil, errors.New("capcore: hasher and nonce store are required")
	}
	if cfg.Difficulty == 0 {
		cfg.Difficulty = defaultHashwxDifficulty
	}
	if cfg.Count == 0 {
		cfg.Count = defaultHashwxCount
	}
	if cfg.NoncesPerHash == 0 {
		cfg.NoncesPerHash = defaultHashwxNoncesPerHash
	}
	if cfg.ChallengeTTL == 0 {
		cfg.ChallengeTTL = defaultChallengeTTL
	}
	if cfg.TokenTTL == 0 {
		cfg.TokenTTL = defaultTokenTTL
	}
	if cfg.Difficulty > maxHashwxDifficulty {
		return nil, fmt.Errorf("capcore: difficulty must be in [1, %d]", maxHashwxDifficulty)
	}
	if cfg.Count < 1 || cfg.Count > maxHashwxCount {
		return nil, fmt.Errorf("capcore: count must be in [1, %d]", maxHashwxCount)
	}
	if cfg.NoncesPerHash < 1 || cfg.NoncesPerHash > maxHashwxNoncesPerHash {
		return nil, fmt.Errorf("capcore: noncesPerHash must be in [1, %d]", maxHashwxNoncesPerHash)
	}
	if cfg.ChallengeTTL < time.Millisecond || cfg.TokenTTL < time.Millisecond {
		return nil, errors.New("capcore: TTLs must be at least 1ms")
	}
	if cfg.BlockAutomatedBrowsers && !cfg.Instrumentation {
		return nil, errors.New("capcore: BlockAutomatedBrowsers requires Instrumentation")
	}
	if cfg.Behavior.BlockAgents < 0 || cfg.Behavior.BlockAgents > 2 {
		return nil, errors.New("capcore: BlockAgents must be 0, 1 or 2")
	}
	if cfg.Behavior != (BehaviorPolicy{}) && !cfg.Instrumentation {
		return nil, errors.New("capcore: Behavior requires Instrumentation")
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	cfg.Secret = bytes.Clone(cfg.Secret)
	s := &Server{cfg: cfg, store: store, random: cfg.Rand, protocols: newProtocols(cfg, h)}
	s.byName = make(map[string]protocol, len(s.protocols))
	for _, p := range s.protocols {
		s.byName[p.Name()] = p
	}
	return s, nil
}

// tokenPayload is the JWT payload; field order matches capjs-core's object
// literal ({f,n,exp,iat,ev,sk,bh}).
type tokenPayload struct {
	F   int             `json:"f"`
	N   string          `json:"n"`
	Exp int64           `json:"exp"`
	Iat int64           `json:"iat"`
	EV  string          `json:"ev"`
	SK  string          `json:"sk,omitempty"`
	BH  *behaviorPolicy `json:"bh,omitempty"`
}

type evPlaintext struct {
	Expected []any `json:"expected"`
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Challenge mints a format-2 challenge (hashwx, plus instrumentation if
// enabled) bound to scope.
func (s *Server) Challenge(scope string, now time.Time) (Challenge, error) {
	iat := now.UnixMilli()
	exp := iat + s.cfg.ChallengeTTL.Milliseconds()

	ev := evPlaintext{}
	out := Challenge{Format: 2, Expires: exp}
	for _, p := range s.protocols {
		entries, err := p.Mint(mintEnv{random: s.random, now: now, exp: exp})
		if err != nil {
			return Challenge{}, err
		}
		for _, e := range entries {
			ev.Expected = append(ev.Expected, e.Expected)
			out.Challenges = append(out.Challenges, ChallengeSpec{Protocol: p.Name(), Payload: e.Payload})
		}
	}
	evJSON, err := marshalNoEscape(ev)
	if err != nil {
		return Challenge{}, err
	}
	blob, err := encryptGCM(evJSON, s.cfg.Secret, gcmInfoFormat2, s.random)
	if err != nil {
		return Challenge{}, err
	}
	nonce, err := randomHex(s.random, 16)
	if err != nil {
		return Challenge{}, err
	}
	var bh *behaviorPolicy
	if s.cfg.Instrumentation {
		bh = newBehaviorPolicy(s.cfg.Behavior)
	}
	payload, err := marshalNoEscape(tokenPayload{F: 2, N: nonce, Exp: exp, Iat: iat, EV: blob, SK: scope, BH: bh})
	if err != nil {
		return Challenge{}, err
	}
	out.Behavior = bh != nil
	out.Token = jwtSign(payload, s.cfg.Secret)
	return out, nil
}

func fail(reason string) Result { return Result{Reason: reason} }

// Redeem validates a redeem request for scope. The order of checks and the
// reason strings follow capjs-core validateChallenge/validateChallengeV2:
// missing_token, missing_solutions, invalid_token, scope_mismatch, expired,
// invalid_token (ev), invalid_solutions (count), invalid_solution (first
// failing entry), then replay consumption (already_redeemed), then the
// instrumentation entries (instr_* reasons).
//
// Differences: scope is always enforced (a token minted for scope "" only
// redeems for scope ""); non-format-2 tokens yield invalid_token; tokens
// longer than 32 KiB yield invalid_token before any crypto work.
func (s *Server) Redeem(ctx context.Context, scope string, req RedeemRequest, now time.Time) Result {
	if req.Token == "" {
		return fail(ReasonMissingToken)
	}
	if req.Solutions == nil {
		return fail(ReasonMissingSolutions)
	}
	if len(req.Token) > maxTokenLen {
		return fail(ReasonInvalidToken)
	}
	payloadJSON, ok := jwtVerify(req.Token, s.cfg.Secret)
	if !ok {
		return fail(ReasonInvalidToken)
	}
	var payload tokenPayload
	if err := json.Unmarshal(payloadJSON, &payload); err != nil || payload.F != 2 {
		return fail(ReasonInvalidToken)
	}
	if payload.SK != scope {
		return fail(ReasonScopeMismatch)
	}
	nowMs := now.UnixMilli()
	if payload.Exp == 0 || payload.Exp < nowMs {
		return fail(ReasonExpired)
	}

	evJSON, err := decryptGCM(payload.EV, s.cfg.Secret, gcmInfoFormat2)
	if err != nil {
		return fail(ReasonInvalidToken)
	}
	var ev struct {
		Expected []json.RawMessage `json:"expected"`
	}
	if err := json.Unmarshal(evJSON, &ev); err != nil || ev.Expected == nil {
		return fail(ReasonInvalidToken)
	}
	if len(req.Solutions) != len(ev.Expected) {
		return fail(ReasonInvalidSolutions)
	}

	var deferred []deferredEntry
	for i, e := range ev.Expected {
		sol := req.Solutions[i]
		if !sol.valid {
			return fail(ReasonInvalidSolution)
		}
		d, good, err := s.verifyEntry(ctx, e, sol)
		if err != nil {
			return Result{Reason: ReasonInternal, Err: err}
		}
		if !good {
			return fail(ReasonInvalidSolution)
		}
		if d != nil {
			deferred = append(deferred, *d)
		}
	}

	sig, ok := jwtSigHex(req.Token)
	if !ok {
		return fail(ReasonInvalidToken)
	}
	// The token stays redeemable through the whole millisecond payload.Exp, so
	// the replay record must outlive it by one more millisecond.
	ttl := time.Duration(payload.Exp-nowMs+1) * time.Millisecond
	consumed, full := s.store.TryConsume(sig, ttl, now)
	if full {
		return fail(ReasonNonceStoreFull)
	}
	if !consumed {
		return fail(ReasonAlreadyRedeemed)
	}

	return s.finishRedeem(deferred, payload, req, now)
}

// finishRedeem verifies the protocols that capjs-core handles after the
// replay nonce was consumed (instrumentation, then the behavior step); a
// rejection burns the challenge, like upstream.
func (s *Server) finishRedeem(deferred []deferredEntry, payload tokenPayload, req RedeemRequest, now time.Time) Result {
	res := Result{Success: true, Expires: now.Add(s.cfg.TokenTTL)}
	var trace map[string]any
	var bound *boundAgent
	for _, d := range deferred {
		v := d.p.VerifyAfterConsume(d.expected, d.sol, now)
		if v.Reason != "" {
			return Result{Reason: v.Reason, BlockedBy: v.BlockedBy}
		}
		res.RiskFlags = append(res.RiskFlags, v.RiskFlags...)
		res.BlockedBy = v.BlockedBy
		trace = v.Trace
		if v.Bound != nil {
			bound = v.Bound
		}
	}

	if payload.BH != nil {
		out := s.evaluateBehavior(*payload.BH, trace, payload.Exp, req.Hints, bound, now)
		if out.reason != "" {
			return Result{Reason: out.reason, Behavior: out.behavior, Agent: out.agent}
		}
		res.Behavior, res.Agent = out.behavior, out.agent
		res.RiskFlags = append(res.RiskFlags, out.flags...)
		return res
	}
	// Token without behavior policy: agent evidence of the bound codes and
	// the request headers only.
	var evidence []agentEvidence
	if bound != nil {
		evidence = agentFromCodes(bound.All)
	}
	evidence = append(evidence, agentFromHeaders(req.Hints)...)
	if len(evidence) > 0 {
		res.Agent = summarizeAgent(evidence)
		if res.Agent.Detected {
			res.RiskFlags = append(res.RiskFlags, "agent:"+res.Agent.Name)
		}
	}
	return res
}

// deferredEntry is a solution whose verification waits for the replay check.
type deferredEntry struct {
	p        postConsumeVerifier
	expected json.RawMessage
	sol      Solution
}

// verifyEntry dispatches on the protocol name of the expected entry. A
// protocol this Server does not run cannot have been minted by it and fails as
// invalid_solution (upstream does the same for unknown protocols). Proof-of-
// work protocols are verified here; for a postConsumeVerifier the entry is
// returned for verification after the replay check.
func (s *Server) verifyEntry(ctx context.Context, expected json.RawMessage, sol Solution) (*deferredEntry, bool, error) {
	name, ok := expectedProtocol(expected)
	if !ok {
		return nil, false, nil
	}
	p, ok := s.byName[name]
	if !ok {
		return nil, false, nil
	}
	switch v := p.(type) {
	case preConsumeVerifier:
		good, err := v.Verify(ctx, expected, sol)
		return nil, good, err
	case postConsumeVerifier:
		return &deferredEntry{p: v, expected: expected, sol: sol}, true, nil
	}
	return nil, false, nil
}

// expectedProtocol returns the protocol name of an expected entry; ok is false
// for malformed input.
func expectedProtocol(expected json.RawMessage) (name string, ok bool) {
	var h expectedHeader
	if json.Unmarshal(expected, &h) != nil {
		return "", false
	}
	return h.Protocol, true
}
