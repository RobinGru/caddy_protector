package capcore

import (
	"bytes"
	"encoding/json"
	"time"
)

// Cap protocol "instrumentation" (capjs-core 0.1.25): the challenge payload is
// a generated browser script, the expected entry holds the sealed meta the
// result is verified against (verifyInstr). Failure semantics follow
// capjs-core validateChallengeV2: the entry is verified after the replay nonce
// was consumed and any failure rejects the redeem.
const protocolInstrumentation = "instrumentation"

// Reasons of the instrumentation step (capjs-core), besides the reasons of
// verifyInstr (instr_stale, instr_automated_browser, failed_challenge, ...).
const (
	ReasonInstrCorrupted       = "instr_corrupted"
	ReasonInstrExpired         = "instr_expired"
	ReasonInstrFailed          = "instr_failed"
	ReasonInstrCSPBlocked      = "instr_csp_blocked"
	ReasonInstrNativesTampered = "instr_natives_tampered"
	ReasonInstrEnvFailed       = "instr_env_failed"
	ReasonInstrScriptFailed    = "instr_script_failed"
	// ReasonInstrTimeout is the one technical instrumentation failure: the
	// widget's 20 s limit elapsed, a fresh challenge may succeed.
	ReasonInstrTimeout          = "instr_timeout"
	ReasonInstrMissing          = "instr_missing"
	ReasonInstrAutomatedBrowser = "instr_automated_browser"
)

// instrErrorReasons maps the widget's error codes (INSTR_ERROR_REASONS).
var instrErrorReasons = map[string]string{
	"csp_blocked":        ReasonInstrCSPBlocked,
	"csp_script_blocked": ReasonInstrCSPBlocked,
	"natives_tampered":   ReasonInstrNativesTampered,
	"env_failed":         ReasonInstrEnvFailed,
	"script_failed":      ReasonInstrScriptFailed,
}

// instrumentationProtocol implements protocol and postConsumeVerifier.
type instrumentationProtocol struct {
	block  bool           // meta.blockAutomatedBrowsers of every minted challenge
	policy behaviorPolicy // sets meta.behaviorEnforced of every minted challenge
}

func (instrumentationProtocol) Name() string { return protocolInstrumentation }

// instrSpec is the challenge payload sent to the client.
type instrSpec struct {
	Blob string `json:"blob"`
}

// instrExpected is the entry stored in `ev.expected`.
type instrExpected struct {
	Protocol  string    `json:"protocol"`
	InstrMeta instrMeta `json:"instrMeta"`
}

// Mint mirrors the instrumentation branch of generateChallenge: one entry
// whose sealed meta expires with the token.
func (p instrumentationProtocol) Mint(env mintEnv) ([]mintedEntry, error) {
	g, err := generateInstr(newReaderRand(env.random), env.now.UnixMilli(), p.block, true)
	if err != nil {
		return nil, err
	}
	iat, expires, enforced := float64(g.Iat), float64(env.exp), p.policy.enforced()
	return []mintedEntry{{
		Payload: instrSpec{Blob: g.Blob},
		Expected: instrExpected{Protocol: protocolInstrumentation, InstrMeta: instrMeta{
			ID: g.ID, IAT: &iat, Vars: g.Vars,
			Binding:  &instrBinding{PV: g.PV, SL: g.SL, HS: g.HS, J: g.J},
			Behavior: g.Behavior, BehaviorEnforced: &enforced,
			// BlockAutomatedInteractions and DetectAutomatedInteractions
			// stay false.
			BlockAutomatedBrowsers: g.Block,
			Expires:                &expires,
		}},
	}}, nil
}

// VerifyAfterConsume mirrors the instrumentation step of validateChallengeV2:
// expiry, then the solution forms {blocked}, {error}, {timeout}, {instr} in
// that precedence, then verifyInstr.
func (instrumentationProtocol) VerifyAfterConsume(expected json.RawMessage, sol Solution, now time.Time) verdict {
	var e struct {
		InstrMeta *instrMeta `json:"instrMeta"`
	}
	if json.Unmarshal(expected, &e) != nil || e.InstrMeta == nil {
		return verdict{Reason: ReasonInstrCorrupted}
	}
	meta := e.InstrMeta
	if meta.Expires != nil && *meta.Expires != 0 && float64(now.UnixMilli()) > *meta.Expires {
		return verdict{Reason: ReasonInstrExpired}
	}
	if bytes.Equal(bytes.TrimSpace(sol.Blocked), []byte("true")) {
		if meta.BlockAutomatedBrowsers {
			return verdict{Reason: ReasonInstrAutomatedBrowser}
		}
		return verdict{Reason: ReasonInstrFailed}
	}
	if code, ok := jsonString(sol.Error); ok {
		if reason, known := instrErrorReasons[code]; known {
			return verdict{Reason: reason}
		}
		return verdict{Reason: ReasonInstrFailed}
	}
	if bytes.Equal(bytes.TrimSpace(sol.Timeout), []byte("true")) {
		return verdict{Reason: ReasonInstrTimeout}
	}
	if !jsonTruthy(sol.Instr) {
		return verdict{Reason: ReasonInstrMissing}
	}
	var out instrOutput
	if json.Unmarshal(sol.Instr, &out) != nil {
		out = instrOutput{} // unrepresentable number: not a plain object, like upstream
	}
	v := verifyInstr(meta, &out, now)
	if !v.Valid {
		reason := v.Reason
		if reason == "" {
			reason = ReasonInstrFailed
		}
		return verdict{Reason: reason, BlockedBy: v.BlockedBy}
	}
	return verdict{RiskFlags: v.RiskFlags, BlockedBy: v.BlockedBy, Trace: v.Trace, Bound: v.Bound}
}

// jsonString decodes raw if it is a JSON string (typeof === "string").
func jsonString(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	return s, json.Unmarshal(raw, &s) == nil
}

// jsonTruthy is JavaScript truthiness of a decoded JSON value: missing, null,
// false, 0 (also -0, 0.0, 0e5) and "" are falsy; objects and arrays are truthy.
func jsonTruthy(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return false
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return true // only an out-of-range number (Infinity in JS) fails to decode
	}
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != ""
	}
	return true
}
