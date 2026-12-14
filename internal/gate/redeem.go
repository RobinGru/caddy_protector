package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
)

// maxRedeemBodyBytes bounds challenge/redeem request bodies (a format-2
// token with 64 entries is about 15 KiB; the instrumentation payload "d" is up
// to 65536 UTF-16 units, i.e. up to about 192 KiB UTF-8).
const maxRedeemBodyBytes = 256 << 10

// redeemTimeout bounds one redeem. It is checked before each hashwx
// verification and while waiting for a free instance; a single running
// verification is not interrupted.
const redeemTimeout = 5 * time.Second

type apiError struct {
	Success bool   `json:"success"`
	Reason  string `json:"reason"`
	Retry   bool   `json:"retry,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func isJSONContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func (g *Gate) handleChallenge(w http.ResponseWriter, r *http.Request, _ netip.Addr) {
	ch, err := g.core.Challenge(g.challengeScope(r), g.now())
	if err != nil {
		g.logger.Error("Challenge konnte nicht erzeugt werden", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, apiError{Reason: "internal_error", Retry: true})
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

// redeemOutcome maps a capcore failure reason to the HTTP contract.
type redeemOutcome struct {
	status int
	retry  bool
}

var redeemOutcomes = map[string]redeemOutcome{
	capcore.ReasonMissingToken:     {http.StatusBadRequest, false},
	capcore.ReasonMissingSolutions: {http.StatusBadRequest, false},
	capcore.ReasonInvalidBody:      {http.StatusBadRequest, false},
	capcore.ReasonInvalidToken:     {http.StatusForbidden, false},
	capcore.ReasonScopeMismatch:    {http.StatusForbidden, false},
	capcore.ReasonInvalidSolutions: {http.StatusForbidden, false},
	capcore.ReasonInvalidSolution:  {http.StatusForbidden, false},
	capcore.ReasonExpired:          {http.StatusGone, true},
	capcore.ReasonAlreadyRedeemed:  {http.StatusConflict, true},
	capcore.ReasonNonceStoreFull:   {http.StatusServiceUnavailable, true},
	capcore.ReasonInternal:         {http.StatusServiceUnavailable, true},

	// Instrumentation: technical failures are retryable (410, fresh
	// challenge); every other instr_* reason is a deliberate rejection (403).
	capcore.ReasonInstrTimeout: {http.StatusGone, true},
	"instr_stale":              {http.StatusGone, true},

	capcore.ReasonInstrMissing:          {http.StatusForbidden, false},
	capcore.ReasonInstrCorrupted:        {http.StatusForbidden, false},
	capcore.ReasonInstrExpired:          {http.StatusForbidden, false},
	capcore.ReasonInstrFailed:           {http.StatusForbidden, false},
	capcore.ReasonInstrCSPBlocked:       {http.StatusForbidden, false},
	capcore.ReasonInstrNativesTampered:  {http.StatusForbidden, false},
	capcore.ReasonInstrEnvFailed:        {http.StatusForbidden, false},
	capcore.ReasonInstrScriptFailed:     {http.StatusForbidden, false},
	capcore.ReasonInstrAutomatedBrowser: {http.StatusForbidden, false},
	"failed_challenge":                  {http.StatusForbidden, false},
	"instr_oversized":                   {http.StatusForbidden, false},
	"instr_host_unreachable":            {http.StatusForbidden, false},
	"instr_isolated":                    {http.StatusForbidden, false},
	"instr_widget_outdated":             {http.StatusForbidden, false},
	"instr_wasm_available":              {http.StatusForbidden, false},
	"instr_automated_interaction":       {http.StatusForbidden, false},
	"instr_probe_missing":               {http.StatusForbidden, false},
	"missing_meta":                      {http.StatusForbidden, false},
	"missing_output":                    {http.StatusForbidden, false},
	"id_mismatch":                       {http.StatusForbidden, false},
	"invalid_state":                     {http.StatusForbidden, false},
	"invalid_meta":                      {http.StatusForbidden, false},
	capcore.ReasonBehaviorAgent:         {http.StatusForbidden, false},
	capcore.ReasonBehaviorAutomated:     {http.StatusForbidden, false},
	capcore.ReasonBehaviorNoInteraction: {http.StatusForbidden, false},
	capcore.ReasonBehaviorMissing:       {http.StatusForbidden, false},
}

func (g *Gate) handleRedeem(w http.ResponseWriter, r *http.Request, addr netip.Addr) {
	ip := truncateIP(addr.String())
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRedeemBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, apiError{Reason: "body_too_large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, apiError{Reason: capcore.ReasonInvalidBody})
		return
	}
	req, err := capcore.DecodeRedeemRequest(body)
	if errors.Is(err, capcore.ErrTooManySolutions) {
		g.rejectResult(w, ip, capcore.Result{Reason: capcore.ReasonInvalidSolutions})
		return
	}
	if err != nil {
		g.reject(w, ip, capcore.ReasonInvalidBody)
		return
	}
	if strings.TrimSpace(req.State) == "" {
		g.reject(w, ip, "missing_state")
		return
	}
	now := g.now()
	state, err := g.verifyReturnState(req.State, now)
	if errors.Is(err, errStateExpired) {
		g.logger.Info("Redeem abgelehnt: Return-State abgelaufen", zap.String("client_ip", ip))
		writeJSON(w, http.StatusGone, apiError{Reason: "state_expired"})
		return
	}
	if err != nil {
		g.logger.Info("Redeem abgelehnt: Return-State ungültig", zap.String("client_ip", ip), zap.Error(err))
		writeJSON(w, http.StatusForbidden, apiError{Reason: "invalid_state"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), redeemTimeout)
	defer cancel()
	req.Hints = requestHints(r)
	res := g.core.Redeem(ctx, g.challengeScope(r), req, now)
	if !res.Success {
		g.rejectResult(w, ip, res)
		return
	}

	returnTo := SafeReturnPath(state.ReturnPath)
	if err := g.writeCookie(w, r, now); err != nil {
		g.logger.Error("Freigabe-Cookie konnte nicht gesetzt werden", zap.Error(err))
		writeJSON(w, http.StatusInternalServerError, apiError{Reason: "internal_error", Retry: true})
		return
	}
	fields := append([]zap.Field{zap.String("client_ip", ip)}, behaviorFields(res)...)
	if len(res.RiskFlags) > 0 || len(res.BlockedBy) > 0 || notable(res) {
		g.logger.Info("Redeem erfolgreich mit Risikomerkmalen", append(fields,
			zap.Strings("risk_flags", res.RiskFlags), zap.Strings("blocked_by", res.BlockedBy))...)
	} else {
		g.logger.Debug("Redeem erfolgreich", append(fields, zap.String("outcome", "success"))...)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "returnTo": returnTo})
}

// reject answers a malformed request (400, no retry).
func (g *Gate) reject(w http.ResponseWriter, ip, reason string) {
	g.logger.Info("Redeem abgelehnt", zap.String("client_ip", ip), zap.String("reason", reason))
	writeJSON(w, http.StatusBadRequest, apiError{Reason: reason})
}

func (g *Gate) rejectResult(w http.ResponseWriter, ip string, res capcore.Result) {
	outcome, ok := redeemOutcomes[res.Reason]
	if !ok {
		outcome = redeemOutcome{http.StatusForbidden, false}
	}
	fields := []zap.Field{zap.String("client_ip", ip), zap.String("reason", res.Reason), zap.Int("status", outcome.status)}
	if len(res.RiskFlags) > 0 {
		fields = append(fields, zap.Strings("risk_flags", res.RiskFlags))
	}
	if len(res.BlockedBy) > 0 {
		fields = append(fields, zap.Strings("blocked_by", res.BlockedBy))
	}
	fields = append(fields, behaviorFields(res)...)
	if res.Err != nil {
		fields = append(fields, zap.Error(res.Err))
		g.logger.Error("Redeem technisch fehlgeschlagen", fields...)
	} else {
		g.logger.Info("Redeem abgelehnt", fields...)
	}
	if outcome.status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", fmt.Sprint(retryAfterUnavailable))
	}
	writeJSON(w, outcome.status, apiError{Reason: res.Reason, Retry: outcome.retry})
}

// retryAfterUnavailable is the Retry-After (seconds) for 503 answers.
const retryAfterUnavailable = 5

// requestHints extracts the header values agent detection reads, as capjs-core
// sees them on a Node request: the first User-Agent, other headers joined with ", ".
func requestHints(r *http.Request) capcore.Hints {
	return capcore.Hints{
		UserAgent:      r.Header.Get("User-Agent"),
		SignatureAgent: strings.Join(r.Header.Values("Signature-Agent"), ", "),
		ChUAPlatform:   strings.Join(r.Header.Values("Sec-CH-UA-Platform"), ", "),
	}
}

// notable reports a detected agent or a behavior verdict worth an Info log.
func notable(res capcore.Result) bool {
	if res.Agent != nil && res.Agent.Detected {
		return true
	}
	return res.Behavior != nil && res.Behavior.Verdict != "ok" && res.Behavior.Verdict != "no_interaction"
}

// behaviorFields are the log fields of the behavior analysis: verdict, score,
// flags and the agent summary. Traces and signals are never logged.
func behaviorFields(res capcore.Result) []zap.Field {
	var fields []zap.Field
	if b := res.Behavior; b != nil {
		fields = append(fields, zap.String("behavior_verdict", b.Verdict), zap.Strings("behavior_flags", b.Flags))
		if b.Score != nil {
			fields = append(fields, zap.Float64("behavior_score", *b.Score))
		}
	}
	if a := res.Agent; a != nil && a.Detected {
		fields = append(fields, zap.String("agent", a.Name), zap.String("agent_confidence", a.Confidence))
	}
	return fields
}
