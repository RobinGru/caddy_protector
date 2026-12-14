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

	"go.uber.org/zap"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
)

// maxRedeemBodyBytes bounds challenge/redeem request bodies (a format-2
// token with 64 entries is about 15 KiB).
const maxRedeemBodyBytes = 64 << 10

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
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxRedeemBodyBytes))
	ch, err := g.core.Challenge(Scope(r), g.now())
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
	if err != nil {
		g.reject(w, ip, capcore.ReasonInvalidBody)
		return
	}
	var extra struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(body, &extra); err != nil || strings.TrimSpace(extra.State) == "" {
		g.reject(w, ip, "missing_state")
		return
	}
	now := g.now()
	state, err := g.verifyReturnState(extra.State, now)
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

	ctx, cancel := context.WithTimeout(r.Context(), g.redeemTimeout)
	defer cancel()
	res := g.core.Redeem(ctx, Scope(r), req, now)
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
	g.logger.Debug("Redeem erfolgreich", zap.String("client_ip", ip), zap.String("outcome", "success"))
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
