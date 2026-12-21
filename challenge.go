package caddyprotector

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"

	"github.com/zeebo/blake3"
	"go.uber.org/zap"

	"github.com/RobinGru/caddy_protector/v2/internal/gate"
	"github.com/RobinGru/caddy_protector/v2/internal/widget"
)

func (bb *CaddyProtector) serveChallenge(w http.ResponseWriter, r *http.Request) error {
	state, err := bb.gate.NewReturnState(bb.getOriginalPath(r))
	if err != nil {
		bb.logger.Error("Return-State konnte nicht erstellt werden", zap.Error(err))
		http.Error(w, "Challenge-Seite konnte nicht gerendert werden", http.StatusInternalServerError)
		return nil
	}

	configJSON, err := json.Marshal(map[string]any{
		"endpoint":  bb.EndpointPrefix,
		"state":     state,
		"wasmURL":   bb.gate.AssetURL(gate.WASMName),
		"workerURL": bb.gate.AssetURL(widget.WorkerName),
	})
	if err != nil {
		bb.logger.Error("Challenge-Konfiguration konnte nicht serialisiert werden", zap.Error(err))
		http.Error(w, "Challenge-Seite konnte nicht gerendert werden", http.StatusInternalServerError)
		return nil
	}

	data := map[string]any{
		"WidgetScriptURL": bb.gate.AssetURL(widget.ScriptName),
		"WidgetStyleURL":  bb.gate.AssetURL(widget.StyleName),
		"LicenseURL":      bb.gate.AssetURL(gate.LicenseName),
		// configJSON is produced by encoding/json, which escapes HTML-sensitive characters.
		"ConfigJSON": template.JS(string(configJSON)), // #nosec G203 -- safe JSON for an inline script.
		"CSPNonce":   "",
	}

	var pageLanguage string
	if bb.TemplatePath == "" {
		pageCopy := widget.LocalizePage(strings.Join(r.Header.Values("Accept-Language"), ","))
		data["Page"] = pageCopy
		pageLanguage = pageCopy.Language
	}

	setNoStoreHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Bot-Barrier", "challenge")

	if !bb.DisableCSPHeader {
		cspNonce, err := generateCSPNonce()
		if err != nil {
			bb.logger.Error("CSP-Nonce konnte nicht erzeugt werden", zap.Error(err))
			http.Error(w, "Challenge-Seite konnte nicht gerendert werden", http.StatusInternalServerError)
			return nil
		}
		w.Header().Set("Content-Security-Policy", bb.challengePageCSP(cspNonce))
		data["CSPNonce"] = cspNonce
	}

	var page bytes.Buffer
	if err := bb.renderChallengePage(&page, data); err != nil {
		bb.logger.Error("Challenge-Seite konnte nicht gerendert werden", zap.Error(err))
		http.Error(w, "Challenge-Seite konnte nicht gerendert werden", http.StatusInternalServerError)
		return nil
	}

	if pageLanguage != "" {
		w.Header().Set("Content-Language", pageLanguage)
		w.Header().Add("Vary", "Accept-Language")
	}

	_, err = w.Write(page.Bytes())
	return err
}

func (bb *CaddyProtector) loadChallengeTemplate() (*template.Template, error) {
	if bb.TemplatePath == "" {
		page, err := widget.Get(widget.TemplateName)
		if err != nil {
			return nil, err
		}
		return template.New("default").Parse(string(page.Data))
	}

	bb.logger.Debug("Benutzerdefiniertes Template wird geladen", zap.String("template_path", bb.TemplatePath))
	return template.ParseFiles(bb.TemplatePath)
}

func (bb *CaddyProtector) renderChallengePage(w io.Writer, data map[string]any) error {
	tmpl := bb.challengeTemplate
	if tmpl == nil {
		var err error
		tmpl, err = bb.loadChallengeTemplate()
		if err != nil {
			return fmt.Errorf("template konnte nicht geladen werden: %w", err)
		}
	}

	if err := tmpl.Execute(w, data); err != nil {
		return fmt.Errorf("template konnte nicht gerendert werden: %w", err)
	}
	return nil
}

func generateCSPNonce() (string, error) {
	nonceBytes := make([]byte, 18)
	_, err := rand.Read(nonceBytes)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(nonceBytes), nil
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeBlacklistedResponse(w http.ResponseWriter) {
	controller := http.NewResponseController(w)
	if controller != nil {
		conn, _, err := controller.Hijack()
		if err == nil {
			_ = conn.Close()
			return
		}
	}

	if hijacker, ok := w.(http.Hijacker); ok {
		conn, _, err := hijacker.Hijack()
		if err == nil {
			_ = conn.Close()
			return
		}
	}

	panic(http.ErrAbortHandler)
}

func deriveMACKey(context string, secret []byte) []byte {
	key := make([]byte, 32)
	blake3.DeriveKey(context, secret, key)
	return key
}

func parseSameSiteMode(raw string) (http.SameSite, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "lax":
		return http.SameSiteLaxMode, nil
	case "strict":
		return http.SameSiteStrictMode, nil
	case "none":
		return http.SameSiteNoneMode, nil
	default:
		return 0, fmt.Errorf("cookie_same_site muss Lax, Strict oder None sein")
	}
}

func (bb *CaddyProtector) challengePageCSP(cspNonce string) string {
	return strings.Join([]string{
		"default-src 'none'",
		"script-src 'nonce-" + cspNonce + "' " + cspSelfSource + " 'wasm-unsafe-eval'",
		"worker-src " + cspSelfSource + " blob:",
		"connect-src " + cspSelfSource,
		"style-src 'nonce-" + cspNonce + "' " + cspSelfSource,
		"img-src " + cspSelfSource + " data:",
		"base-uri 'none'",
		"form-action " + cspSelfSource,
		"object-src 'none'",
	}, "; ") + ";"
}
