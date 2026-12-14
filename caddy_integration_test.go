//go:build integration

package caddyprotector

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaddyIntegration(t *testing.T) {
	binary := buildIntegrationCaddy(t)
	assertRegisteredModule(t, binary)

	lists := newSyntheticListService(t)
	upstream := newRecordingUpstream(t)
	port := reserveLoopbackPort(t)
	dir := t.TempDir()
	initialConfig := filepath.Join(dir, "Caddyfile.initial")
	replacementConfig := filepath.Join(dir, "Caddyfile.replacement")
	invalidConfig := filepath.Join(dir, "Caddyfile.invalid")

	writeIntegrationConfig(t, initialConfig, integrationConfig{
		ListenPort:       port,
		UpstreamURL:      upstream.URL,
		AllowlistURL:     lists.URL + "/allowlist",
		AllowlistRefresh: true,
	})
	writeIntegrationConfig(t, replacementConfig, integrationConfig{
		ListenPort:  port,
		UpstreamURL: upstream.URL,
		AllowlistIP: "127.0.0.1",
	})
	if err := os.WriteFile(invalidConfig, []byte("{\n  auto_https off\n}\n\nhttp://127.0.0.1:"+fmt.Sprint(port)+" {\n  caddy_protector {\n    allow_for invalid\n  }\n}\n"), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}

	caddy := startIntegrationCaddy(t, binary, initialConfig)
	protectedURL := fmt.Sprintf("http://127.0.0.1:%d/protected", port)
	client := newIntegrationClient(t)

	challenge := getIntegrationResponse(t, client, protectedURL)
	challengeBody := readIntegrationBody(t, challenge)
	if challenge.StatusCode != http.StatusOK || challenge.Header.Get("X-Bot-Barrier") != "challenge" {
		t.Fatalf("unverified request = status %d, X-Bot-Barrier %q", challenge.StatusCode, challenge.Header.Get("X-Bot-Barrier"))
	}
	if upstream.Count() != 0 {
		t.Fatalf("upstream received %d requests before verification", upstream.Count())
	}
	config := parseChallengePage(t, challengeBody)

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	wasm := getIntegrationResponse(t, client, baseURL+config.WASMURL)
	if wasm.StatusCode != http.StatusOK || wasm.Header.Get("Content-Type") != "application/wasm" {
		t.Fatalf("wasm asset = status %d, type %q", wasm.StatusCode, wasm.Header.Get("Content-Type"))
	}
	readIntegrationBody(t, wasm)

	// The Go solver cannot run the instrumentation script: hashwx alone must be
	// rejected. The accepted full flow is covered by the browser e2e tests.
	verifyResponse := solveAndRedeem(t, client, baseURL, config)
	verifyBody := readIntegrationBody(t, verifyResponse)
	if verifyResponse.StatusCode != http.StatusForbidden || !strings.Contains(verifyBody, "instr_missing") {
		t.Fatalf("redeem without instrumentation = %d %s, want 403 instr_missing", verifyResponse.StatusCode, verifyBody)
	}
	if len(verifyResponse.Cookies()) != 0 {
		t.Fatal("rejected redeem set a cookie")
	}
	if upstream.Count() != 0 {
		t.Fatalf("upstream received redeem request")
	}
	mintIntegrationCookie(t, client, baseURL)

	allowed := getIntegrationResponse(t, client, protectedURL)
	if allowed.StatusCode != http.StatusOK || readIntegrationBody(t, allowed) != "upstream" {
		t.Fatalf("cookie-protected request did not reach upstream")
	}
	if upstream.Count() != 1 {
		t.Fatalf("upstream requests after allow cookie = %d, want 1", upstream.Count())
	}

	blocked, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/blocked", port))
	if err == nil {
		defer blocked.Body.Close()
		if blocked.StatusCode < http.StatusBadRequest {
			t.Fatalf("blocked request status = %d", blocked.StatusCode)
		}
	} else if !errors.Is(err, io.EOF) {
		t.Fatalf("blocked request: %v", err)
	}
	if upstream.Count() != 1 {
		t.Fatalf("upstream received denied request")
	}

	reloadIntegrationConfig(t, binary, replacementConfig)
	allowlisted := getIntegrationResponse(t, newIntegrationClient(t), protectedURL)
	if allowlisted.StatusCode != http.StatusOK || readIntegrationBody(t, allowlisted) != "upstream" {
		t.Fatalf("reloaded allowlist behavior is not observable")
	}
	if upstream.Count() != 2 {
		t.Fatalf("upstream requests after allowlist bypass = %d, want 2", upstream.Count())
	}
	if lists.AllowlistLoads() != 1 {
		t.Fatalf("allowlist refresh was not loaded exactly once before reload: loads = %d, want 1", lists.AllowlistLoads())
	}

	if output, err := exec.Command(binary, "reload", "--config", invalidConfig, "--adapter", "caddyfile").CombinedOutput(); err == nil {
		t.Fatal("invalid reload unexpectedly succeeded")
	} else if len(output) == 0 {
		t.Fatal("invalid reload failed without diagnostic output")
	}
	stillActive := getIntegrationResponse(t, newIntegrationClient(t), protectedURL)
	if stillActive.StatusCode != http.StatusOK || readIntegrationBody(t, stillActive) != "upstream" {
		t.Fatalf("previous route was not available after invalid reload")
	}
	if upstream.Count() != 3 {
		t.Fatalf("upstream requests after rejected reload = %d, want 3", upstream.Count())
	}

	caddy.stop(t)
}
