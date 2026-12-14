package caddyprotector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestFetchURLBytesRejectsRedirectToNonPublicAddress(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.1/private", http.StatusFound)
	}))
	t.Cleanup(source.Close)

	bb := newTestProtector(t)
	_, err := bb.fetchURLBytes(context.Background(), "whitelist", source.URL)
	if err == nil || !strings.Contains(err.Error(), "whitelist-Weiterleitung abgelehnt: das Weiterleitungsziel verwendet eine nicht öffentliche Adresse") {
		t.Fatalf("fetchURLBytes() error = %v", err)
	}
}

func TestProvisionFailsForRejectedInitialSourceRedirect(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.1/private", http.StatusFound)
	}))
	t.Cleanup(source.Close)

	ctx, err := caddy.ProvisionContext(&caddy.Config{})
	if err != nil {
		t.Fatalf("ProvisionContext() error = %v", err)
	}
	bb := newTestProtector(t)
	bb.WhitelistURL = source.URL
	if err := bb.Provision(ctx); err == nil || !strings.Contains(err.Error(), "whitelist-Weiterleitung abgelehnt") {
		t.Fatalf("Provision() error = %v", err)
	}
}

func TestFetchURLBytesFollowsAllowedRedirectChain(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/one", http.StatusFound)
		case "/one":
			http.Redirect(w, r, "/two", http.StatusFound)
		case "/two":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = w.Write([]byte("192.0.2.1\n"))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)

	bb := newTestProtector(t)
	body, err := bb.fetchURLBytes(context.Background(), "whitelist", server.URL+"/start")
	if err != nil {
		t.Fatalf("fetchURLBytes() error = %v", err)
	}
	if string(body) != "192.0.2.1\n" {
		t.Fatalf("fetchURLBytes() = %q", body)
	}
}

func TestFetchURLBytesRejectsRedirectChainBeyondLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	bb := newTestProtector(t)
	_, err := bb.fetchURLBytes(ctx, "whitelist", server.URL+"/loop")
	if err == nil || !strings.Contains(err.Error(), "Weiterleitungslimit von 3 überschritten") {
		t.Fatalf("fetchURLBytes() error = %v", err)
	}
}
