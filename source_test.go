package caddyprotector

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestLoadAllowlistMergesInlineFileAndURL(t *testing.T) {
	tmpFile, err := os.CreateTemp(t.TempDir(), "goodbots-*.ips")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v", err)
	}
	t.Cleanup(func() {
		if err := tmpFile.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	if _, err := tmpFile.WriteString("198.51.100.0/24\n"); err != nil {
		t.Fatalf("WriteString() error = %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2001:db8::/32\n"))
	}))
	defer server.Close()
	bb := newTestProtector(t)
	bb.WhitelistIPs = []string{"192.0.2.1", "192.0.2.1 # duplicate"}
	bb.WhitelistFile = tmpFile.Name()
	bb.WhitelistURL = server.URL
	allowlist, err := bb.loadAllowlist(context.Background())
	if err != nil {
		t.Fatalf("loadAllowlist() error = %v", err)
	}
	if _, ok := allowlist.exactIPs[netip.MustParseAddr("192.0.2.1")]; !ok {
		t.Fatal("Inline-IP fehlt")
	}
	if allowlist.entries != 3 {
		t.Fatalf("entries = %d", allowlist.entries)
	}
}
func TestIPListRefreshRejectsRedirectAndRetainsSnapshot(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.1/private", http.StatusFound)
	}))
	t.Cleanup(source.Close)

	bb := newTestProtector(t)
	bb.WhitelistURL = source.URL
	previous := &ipAllowlist{exactIPs: map[netip.Addr]struct{}{netip.MustParseAddr("192.0.2.1"): {}}}
	bb.allowlist.Store(previous)
	core, logs := observer.New(zap.WarnLevel)
	bb.logger = zap.New(core)
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	done := make(chan struct{})
	go bb.runIPListRefreshLoop(ctx, "allowlist", time.Millisecond, done, bb.loadAllowlist, bb.allowlist.Store)

	deadline := time.Now().Add(time.Second)
	for logs.FilterMessage("IP-Listen-Refresh fehlgeschlagen").Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	stop()
	<-done
	if logs.FilterMessage("IP-Listen-Refresh fehlgeschlagen").Len() == 0 {
		t.Fatal("refresh failure was not logged")
	}
	if current := bb.allowlist.Load().(*ipAllowlist); current != previous {
		t.Fatal("refresh replaced the previous snapshot after a rejected redirect")
	}
}

func TestLokaleIPListeHatEineGroessenbegrenzung(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte("192.0.2.1"), 0o600); err != nil {
		t.Fatal(err)
	}
	body, err := readIPListFile(path, int64(len("192.0.2.1")))
	if err != nil || string(body) != "192.0.2.1" {
		t.Fatalf("beim erlaubten Limit: Inhalt = %q, Fehler = %v", body, err)
	}
	if _, err := readIPListFile(path, 3); err == nil {
		t.Fatal("Datei oberhalb des Limits wurde akzeptiert")
	}
}

func TestCleanupBrichtLaufendeListenaktualisierungAb(t *testing.T) {
	bb := newTestProtector(t)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	bb.stopRefresh = cancel
	bb.allowlistDone = make(chan struct{})
	started := make(chan struct{})
	load := func(ctx context.Context) (*ipAllowlist, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	store := func(any) { t.Error("abgebrochene Aktualisierung wurde übernommen") }
	go bb.runIPListRefreshLoop(ctx, "allowlist", time.Millisecond, bb.allowlistDone, load, store)

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Listenaktualisierung wurde nicht gestartet")
	}
	cleaned := make(chan error, 1)
	go func() { cleaned <- bb.Cleanup() }()
	select {
	case err := <-cleaned:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Cleanup wartet auf die laufende Listenaktualisierung")
	}
}

func TestListenquellenInDiagnosenOhneAbfrageparameter(t *testing.T) {
	const querySecret = "synthetischer-download-schluessel"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != querySecret {
			http.Error(w, "fehlender Testschlüssel", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, "192.0.2.1\n")
	}))
	t.Cleanup(server.Close)

	bb := newTestProtector(t)
	bb.WhitelistURL = server.URL + "/ips?token=" + querySecret
	list, err := bb.loadAllowlist(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	diagnostics := strings.Join(list.sources, " ")
	if strings.Contains(diagnostics, querySecret) || !strings.Contains(diagnostics, server.URL+"/ips") {
		t.Fatalf("unerwartete Quellenangabe: %q", diagnostics)
	}
}
