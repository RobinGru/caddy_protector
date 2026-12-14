package widget

import (
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"regexp"
	"strings"
	"testing"
)

func TestGetAllAssets(t *testing.T) {
	hashRe := regexp.MustCompile(`^[0-9a-f]{16}$`)
	for _, name := range Names() {
		a, err := Get(name)
		if err != nil {
			t.Fatalf("Get(%q): %v", name, err)
		}
		if len(a.Data) == 0 || a.ContentType == "" {
			t.Errorf("%s: empty data or content type", name)
		}
		sum := sha256.Sum256(a.Data)
		if want := hex.EncodeToString(sum[:])[:16]; a.Hash != want || !hashRe.MatchString(a.Hash) {
			t.Errorf("%s: hash %q, want %q", name, a.Hash, want)
		}
		again, _ := Get(name)
		if again.Hash != a.Hash {
			t.Errorf("%s: hash not stable", name)
		}
	}
}

func TestGetUnknown(t *testing.T) {
	if _, err := Get("../widget.go"); err == nil {
		t.Fatal("expected error for unknown asset")
	}
}

func TestTemplateRenders(t *testing.T) {
	a, err := Get(TemplateName)
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := template.New("c").Parse(string(a.Data))
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	err = tpl.Execute(&sb, map[string]any{
		"CSPNonce":        "N0NCE",
		"WidgetScriptURL": "/p/widget.js?v=1",
		"WidgetStyleURL":  "/p/widget.css?v=1",
		"LicenseURL":      "/p/hashwx.LICENSE.txt",
		"ConfigJSON":      template.JS(`{"endpoint":"/p/"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{`nonce="N0NCE"`, `/p/widget.js?v=1`, `<link rel="license" href="/p/hashwx.LICENSE.txt">`, `{"endpoint":"/p/"}`} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

func TestNamesContainModules(t *testing.T) {
	have := map[string]bool{}
	for _, n := range Names() {
		have[n] = true
	}
	for _, want := range []string{ScriptName, WorkerName, StyleName, TemplateName, "solver.js", "sha256.js", "api.js", "retry.js", "flow.js", "ui.js", "pool.js", "protocols.js", "protocol-hashwx.js"} {
		if !have[want] {
			t.Errorf("missing asset %q", want)
		}
	}
}
