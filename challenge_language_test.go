package caddyprotector

import (
	"net/http"
	"strings"
	"testing"
)

func TestChallengePageLanguage(t *testing.T) {
	bb := newTestProtector(t)
	for _, tt := range []struct {
		accept, language, title, noScript string
	}{
		{"de-AT,en;q=0.5", "de", "Sicherheitsprüfung", "Aktiviere JavaScript, um fortzufahren."},
		{"en-GB,de;q=0.5", "en", "Security check", "Enable JavaScript to continue."},
		{"es", "en", "Security check", "Enable JavaScript to continue."},
		{"", "de", "Sicherheitsprüfung", "Aktiviere JavaScript, um fortzufahren."},
	} {
		t.Run(tt.accept, func(t *testing.T) {
			req := newChallengeRequest(http.MethodGet, "http://example.com/", "192.0.2.1", "UA")
			if tt.accept != "" {
				req.Header.Set("Accept-Language", tt.accept)
			}
			rr, _ := serve(t, bb, req)
			if got := rr.Header().Get("Content-Language"); got != tt.language {
				t.Fatalf("Content-Language = %q, want %q", got, tt.language)
			}
			if !strings.Contains(strings.Join(rr.Header().Values("Vary"), ","), "Accept-Language") {
				t.Fatal("missing Accept-Language in Vary")
			}
			for _, fragment := range []string{`<html lang="` + tt.language + `"`, "<title>" + tt.title + "</title>", tt.noScript} {
				if !strings.Contains(rr.Body.String(), fragment) {
					t.Errorf("missing localized content %q", fragment)
				}
			}
		})
	}
}
