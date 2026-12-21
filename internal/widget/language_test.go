package widget

import "testing"

func TestLocalizePage(t *testing.T) {
	for _, tt := range []struct {
		header, want string
	}{
		{"", "de"},
		{"de-DE,de;q=0.8,en;q=0.6", "de"},
		{"en-GB,de;q=0.5", "en"},
		{"de;q=0.2,en-US;q=0.9", "en"},
		{"fr-CA,de-AT;q=0.5,en;q=0.2", "de"},
		{"fr-CA,es;q=0.8", "en"},
		{"de;q=0,en;q=1", "en"},
		{"invalid_header", "de"},
	} {
		t.Run(tt.header, func(t *testing.T) {
			if got := LocalizePage(tt.header).Language; got != tt.want {
				t.Fatalf("language = %q, want %q", got, tt.want)
			}
		})
	}
}
