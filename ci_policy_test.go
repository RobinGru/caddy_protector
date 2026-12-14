package caddyprotector

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGovulncheckExceptionsPolicy(t *testing.T) {
	const config = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}}` + "\n"
	finding := func(id string, withFunction bool) string {
		frame := `{"module":"example.com/m","version":"v1.0.0"}`
		if withFunction {
			frame = `{"module":"example.com/m","version":"v1.0.0","package":"example.com/m/p","function":"F"}`
		}
		return `{"finding":{"osv":"` + id + `","fixed_version":"","trace":[` + frame + `]}}` + "\n"
	}
	const exceptions = "# Test\nGO-TEST-0001 2027-01-31 Grund\nGO-TEST-0002 2027-01-31 Grund\n"

	for _, testCase := range []struct {
		name        string
		stream      string
		today       string
		wantError   bool
		wantWarning bool
	}{
		{name: "no findings", stream: config, today: "2026-12-14"},
		{name: "only excepted IDs", stream: config + finding("GO-TEST-0001", true) + finding("GO-TEST-0002", true) + finding("GO-TEST-0001", true), today: "2026-12-14", wantWarning: true},
		{name: "unlisted ID", stream: config + finding("GO-TEST-0001", true) + finding("GO-TEST-9999", true), today: "2026-12-14", wantError: true},
		{name: "expired exception", stream: config + finding("GO-TEST-0001", true), today: "2027-02-01", wantError: true},
		{name: "malformed JSON", stream: config + "{not json\n", today: "2026-12-14", wantError: true},
		{name: "module-level findings ignored", stream: config + finding("GO-TEST-9999", false), today: "2026-12-14"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			tempDir := t.TempDir()
			streamPath := filepath.Join(tempDir, "stream.json")
			exceptionsPath := filepath.Join(tempDir, "exceptions.txt")
			for path, content := range map[string]string{streamPath: testCase.stream, exceptionsPath: exceptions} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fakeScript := "#!/bin/sh\n" +
				"case \"$*\" in\n" +
				"*'-format json'*) cat \"$GOVULNCHECK_STREAM\"; exit 0 ;;\n" +
				"*) echo 'Vulnerability #1'; exit 3 ;;\n" +
				"esac\n"
			if err := os.WriteFile(filepath.Join(tempDir, "govulncheck"), []byte(fakeScript), 0o755); err != nil {
				t.Fatal(err)
			}

			command := exec.CommandContext(t.Context(), "sh", "scripts/run-govulncheck.sh")
			command.Env = append(os.Environ(),
				"PATH="+tempDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GOVULNCHECK_STREAM="+streamPath,
				"GOVULNCHECK_EXCEPTIONS_FILE="+exceptionsPath,
				"GOVULNCHECK_TODAY="+testCase.today,
			)
			output, err := command.CombinedOutput()
			if (err != nil) != testCase.wantError {
				t.Fatalf("run error = %v, want error %t; output: %s", err, testCase.wantError, output)
			}
			if got := strings.Contains(string(output), "::warning::govulncheck: befristet"); got != testCase.wantWarning {
				t.Fatalf("warning present = %t, want %t; output: %s", got, testCase.wantWarning, output)
			}
		})
	}
}

func TestGovulncheckInfrastructurePolicy(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		scenario  string
		wantError bool
		wantCalls int
		required  bool
	}{
		{name: "success", scenario: "success", wantCalls: 1},
		{name: "vulnerability", scenario: "vulnerability", wantError: true, wantCalls: 1},
		{name: "infrastructure outage", scenario: "outage", wantCalls: 2},
		{name: "required scan unavailable", scenario: "outage", wantError: true, wantCalls: 2, required: true},
		{name: "unclassified failure", scenario: "unexpected", wantError: true, wantCalls: 1},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			tempDir := t.TempDir()
			callsPath := filepath.Join(tempDir, "calls")
			fakeGovulncheck := filepath.Join(tempDir, "govulncheck")
			fakeScript := "#!/bin/sh\n" +
				"printf x >> \"$GOVULNCHECK_CALLS\"\n" +
				"case \"$GOVULNCHECK_SCENARIO\" in\n" +
				"success) exit 0 ;;\n" +
				"vulnerability) echo 'known vulnerability'; exit 1 ;;\n" +
				"outage) echo 'dial tcp: no such host'; exit 1 ;;\n" +
				"*) echo 'unexpected local failure'; exit 1 ;;\n" +
				"esac\n"
			if err := os.WriteFile(fakeGovulncheck, []byte(fakeScript), 0o755); err != nil {
				t.Fatal(err)
			}

			command := exec.CommandContext(t.Context(), "sh", "scripts/run-govulncheck.sh")
			command.Env = append(os.Environ(),
				"GOVULNCHECK_REQUIRED=false",
				"PATH="+tempDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GOVULNCHECK_CALLS="+callsPath,
				"GOVULNCHECK_SCENARIO="+testCase.scenario,
			)
			if testCase.required {
				command.Env = append(command.Env, "GOVULNCHECK_REQUIRED=true")
			}
			output, err := command.CombinedOutput()
			if (err != nil) != testCase.wantError {
				t.Fatalf("run error = %v, want error %t; output: %s", err, testCase.wantError, output)
			}
			calls, err := os.ReadFile(callsPath)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(calls); got != strings.Repeat("x", testCase.wantCalls) {
				t.Fatalf("govulncheck calls = %q, want %q", got, strings.Repeat("x", testCase.wantCalls))
			}
		})
	}
}
