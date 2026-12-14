package capcore

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Proof against the original: agents-vectors.json holds the results of
// capjs-core 0.1.25 agents.js (tools/capvectors/gen-agents.mjs).

type agentsVectors struct {
	Artifacts map[string][2]string `json:"artifacts"`
	Codes     []struct {
		Codes  []string `json:"codes"`
		Expect []wantEv `json:"expect"`
	} `json:"codes"`
	Headers []struct {
		UA     *string  `json:"ua"`
		SA     *string  `json:"sa"`
		Plat   *string  `json:"plat"`
		Expect []wantEv `json:"expect"`
	} `json:"headers"`
	Hosts []struct {
		URL  string  `json:"url"`
		Host *string `json:"host"`
		Core bool    `json:"core"`
	} `json:"hosts"`
	Parse []struct {
		Value  string `json:"value"`
		Expect []struct {
			Label *string `json:"label"`
			URL   string  `json:"url"`
		} `json:"expect"`
	} `json:"parse"`
	Summarize []struct {
		Found        []wantEv `json:"found"`
		Verification *struct {
			Verified bool   `json:"verified"`
			Agent    string `json:"agent"`
			Origin   string `json:"origin"`
		} `json:"verification"`
		Expect *struct {
			Detected   bool     `json:"detected"`
			Name       *string  `json:"name"`
			Confidence string   `json:"confidence"`
			Verified   bool     `json:"verified"`
			Evidence   []string `json:"evidence"`
		} `json:"expect"`
	} `json:"summarize"`
}

type wantEv struct {
	Agent          *string `json:"agent"`
	Confidence     string  `json:"confidence"`
	Evidence       string  `json:"evidence"`
	SignatureAgent *string `json:"signatureAgent"`
}

func (w wantEv) evidence() agentEvidence {
	e := agentEvidence{Confidence: w.Confidence, Evidence: w.Evidence}
	if w.Agent != nil {
		e.Agent = *w.Agent
	}
	if w.SignatureAgent != nil {
		e.SignatureAgent = *w.SignatureAgent
	}
	return e
}

func wantEvidence(l []wantEv) []agentEvidence {
	if len(l) == 0 {
		return nil
	}
	out := make([]agentEvidence, 0, len(l))
	for _, w := range l {
		out = append(out, w.evidence())
	}
	return out
}

// headerBytes maps a JS (Latin-1) string to the bytes Node would hold; runes
// above 0xFF (not producible by Node) keep their UTF-8 form.
func headerBytes(s *string) string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	for _, r := range *s {
		if r <= 0xFF {
			b.WriteByte(byte(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func loadAgentsVectors(t *testing.T) agentsVectors {
	t.Helper()
	data, err := readGzipFile("testdata/agents-vectors.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	var v agentsVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAgentArtifactsMatchOriginal(t *testing.T) {
	v := loadAgentsVectors(t)
	if len(v.Artifacts) != len(agentArtifacts) {
		t.Fatalf("%d artifacts, want %d", len(agentArtifacts), len(v.Artifacts))
	}
	for code, want := range v.Artifacts {
		got, ok := agentArtifacts[code]
		if !ok || got.agent != want[0] || got.confidence != want[1] {
			t.Errorf("artifact %s = %+v, want %v", code, got, want)
		}
	}
	for i, c := range v.Codes {
		if got := agentFromCodes(c.Codes); !reflect.DeepEqual(got, wantEvidence(c.Expect)) {
			t.Fatalf("codes[%d] %q = %+v, want %+v", i, c.Codes, got, wantEvidence(c.Expect))
		}
	}
}

func TestAgentFromHeadersMatchesOriginal(t *testing.T) {
	v := loadAgentsVectors(t)
	if len(v.Headers) < 2000 {
		t.Fatalf("%d header cases", len(v.Headers))
	}
	for i, c := range v.Headers {
		h := Hints{UserAgent: headerBytes(c.UA), SignatureAgent: headerBytes(c.SA), ChUAPlatform: headerBytes(c.Plat)}
		got := agentFromHeaders(h)
		want := wantEvidence(c.Expect)
		if !reflect.DeepEqual(got, want) {
			// hostOf is a subset; entries it rejects are checked in TestHostOf.
			if !hostSubsetExplains(t, got, want) {
				t.Fatalf("headers[%d] %+v:\n got %+v\nwant %+v", i, h, got, want)
			}
		}
	}
}

// hostSubsetExplains reports whether got differs from want only by
// signature_agent entries whose URL host is outside hostOf's documented subset.
func hostSubsetExplains(t *testing.T, got, want []agentEvidence) bool {
	t.Helper()
	var missing []agentEvidence
	for _, w := range want {
		if w.SignatureAgent == "" {
			continue
		}
		if _, ok, supported := hostOf(w.SignatureAgent); !supported && !ok {
			missing = append(missing, w)
		}
	}
	if len(missing) == 0 {
		return false
	}
	var rest []agentEvidence
	for _, w := range want {
		if !containsEvidence(missing, w) {
			rest = append(rest, w)
		}
	}
	return reflect.DeepEqual(got, rest) || (len(got) == 0 && len(rest) == 0)
}

func containsEvidence(l []agentEvidence, e agentEvidence) bool {
	for _, x := range l {
		if x == e {
			return true
		}
	}
	return false
}

func TestHostOf(t *testing.T) {
	v := loadAgentsVectors(t)
	unsupported, supportedN := 0, 0
	for _, c := range v.Hosts {
		host, ok, supported := hostOf(c.URL)
		if !supported {
			if c.Core {
				t.Fatalf("hostOf(%q) unsupported but must be in the subset (JS %v)", c.URL, c.Host)
			}
			unsupported++
			continue
		}
		supportedN++
		if (c.Host != nil) != ok || (ok && host != *c.Host) {
			t.Fatalf("hostOf(%q) = %q, %v; JS %v", c.URL, host, ok, c.Host)
		}
	}
	if supportedN < len(v.Hosts)/2 {
		t.Fatalf("subset too small: %d supported, %d unsupported", supportedN, unsupported)
	}
	t.Logf("%d urls: %d in subset, %d outside (treated as rejected)", len(v.Hosts), supportedN, unsupported)
}

func TestParseSignatureAgentMatchesOriginal(t *testing.T) {
	v := loadAgentsVectors(t)
	for i, c := range v.Parse {
		got := parseSignatureAgent(headerBytes(&c.Value))
		if len(got) != len(c.Expect) {
			t.Fatalf("parse[%d] %q = %+v, want %+v", i, c.Value, got, c.Expect)
		}
		for j, g := range got {
			w := c.Expect[j]
			if g.URL != headerBytes(&w.URL) || g.HasLabel != (w.Label != nil) || (w.Label != nil && g.Label != headerBytes(w.Label)) {
				t.Fatalf("parse[%d] %q entry %d = %+v, want %+v", i, c.Value, j, g, w)
			}
		}
	}
}

func TestSummarizeAgentMatchesOriginal(t *testing.T) {
	v := loadAgentsVectors(t)
	for i, c := range v.Summarize {
		var ver []*agentVerification
		if c.Verification != nil {
			ver = []*agentVerification{{Verified: c.Verification.Verified, Agent: c.Verification.Agent, Origin: c.Verification.Origin}}
		}
		got := summarizeAgent(wantEvidence(c.Found), ver...)
		if c.Expect == nil {
			if got != nil {
				t.Fatalf("summarize[%d] = %+v, want nil", i, got)
			}
			continue
		}
		name := ""
		if c.Expect.Name != nil {
			name = *c.Expect.Name
		}
		want := Agent{Detected: c.Expect.Detected, Name: name, Confidence: c.Expect.Confidence, Verified: c.Expect.Verified, Evidence: c.Expect.Evidence}
		if got == nil || !reflect.DeepEqual(*got, want) {
			t.Fatalf("summarize[%d] = %+v, want %+v", i, got, want)
		}
	}
}

func FuzzAgentFromHeaders(f *testing.F) {
	f.Add("Mozilla/5.0 (X11; Linux x86_64) Claude-Agent/1", `sig1="https://chatgpt.com/x"`, `"Windows"`)
	f.Add("", `"https://[::1"`, "")
	f.Add("meta-externalfetcher/1", "a=\"HTTPS://u:p@a.b:99999\"", `"`)
	f.Fuzz(func(t *testing.T, ua, sa, plat string) {
		ev := agentFromHeaders(Hints{UserAgent: ua, SignatureAgent: sa, ChUAPlatform: plat})
		summarizeAgent(ev)
		hostOf(sa)
	})
}
