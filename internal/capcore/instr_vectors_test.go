package capcore

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/RobinGru/caddy_protector/v2/internal/tablehash"
)

// TestGoMintedInstrumentationForNode mints instrumentation challenges (block
// checks off and on) and writes them to $CAPCORE_GO_INSTR_OUT (default: a temp
// file). tools/capvectors/check-go-instr.mjs runs their scripts in real
// Chromium and Firefox and validates the results with the original
// capjs-core validateChallenge. This test itself does not need Node or a
// browser.
func TestGoMintedInstrumentationForNode(t *testing.T) {
	secret := []byte("go-minted-secret-0123456789abcdef")
	type entry struct {
		Name      string            `json:"name"`
		Scope     string            `json:"scope"`
		Block     bool              `json:"block"`
		Scenario  string            `json:"scenario,omitempty"`
		Headers   map[string]string `json:"headers,omitempty"`
		Challenge Challenge         `json:"challenge"`
	}
	entries := make([]entry, 0, 2+len(goBehaviorScenarios))
	for _, block := range []bool{false, true} {
		srv, err := New(Config{
			Secret: secret, Difficulty: 64, Count: 2, NoncesPerHash: 16,
			Instrumentation: true, BlockAutomatedBrowsers: block,
		}, constHasher(0), NewMemoryNonceStore(100))
		if err != nil {
			t.Fatal(err)
		}
		name := "instr_block_off"
		if block {
			name = "instr_block_on"
		}
		ch, err := srv.Challenge("example.com", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry{Name: name, Scope: "example.com", Block: block, Challenge: ch})
	}
	for _, sc := range goBehaviorScenarios {
		srv := newBehaviorServer(t, secret, sc.policy, nil)
		ch, err := srv.Challenge("example.com", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry{Name: sc.name, Scope: "example.com", Scenario: sc.scenario, Headers: sc.headers, Challenge: ch})
	}
	out := os.Getenv("CAPCORE_GO_INSTR_OUT")
	if out == "" {
		out = t.TempDir() + "/go-instr-challenges.json"
	}
	data, err := json.MarshalIndent(map[string]any{"secret": string(secret), "entries": entries}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestInstrBrowserFixtures redeems challenges minted by the original capjs-core
// and solved in real Chromium/Firefox (tools/capvectors/gen-instr-browser.mjs)
// with the Go port and expects the verdict, risk flags and blockedBy of the
// original.
func TestInstrBrowserFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/instr-browser-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Secret        string `json:"secret"`
		Scope         string `json:"scope"`
		Difficulty    uint64 `json:"difficulty"`
		Count         int    `json:"count"`
		NoncesPerHash int    `json:"noncesPerHash"`
		Fixtures      []struct {
			Name    string            `json:"name"`
			Block   bool              `json:"block"`
			Headers map[string]string `json:"headers"`
			Policy  *struct {
				B  int `json:"b"`
				AG int `json:"ag"`
			} `json:"behaviorPolicy"`
			NowMs     int64                                `json:"nowMs"`
			Token     string                               `json:"token"`
			Solutions []Solution                           `json:"solutions"`
			Hashes    []struct{ Seed, Nonce, Hash string } `json:"hashes"`
			Original  struct {
				Success   bool     `json:"success"`
				Reason    string   `json:"reason"`
				RiskFlags []string `json:"riskFlags"`
				Behavior  *struct {
					Score   *float64        `json:"score"`
					Verdict string          `json:"verdict"`
					Flags   []string        `json:"flags"`
					Signals json.RawMessage `json:"signals"`
				} `json:"behavior"`
				Agent json.RawMessage `json:"agent"`
			} `json:"original"`
			Verdict *struct {
				Valid     bool     `json:"valid"`
				Reason    string   `json:"reason"`
				RiskFlags []string `json:"riskFlags"`
				BlockedBy []string `json:"blockedBy"`
			} `json:"verdict"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Fixtures) < 36 {
		t.Fatalf("only %d fixtures", len(file.Fixtures))
	}
	for _, fx := range file.Fixtures {
		hasher := tablehash.Hasher{}
		for _, h := range fx.Hashes {
			v, err := strconv.ParseUint(h.Hash, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			hasher[h.Seed+":"+h.Nonce] = v
		}
		cfg := Config{
			Secret: []byte(file.Secret), Difficulty: file.Difficulty, Count: file.Count, NoncesPerHash: file.NoncesPerHash,
			Instrumentation: true, BlockAutomatedBrowsers: fx.Block,
			BehaviorReplay: NewMemoryNonceStore(10),
		}
		if fx.Policy != nil { // the policy of the token is what counts; the config only mints
			cfg.Behavior = BehaviorPolicy{BlockAgents: fx.Policy.AG, BlockAutomatedBehavior: fx.Policy.B == 1}
		}
		srv, err := New(cfg, hasher, NewMemoryNonceStore(10))
		if err != nil {
			t.Fatal(err)
		}
		req := RedeemRequest{Token: fx.Token, Solutions: fx.Solutions, Hints: hintsFromHeaders(fx.Headers)}
		r := srv.Redeem(context.Background(), file.Scope, req, time.UnixMilli(fx.NowMs))
		compareBehavior(t, fx.Name, r, fx.Original.Behavior != nil, fx.Original.Behavior, fx.Original.Agent)
		if r.Success != fx.Original.Success || r.Reason != fx.Original.Reason {
			t.Errorf("%s: Go %+v, original success=%v reason=%q", fx.Name, r, fx.Original.Success, fx.Original.Reason)
			continue
		}
		if fx.Verdict == nil {
			continue // blocked path: no instrumentation result to compare
		}
		if r.Success && !slices.Equal(r.RiskFlags, fx.Verdict.RiskFlags) {
			t.Errorf("%s: riskFlags %v, original %v", fx.Name, r.RiskFlags, fx.Verdict.RiskFlags)
		}
		if !slices.Equal(r.BlockedBy, fx.Verdict.BlockedBy) {
			t.Errorf("%s: blockedBy %v, original %v", fx.Name, r.BlockedBy, fx.Verdict.BlockedBy)
		}
		if r.Success && !slices.Equal(r.RiskFlags, fx.Original.RiskFlags) {
			t.Errorf("%s: riskFlags %v differ from validateChallenge %v", fx.Name, r.RiskFlags, fx.Original.RiskFlags)
		}
	}
}

// hintsFromHeaders maps Node-style lower-case request headers to Hints.
func hintsFromHeaders(h map[string]string) Hints {
	return Hints{UserAgent: h["user-agent"], SignatureAgent: h["signature-agent"], ChUAPlatform: h["sec-ch-ua-platform"]}
}

// compareBehavior requires Result.Behavior/Agent to equal the original's
// behavior object (without nested agent) and agent summary, compared as JSON.
func compareBehavior(t *testing.T, name string, r Result, haveBehavior bool, want *struct {
	Score   *float64        `json:"score"`
	Verdict string          `json:"verdict"`
	Flags   []string        `json:"flags"`
	Signals json.RawMessage `json:"signals"`
}, wantAgent json.RawMessage) {
	t.Helper()
	if !haveBehavior {
		if r.Behavior != nil {
			t.Errorf("%s: Go reports behavior, original none", name)
		}
	} else {
		if r.Behavior == nil {
			t.Errorf("%s: Go reports no behavior, original verdict %q", name, want.Verdict)
			return
		}
		got, _ := json.Marshal(r.Behavior)
		var g, w any
		_ = json.Unmarshal(got, &g)
		wb, _ := json.Marshal(want)
		_ = json.Unmarshal(wb, &w)
		if !jsonEqual(g, w) {
			t.Errorf("%s: behavior\n Go       %s\n original %s", name, got, wb)
		}
	}
	gotAgent, _ := json.Marshal(r.Agent)
	var g, w any
	_ = json.Unmarshal(gotAgent, &g)
	_ = json.Unmarshal(wantAgent, &w)
	if m, ok := g.(map[string]any); ok && m["name"] == "" {
		m["name"] = nil // Agent.Name "" is JS null
	}
	if !jsonEqual(g, w) {
		t.Errorf("%s: agent\n Go       %s\n original %s", name, gotAgent, wantAgent)
	}
}

func jsonEqual(a, b any) bool { return reflect.DeepEqual(a, b) }

const (
	testUAChrome  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	testUAChatGPT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot"
	testUAClaude  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/0.9.3 Chrome/130.0.6723.191 Electron/33.4.0 Safari/537.36"
)

// goBehaviorScenarios drive TestGoMintedInstrumentationForNode: scripted
// browser input (tools/capvectors/browser.mjs), request headers and the
// policy configured in Go.
var goBehaviorScenarios = []struct {
	name, scenario string
	headers        map[string]string
	policy         BehaviorPolicy
}{
	{"go-idle-default", "idle", map[string]string{"user-agent": testUAChrome}, BehaviorPolicy{BlockAgents: 1}},
	{"go-idle-chatgpt-ag1", "idle", map[string]string{"user-agent": testUAChatGPT}, BehaviorPolicy{BlockAgents: 1}},
	{"go-idle-chatgpt-ag0", "idle", map[string]string{"user-agent": testUAChatGPT}, BehaviorPolicy{}},
	{"go-idle-claude-ag1", "idle", map[string]string{"user-agent": testUAClaude}, BehaviorPolicy{BlockAgents: 1}},
	{"go-idle-claude-ag2", "idle", map[string]string{"user-agent": testUAClaude}, BehaviorPolicy{BlockAgents: 2}},
	{"go-idle-signature-ag2", "idle", map[string]string{"user-agent": testUAChrome, "signature-agent": `"https://chatgpt.com"`}, BehaviorPolicy{BlockAgents: 2}},
	{"go-idle-b1", "idle", map[string]string{"user-agent": testUAChrome}, BehaviorPolicy{BlockAutomatedBehavior: true}},
	{"go-human-b1-ag1", "human", map[string]string{"user-agent": testUAChrome}, BehaviorPolicy{BlockAgents: 1, BlockAutomatedBehavior: true}},
	{"go-direct-b1-ag1", "direct", map[string]string{"user-agent": testUAChrome}, BehaviorPolicy{BlockAgents: 1, BlockAutomatedBehavior: true}},
	{"go-direct-b0-ag2", "direct", map[string]string{"user-agent": testUAChrome}, BehaviorPolicy{BlockAgents: 2}},
	{"go-key-b1-ag1", "key", map[string]string{"user-agent": testUAChrome}, BehaviorPolicy{BlockAgents: 1, BlockAutomatedBehavior: true}},
}

func newBehaviorServer(tb testing.TB, secret []byte, p BehaviorPolicy, mod func(*Config)) *Server {
	tb.Helper()
	cfg := Config{
		Secret: secret, Difficulty: 64, Count: 2, NoncesPerHash: 16,
		Instrumentation: true, Behavior: p, BehaviorReplay: NewMemoryNonceStore(100),
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := New(cfg, constHasher(0), NewMemoryNonceStore(100))
	if err != nil {
		tb.Fatal(err)
	}
	return srv
}

// TestGoRedeemsBrowserSolvedForNode redeems what check-go-instr.mjs --out
// recorded (Go-minted challenges solved in real browsers) with Go and
// compares success, reason, risk flags, behavior and agent with the original
// capjs-core verdict. Set CAPCORE_GO_INSTR_SOLVED to that file.
func TestGoRedeemsBrowserSolvedForNode(t *testing.T) {
	path := os.Getenv("CAPCORE_GO_INSTR_SOLVED")
	if path == "" {
		t.Skip("CAPCORE_GO_INSTR_SOLVED not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Secret  string `json:"secret"`
		Entries []struct {
			Name      string            `json:"name"`
			NowMs     int64             `json:"nowMs"`
			Token     string            `json:"token"`
			Solutions []Solution        `json:"solutions"`
			Headers   map[string]string `json:"headers"`
			Original  struct {
				Success   bool     `json:"success"`
				Reason    string   `json:"reason"`
				RiskFlags []string `json:"riskFlags"`
				Behavior  *struct {
					Score   *float64        `json:"score"`
					Verdict string          `json:"verdict"`
					Flags   []string        `json:"flags"`
					Signals json.RawMessage `json:"signals"`
				} `json:"behavior"`
				Agent json.RawMessage `json:"agent"`
			} `json:"original"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Entries) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range file.Entries {
		srv := newBehaviorServer(t, []byte(file.Secret), BehaviorPolicy{}, nil)
		r := srv.Redeem(context.Background(), "example.com", RedeemRequest{Token: e.Token, Solutions: e.Solutions, Hints: hintsFromHeaders(e.Headers)}, time.UnixMilli(e.NowMs))
		if r.Success != e.Original.Success || r.Reason != e.Original.Reason {
			t.Errorf("%s: Go success=%v reason=%q, original success=%v reason=%q", e.Name, r.Success, r.Reason, e.Original.Success, e.Original.Reason)
			continue
		}
		if r.Success && !slices.Equal(r.RiskFlags, e.Original.RiskFlags) {
			t.Errorf("%s: riskFlags %v, original %v", e.Name, r.RiskFlags, e.Original.RiskFlags)
		}
		compareBehavior(t, e.Name, r, e.Original.Behavior != nil, e.Original.Behavior, e.Original.Agent)
		t.Logf("%s: success=%v reason=%q verdict=%v", e.Name, r.Success, r.Reason, e.Original.Behavior != nil && e.Original.Behavior.Verdict != "")
	}
}
