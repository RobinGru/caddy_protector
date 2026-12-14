package capcore

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func behaviorServer(tb testing.TB, p BehaviorPolicy, replay BehaviorReplayStore) *Server {
	tb.Helper()
	return newServer(tb, constHasher(0), nil, func(c *Config) {
		c.Instrumentation, c.Behavior, c.BehaviorReplay = true, p, replay
	})
}

// boundD serializes bound data like the browser script does (canonical form).
// trace nil means data.bh = null; host false leaves data.hp null.
func boundD(tb testing.TB, trace map[string]any, host bool) string {
	tb.Helper()
	var d map[string]any
	if err := json.Unmarshal([]byte(minimalD), &d); err != nil {
		tb.Fatal(err)
	}
	if host {
		d["hp"] = map[string]any{}
	}
	if trace == nil {
		d["bh"] = nil
	} else {
		d["bh"] = trace
	}
	return serializeBound(d)
}

// movesTrace is a valid trace with n pointer moves (digest from 8 moves on).
func movesTrace(n int) map[string]any {
	moves := make([]any, n)
	for i := range moves {
		moves[i] = []any{float64(10 + 16*i), float64(100 + 3*i*i), float64(200 + 7*i), 1.0, 0.0}
	}
	var tr map[string]any
	if err := json.Unmarshal([]byte(minimalTrace), &tr); err != nil {
		panic(err)
	}
	tr["m"] = moves
	tr["now"] = 5000.0
	return tr
}

func redeemD(tb testing.TB, s *Server, d string, hints Hints) Result {
	tb.Helper()
	ch := mustChallenge(tb, s, "")
	req := RedeemRequest{Token: ch.Token, Solutions: solutionsWith(5, `{"instr":`+string(craftedInstr(tb, sealedMeta(tb, ch), d))+`}`), Hints: hints}
	return s.Redeem(context.Background(), "", req, t0.Add(time.Second))
}

func TestBehaviorMintPolicy(t *testing.T) {
	cases := []struct {
		p        BehaviorPolicy
		wantBH   string
		enforced bool
	}{
		{BehaviorPolicy{}, `"bh":{"b":0,"s":0,"r":0,"th":0.75,"ag":0,"va":0}}`, false},
		{BehaviorPolicy{BlockAgents: 1}, `"bh":{"b":0,"s":0,"r":0,"th":0.75,"ag":1,"va":0}}`, true},
		{BehaviorPolicy{BlockAgents: 2, BlockAutomatedBehavior: true}, `"bh":{"b":1,"s":0,"r":0,"th":0.75,"ag":2,"va":0}}`, true},
		{BehaviorPolicy{BlockAutomatedBehavior: true}, `"bh":{"b":1,"s":0,"r":0,"th":0.75,"ag":0,"va":0}}`, true},
	}
	for _, c := range cases {
		ch := mustChallenge(t, behaviorServer(t, c.p, nil), "example.com")
		if !ch.Behavior {
			t.Errorf("%+v: Challenge.Behavior false", c.p)
		}
		payload, ok := jwtVerify(ch.Token, testSecret)
		if !ok || !strings.HasSuffix(string(payload), `,"sk":"example.com",`+c.wantBH) {
			t.Errorf("%+v: payload %s", c.p, payload)
		}
		if m := sealedMeta(t, ch); !m.Behavior || m.BehaviorEnforced == nil || *m.BehaviorEnforced != c.enforced {
			t.Errorf("%+v: meta %+v", c.p, m)
		}
		if out, _ := json.Marshal(ch); !strings.HasSuffix(string(out), `"behavior":true}`) {
			t.Errorf("%+v: challenge JSON does not end with behavior:true", c.p)
		}
	}
	plain := mustChallenge(t, newServer(t, constHasher(0), nil, nil), "")
	if plain.Behavior {
		t.Error("behavior set without instrumentation")
	}
	if payload, _ := jwtVerify(plain.Token, testSecret); strings.Contains(string(payload), `"bh"`) {
		t.Errorf("bh in payload without instrumentation: %s", payload)
	}
	for _, cfg := range []Config{
		{Secret: testSecret, Instrumentation: true, Behavior: BehaviorPolicy{BlockAgents: 3}},
		{Secret: testSecret, Instrumentation: true, Behavior: BehaviorPolicy{BlockAgents: -1}},
		{Secret: testSecret, Behavior: BehaviorPolicy{BlockAgents: 1}},
	} {
		if _, err := New(cfg, constHasher(0), NewMemoryNonceStore(1)); err == nil {
			t.Errorf("invalid config accepted: %+v", cfg.Behavior)
		}
	}
}

func TestBehaviorOutcomes(t *testing.T) {
	chatgpt := Hints{UserAgent: testUAChatGPT}
	claude := Hints{UserAgent: testUAClaude}
	malformed := map[string]any{"v": 1.0}
	cases := []struct {
		name    string
		p       BehaviorPolicy
		trace   map[string]any
		hints   Hints
		reason  string
		verdict string
		flag    string // expected in RiskFlags on success
	}{
		{"idle passes", BehaviorPolicy{}, movesTrace(0), Hints{}, "", "no_interaction", ""},
		{"b1 idle passes (r=0)", BehaviorPolicy{BlockAutomatedBehavior: true}, movesTrace(0), Hints{}, "", "no_interaction", ""},
		{"malformed flagged", BehaviorPolicy{}, malformed, Hints{}, "", "automated", "bh_malformed"},
		{"malformed blocked by b1", BehaviorPolicy{BlockAutomatedBehavior: true}, malformed, Hints{}, ReasonBehaviorAutomated, "automated", ""},
		{"null trace", BehaviorPolicy{}, nil, Hints{}, ReasonBehaviorMissing, "", ""},
		{"agent high ag0 passes", BehaviorPolicy{}, movesTrace(0), chatgpt, "", "agent", "agent:chatgpt-user"},
		{"agent high ag1 blocked", BehaviorPolicy{BlockAgents: 1}, movesTrace(0), chatgpt, ReasonBehaviorAgent, "agent", ""},
		{"agent medium ag1 passes", BehaviorPolicy{BlockAgents: 1}, movesTrace(0), claude, "", "agent", "agent:claude-desktop"},
		{"agent medium ag2 blocked", BehaviorPolicy{BlockAgents: 2}, movesTrace(0), claude, ReasonBehaviorAgent, "agent", ""},
		// minimalD has no host data (hp null): with ag > 0 the instrumentation
		// host is required.
		{"host required for ag", BehaviorPolicy{BlockAgents: 1}, movesTrace(0), Hints{}, "instr_host_unreachable", "", ""},
	}
	for _, c := range cases {
		s := behaviorServer(t, c.p, nil)
		r := redeemD(t, s, boundD(t, c.trace, c.reason != "instr_host_unreachable" && c.name != "host required for ag"), c.hints)
		switch c.reason {
		case ReasonBehaviorMissing, "instr_host_unreachable":
			if r.Success || r.Reason != c.reason {
				t.Errorf("%s: %+v", c.name, r)
			}
			continue
		}
		if r.Success != (c.reason == "") || r.Reason != c.reason {
			t.Errorf("%s: success=%v reason=%q, want reason %q", c.name, r.Success, r.Reason, c.reason)
			continue
		}
		if r.Behavior == nil || r.Behavior.Verdict != c.verdict {
			t.Errorf("%s: behavior %+v, want verdict %q", c.name, r.Behavior, c.verdict)
		}
		if c.flag != "" && !slices.Contains(r.RiskFlags, c.flag) {
			t.Errorf("%s: riskFlags %v lack %q", c.name, r.RiskFlags, c.flag)
		}
	}
}

func TestBehaviorReplay(t *testing.T) {
	store := NewMemoryNonceStore(100)
	s := behaviorServer(t, BehaviorPolicy{}, store)
	d := boundD(t, movesTrace(10), true)
	first := redeemD(t, s, d, Hints{})
	if !first.Success || slices.Contains(first.RiskFlags, "bh_replayed") {
		t.Fatalf("first redeem: %+v", first)
	}
	second := redeemD(t, s, d, Hints{})
	if !second.Success || !slices.Contains(second.RiskFlags, "bh_replayed") || !slices.Contains(second.Behavior.Flags, "bh_replayed") {
		t.Fatalf("replayed trace not flagged: %+v", second)
	}
	if second.Behavior.Verdict == first.Behavior.Verdict && second.Behavior.Score != nil && first.Behavior.Score != nil && *second.Behavior.Score <= *first.Behavior.Score {
		t.Errorf("replay did not raise the score: %v -> %v", *first.Behavior.Score, *second.Behavior.Score)
	}

	// A full store fails open with bh_replay_unchecked.
	full := NewMemoryNonceStore(1)
	full.TryConsume("other", time.Hour, t0)
	r := redeemD(t, behaviorServer(t, BehaviorPolicy{}, full), d, Hints{})
	if !r.Success || !slices.Contains(r.RiskFlags, "bh_replay_unchecked") || !slices.Contains(r.Behavior.Flags, "bh_replay_unchecked") {
		t.Errorf("full replay store: %+v", r)
	}

	// Without a store nothing is checked or flagged.
	r = redeemD(t, behaviorServer(t, BehaviorPolicy{}, nil), d, Hints{})
	if !r.Success || slices.Contains(r.RiskFlags, "bh_replayed") || slices.Contains(r.RiskFlags, "bh_replay_unchecked") {
		t.Errorf("no replay store: %+v", r)
	}
}

// TestBehaviorHintsWithoutPolicy covers the branch for tokens without bh
// (upstream else branch): only header evidence is evaluated and never blocks.
func TestBehaviorHintsWithoutPolicy(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	ch := mustChallenge(t, s, "")
	req := RedeemRequest{Token: ch.Token, Solutions: sols(4, "0"), Hints: Hints{UserAgent: testUAChatGPT}}
	r := s.Redeem(context.Background(), "", req, t0.Add(time.Second))
	if !r.Success || r.Behavior != nil || r.Agent == nil || r.Agent.Name != "chatgpt-user" || !slices.Contains(r.RiskFlags, "agent:chatgpt-user") {
		t.Errorf("redeem: %+v agent %+v", r, r.Agent)
	}
}
