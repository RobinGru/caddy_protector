package capcore

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func instrServer(tb testing.TB, block bool) *Server {
	tb.Helper()
	return newServer(tb, constHasher(0), nil, func(c *Config) {
		c.Instrumentation, c.BlockAutomatedBrowsers = true, block
	})
}

// sealedMeta decrypts the instrumentation meta of a minted challenge.
func sealedMeta(tb testing.TB, ch Challenge) instrMeta {
	tb.Helper()
	payloadJSON, ok := jwtVerify(ch.Token, testSecret)
	if !ok {
		tb.Fatal("token does not verify")
	}
	var payload tokenPayload
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		tb.Fatal(err)
	}
	evJSON, err := decryptGCM(payload.EV, testSecret, gcmInfoFormat2)
	if err != nil {
		tb.Fatal(err)
	}
	var ev struct {
		Expected []instrExpected `json:"expected"`
	}
	if err := json.Unmarshal(evJSON, &ev); err != nil {
		tb.Fatal(err)
	}
	return ev.Expected[len(ev.Expected)-1].InstrMeta
}

// craftedInstr answers a challenge the way a browser would, minus the probe:
// a minimal valid bound payload d and the state derived from the binding.
func craftedInstr(tb testing.TB, meta instrMeta, d string) json.RawMessage {
	tb.Helper()
	bound := boundValues(meta.Binding, d)
	state := map[string]int64{}
	for i, v := range meta.Vars {
		state[v] = bound[i]
	}
	raw, err := json.Marshal(map[string]any{"i": meta.ID, "state": state, "d": d})
	if err != nil {
		tb.Fatal(err)
	}
	return raw
}

// minimalTrace is a valid, empty behavior trace (verdict no_interaction) in
// canonical key order.
const minimalTrace = `{"a":null,"env":[1000,800,1,1,0,0,0,0],"k":[],"last":-1,"m":[],"n":[0,0,0,0,0,0,0,0,0,0,0],"now":500,"res":0.1,"us":-1,"v":1,"vis":-1}`

const minimalD = `{"ag":[],"bh":` + minimalTrace + `,"ce":0,"el":10,"hp":null,"ia":null,"p":null,"v":1,"vp":null}`

func solutionsWith(n int, last string) []Solution {
	out := sols(n-1, "0")
	var s Solution
	if err := json.Unmarshal([]byte(last), &s); err != nil {
		panic(err)
	}
	return append(out, s)
}

func TestInstrumentationMint(t *testing.T) {
	s := instrServer(t, true)
	ch := mustChallenge(t, s, "example.com")
	if len(ch.Challenges) != 5 || ch.Challenges[3].Protocol != "hashwx" || ch.Challenges[4].Protocol != "instrumentation" {
		t.Fatalf("challenges: %+v", ch.Challenges)
	}
	blob := ch.Challenges[4].Payload.(instrSpec).Blob
	script := inflateBlob(t, blob)
	meta := sealedMeta(t, ch)
	if !strings.Contains(script, meta.ID) || !strings.Contains(script, "cap:instr") || !strings.Contains(script, "blocked: true") {
		t.Error("script does not belong to the sealed meta / lacks the block checks")
	}
	if meta.Expires == nil || int64(*meta.Expires) != ch.Expires || meta.IAT == nil || int64(*meta.IAT) != t0.UnixMilli() {
		t.Errorf("meta times: iat=%v expires=%v, token expires %d", meta.IAT, meta.Expires, ch.Expires)
	}
	if !meta.BlockAutomatedBrowsers || !meta.Behavior || meta.BehaviorEnforced == nil || *meta.BehaviorEnforced || len(meta.Vars) != 4 {
		t.Errorf("meta: %+v", meta)
	}
	off := mustChallenge(t, instrServer(t, false), "")
	if strings.Contains(inflateBlob(t, off.Challenges[4].Payload.(instrSpec).Blob), "blocked: true") {
		t.Error("block checks present with BlockAutomatedBrowsers off")
	}
	if _, err := New(Config{Secret: testSecret, BlockAutomatedBrowsers: true}, constHasher(0), NewMemoryNonceStore(1)); err == nil {
		t.Error("BlockAutomatedBrowsers without Instrumentation accepted")
	}
}

func TestInstrumentationRedeemSuccess(t *testing.T) {
	s := instrServer(t, false)
	ch := mustChallenge(t, s, "")
	meta := sealedMeta(t, ch)
	req := RedeemRequest{Token: ch.Token, Solutions: solutionsWith(5, `{"instr":`+string(craftedInstr(t, meta, minimalD))+`}`)}
	r := s.Redeem(context.Background(), "", req, t0.Add(time.Second))
	if !r.Success {
		t.Fatalf("redeem: %+v", r)
	}
	if !slices.Contains(r.RiskFlags, "probe_incomplete") || !slices.Contains(r.RiskFlags, "host_unreachable") {
		t.Errorf("risk flags: %v", r.RiskFlags)
	}
	if r2 := s.Redeem(context.Background(), "", req, t0.Add(time.Second)); r2.Reason != ReasonAlreadyRedeemed {
		t.Errorf("replay: %+v", r2)
	}

	// Block mode: a result without probe data is rejected after consumption.
	sb := instrServer(t, true)
	chb := mustChallenge(t, sb, "")
	reqb := RedeemRequest{Token: chb.Token, Solutions: solutionsWith(5, `{"instr":`+string(craftedInstr(t, sealedMeta(t, chb), minimalD))+`}`)}
	if r := sb.Redeem(context.Background(), "", reqb, t0); r.Success || r.Reason == "" || !strings.HasPrefix(r.Reason, "instr_") {
		t.Errorf("block mode without probe: %+v", r)
	}
}

func TestInstrumentationSolutionForms(t *testing.T) {
	cases := []struct {
		name, sol string
		block     bool
		want      string
	}{
		{"csp", `{"error":"csp_blocked"}`, false, ReasonInstrCSPBlocked},
		{"csp script", `{"error":"csp_script_blocked"}`, false, ReasonInstrCSPBlocked},
		{"natives", `{"error":"natives_tampered"}`, false, ReasonInstrNativesTampered},
		{"env", `{"error":"env_failed"}`, false, ReasonInstrEnvFailed},
		{"script", `{"error":"script_failed"}`, false, ReasonInstrScriptFailed},
		{"unknown error", `{"error":"weird"}`, false, ReasonInstrFailed},
		{"empty error string", `{"error":""}`, false, ReasonInstrFailed},
		{"timeout", `{"timeout":true}`, false, ReasonInstrTimeout},
		{"timeout not true", `{"timeout":1}`, false, ReasonInstrMissing},
		{"blocked off", `{"blocked":true}`, false, ReasonInstrFailed},
		{"blocked on", `{"blocked":true}`, true, ReasonInstrAutomatedBrowser},
		{"blocked beats error", `{"blocked":true,"error":"csp_blocked","timeout":true,"instr":{}}`, true, ReasonInstrAutomatedBrowser},
		{"error beats timeout", `{"error":"csp_blocked","timeout":true}`, false, ReasonInstrCSPBlocked},
		{"error not a string", `{"error":5,"timeout":true}`, false, ReasonInstrTimeout},
		{"timeout beats instr", `{"timeout":true,"instr":{}}`, false, ReasonInstrTimeout},
		{"empty object", `{}`, false, ReasonInstrMissing},
		{"hashwx-style nonce only", `{"nonce":"0"}`, false, ReasonInstrMissing},
		{"instr null", `{"instr":null}`, false, ReasonInstrMissing},
		{"instr zero", `{"instr":0}`, false, ReasonInstrMissing},
		{"instr empty string", `{"instr":""}`, false, ReasonInstrMissing},
		{"instr string", `{"instr":"x"}`, false, "missing_output"},
		{"instr array", `{"instr":[]}`, false, "missing_output"},
		{"instr empty object", `{"instr":{}}`, false, "id_mismatch"},
	}
	for _, c := range cases {
		s := instrServer(t, c.block)
		ch := mustChallenge(t, s, "")
		req := RedeemRequest{Token: ch.Token, Solutions: solutionsWith(5, c.sol)}
		r := s.Redeem(context.Background(), "", req, t0)
		if r.Success || r.Reason != c.want {
			t.Errorf("%s: %+v, want reason %s", c.name, r, c.want)
		}
		// The nonce was consumed before the instrumentation check.
		if r2 := s.Redeem(context.Background(), "", req, t0); r2.Reason != ReasonAlreadyRedeemed {
			t.Errorf("%s: retry: %+v, want already_redeemed", c.name, r2)
		}
	}
}

func TestInstrumentationOrdering(t *testing.T) {
	// An invalid hashwx solution fails before the nonce is consumed, so the
	// challenge stays redeemable.
	s := newServer(t, constHasher(^uint64(0)), nil, func(c *Config) { c.Instrumentation = true })
	ch := mustChallenge(t, s, "")
	req := RedeemRequest{Token: ch.Token, Solutions: solutionsWith(5, `{"timeout":true}`)}
	if r := s.Redeem(context.Background(), "", req, t0); r.Reason != ReasonInvalidSolution {
		t.Fatalf("invalid hashwx: %+v", r)
	}
	// Solutions in the wrong number are rejected like any other protocol.
	if r := s.Redeem(context.Background(), "", RedeemRequest{Token: ch.Token, Solutions: sols(4, "0")}, t0); r.Reason != ReasonInvalidSolutions {
		t.Errorf("missing instrumentation entry: %+v", r)
	}
	// A non-object instrumentation solution is invalid_solution (before consume).
	bad := RedeemRequest{Token: ch.Token, Solutions: append(sols(4, "0"), Solution{})}
	if r := s.Redeem(context.Background(), "", bad, t0); r.Reason != ReasonInvalidSolution {
		t.Errorf("non-object solution: %+v", r)
	}
}

func TestInstrumentationStale(t *testing.T) {
	s := instrServer(t, false)
	ch := mustChallenge(t, s, "")
	meta := sealedMeta(t, ch)
	stale := strings.Replace(minimalD, `"el":10`, `"el":700000`, 1)
	req := RedeemRequest{Token: ch.Token, Solutions: solutionsWith(5, `{"instr":`+string(craftedInstr(t, meta, stale))+`}`)}
	if r := s.Redeem(context.Background(), "", req, t0); r.Reason != "instr_stale" {
		t.Errorf("stale: %+v", r)
	}
	// The injectable clock decides: an element reporting 0 ms elapsed but
	// verified half an hour later is stale only through the token expiry.
	ch2 := mustChallenge(t, s, "")
	req2 := RedeemRequest{Token: ch2.Token, Solutions: solutionsWith(5, `{"instr":`+string(craftedInstr(t, sealedMeta(t, ch2), minimalD))+`}`)}
	if r := s.Redeem(context.Background(), "", req2, t0.Add(30*time.Minute)); r.Reason != ReasonExpired {
		t.Errorf("late redeem: %+v", r)
	}
}

func TestJSONTruthy(t *testing.T) {
	for raw, want := range map[string]bool{
		"": false, "null": false, "false": false, "true": true, "0": false, "-0": false, "0.0": false, "0e5": false,
		"1": true, `""`: false, `"0"`: true, "{}": true, "[]": true, "1e999": true,
	} {
		if got := jsonTruthy(json.RawMessage(raw)); got != want {
			t.Errorf("jsonTruthy(%q) = %v, want %v", raw, got, want)
		}
	}
}
