package capcore

import (
	"encoding/json"
	"math"
	"reflect"
	"testing"
)

// Proof against the original: behavior-vectors.json holds the results of
// capjs-core 0.1.25 analyzeBehavior/validateTrace/traceDigest/agentFromTrace
// for synthetic traces, mutation fuzz and real Chromium/Firefox traces
// (tools/capvectors/gen-behavior.mjs).

type behaviorCase struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Undef bool   `json:"undef"`
	Ctx   struct {
		Strict    bool     `json:"strict"`
		Replayed  bool     `json:"replayed"`
		Threshold *float64 `json:"threshold"`
	} `json:"ctx"`
	Trace  json.RawMessage `json:"trace"`
	Raw    string          `json:"raw"`
	Expect struct {
		Invalid   *string  `json:"invalid"`
		Score     *string  `json:"score"`
		Verdict   string   `json:"verdict"`
		Flags     []string `json:"flags"`
		Signals   string   `json:"signals"`
		Digest    *string  `json:"digest"`
		DigestAll *string  `json:"digestAll"`
		Agent     []struct {
			Agent      *string `json:"agent"`
			Confidence string  `json:"confidence"`
			Evidence   string  `json:"evidence"`
		} `json:"agent"`
	} `json:"expect"`
}

type behaviorVectors struct {
	Cases   []behaviorCase `json:"cases"`
	ToFixed [][]any        `json:"toFixed"`
	Hypot   [][]float64    `json:"hypot"`
}

func loadBehaviorVectors(t *testing.T) behaviorVectors {
	t.Helper()
	data, err := readGzipFile("testdata/behavior-vectors.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	var v behaviorVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (c behaviorCase) parsed(t *testing.T) any {
	t.Helper()
	if c.Undef {
		return undef
	}
	text := c.Raw
	if text == "" {
		text = string(c.Trace)
	}
	v, ok := parseJSON(text)
	if !ok {
		t.Fatalf("%s: vector does not parse", c.Name)
	}
	return v
}

func TestBehaviorMatchesOriginal(t *testing.T) {
	v := loadBehaviorVectors(t)
	if len(v.Cases) < 3000 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	kinds := map[string]int{}
	for _, c := range v.Cases {
		kinds[c.Kind]++
		trace := c.parsed(t)
		want := c.Expect

		invalid := ""
		if want.Invalid != nil {
			invalid = *want.Invalid
		}
		if got := validateTrace(trace); got != invalid {
			t.Fatalf("%s: validateTrace = %q, want %q", c.Name, got, invalid)
		}

		ctx := behaviorCtx{Strict: c.Ctx.Strict, Replayed: c.Ctx.Replayed, Threshold: c.Ctx.Threshold}
		res := analyzeBehavior(trace, ctx)
		score := ""
		if res.Score != nil {
			score = jsNumToString(*res.Score)
		}
		wantScore := ""
		if want.Score != nil {
			wantScore = *want.Score
		}
		if score != wantScore || (res.Score == nil) != (want.Score == nil) {
			t.Fatalf("%s: score = %q, want %q", c.Name, score, wantScore)
		}
		if res.Verdict != want.Verdict {
			t.Fatalf("%s: verdict = %q, want %q", c.Name, res.Verdict, want.Verdict)
		}
		if len(res.Flags) != len(want.Flags) || (len(want.Flags) > 0 && !reflect.DeepEqual(res.Flags, want.Flags)) {
			t.Fatalf("%s: flags = %v, want %v", c.Name, res.Flags, want.Flags)
		}
		sig, err := json.Marshal(res.Signals)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(sig) != want.Signals {
			t.Fatalf("%s: signals\n got %s\nwant %s", c.Name, sig, want.Signals)
		}
		wantDigest := ""
		if want.Digest != nil {
			wantDigest = *want.Digest
		}
		if res.Digest != wantDigest {
			t.Fatalf("%s: digest = %q, want %q", c.Name, res.Digest, wantDigest)
		}

		tr, reason := parseTrace(trace)
		if (reason == "") != (want.DigestAll != nil) {
			t.Fatalf("%s: validity mismatch (digestAll)", c.Name)
		}
		if tr != nil {
			if got := traceDigest(tr); got != *want.DigestAll {
				t.Fatalf("%s: traceDigest = %s, want %s", c.Name, got, *want.DigestAll)
			}
		}

		ev := agentFromTrace(trace)
		if len(ev) != len(want.Agent) {
			t.Fatalf("%s: agentFromTrace = %v, want %v", c.Name, ev, want.Agent)
		}
		for i, e := range ev {
			w := want.Agent[i]
			wantAgent := ""
			if w.Agent != nil {
				wantAgent = *w.Agent
			}
			if e.Agent != wantAgent || e.Confidence != w.Confidence || e.Evidence != w.Evidence {
				t.Fatalf("%s: evidence[%d] = %+v, want %+v", c.Name, i, e, w)
			}
		}
	}
	t.Logf("%d cases: %v", len(v.Cases), kinds)
	for _, k := range []string{"real", "synthetic", "mutant", "agentclick", "thresh"} {
		if kinds[k] == 0 {
			t.Errorf("no %s cases", k)
		}
	}
}

func TestJSToFixed(t *testing.T) {
	v := loadBehaviorVectors(t)
	for _, c := range v.ToFixed {
		x, d, want := c[0].(float64), int(c[1].(float64)), c[2].(string)
		if d > 20 {
			continue // only 0..4 digits are used
		}
		if got := jsToFixed(x, d); got != want {
			t.Fatalf("toFixed(%v, %d) = %q, want %q", x, d, got, want)
		}
	}
	// Ties the stdlib rounds half-even.
	for _, c := range []struct {
		x    float64
		d    int
		want string
	}{{12.25, 1, "12.3"}, {0.0625, 3, "0.063"}, {2.5, 0, "3"}, {-2.5, 0, "-3"}, {0.5, 0, "1"}, {-0.0001, 3, "-0.000"}, {1e21, 2, "1e+21"}, {0, 1, "0.0"}} {
		if got := jsToFixed(c.x, c.d); got != c.want {
			t.Errorf("toFixed(%v, %d) = %q, want %q", c.x, c.d, got, c.want)
		}
	}
	if !math.IsNaN(bhRound(math.NaN(), 3)) {
		t.Error("round(NaN) is not NaN")
	}
}

func TestJSHypot(t *testing.T) {
	v := loadBehaviorVectors(t)
	for _, c := range v.Hypot {
		if got := jsHypot(c[0], c[1]); got != c[2] {
			t.Fatalf("hypot(%v, %v) = %v, want %v", c[0], c[1], got, c[2])
		}
	}
	if !math.IsInf(jsHypot(math.Inf(1), math.NaN()), 1) || !math.IsNaN(jsHypot(1, math.NaN())) || jsHypot(0, math.Copysign(0, -1)) != 0 {
		t.Error("hypot special values")
	}
}

func TestAnalyzeBehaviorDigestFormatting(t *testing.T) {
	// -0, NaN-free quantisation and non-pointer activation cx types.
	tr := map[string]any{
		"v": 1.0, "res": 0.1, "now": 10.0, "vis": 1.0, "last": -1.0, "us": -1.0,
		"env": []any{1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0},
		"n":   []any{0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
		"m":   []any{}, "k": []any{},
		"a": map[string]any{"k": 1.0, "tr": 1.0, "hid": 0.0, "t": 5.0, "u": 6.0, "cx": "  7 ", "cy": []any{2.0}},
	}
	got, reason := parseTrace(tr)
	if reason != "" {
		t.Fatal(reason)
	}
	if d := traceDigest(got); len(d) != 64 {
		t.Fatalf("digest %q", d)
	}
}

func FuzzAnalyzeBehavior(f *testing.F) {
	v := loadBehaviorVectorsFuzz()
	for i, c := range v.Cases {
		if i%25 != 0 {
			continue
		}
		if c.Raw != "" {
			f.Add(c.Raw)
		} else {
			f.Add(string(c.Trace))
		}
	}
	f.Add("null")
	f.Add("{}")
	f.Add(`{"v":1,"a":{"k":1}}`)
	f.Fuzz(func(t *testing.T, s string) {
		trace, ok := parseJSON(s)
		if !ok {
			return
		}
		for _, ctx := range []behaviorCtx{{}, {Strict: true, Replayed: true}} {
			res := analyzeBehavior(trace, ctx)
			if _, err := json.Marshal(res.Signals); err != nil {
				t.Fatal(err)
			}
			if res.Score != nil && (math.IsNaN(*res.Score) || *res.Score < 0 || *res.Score > 1) {
				t.Fatalf("score %v", *res.Score)
			}
		}
		agentFromTrace(trace)
		if m, isMap := trace.(map[string]any); isMap {
			if tr, _ := parseTrace(m); tr != nil && len(traceDigest(tr)) != 64 {
				t.Fatal("digest length")
			}
		}
	})
}

// loadBehaviorVectorsFuzz reads the vectors for the fuzz seed corpus (no
// *testing.T available in the seed phase); a missing file just means no seeds.
func loadBehaviorVectorsFuzz() behaviorVectors {
	var v behaviorVectors
	if data, err := readGzipFile("testdata/behavior-vectors.json.gz"); err == nil {
		_ = json.Unmarshal(data, &v)
	}
	return v
}

func TestStringConsts(t *testing.T) {
	// Guards the weight table against drift from capjs-core's BEHAVIOR_WEIGHTS.
	if len(behaviorWeights) != 18 || len(strongFlags) != 11 {
		t.Fatalf("weights %d strong %d", len(behaviorWeights), len(strongFlags))
	}
	if weakCap != 0.6 || suspiciousThreshold != 0.4 || maxMoves != 320 {
		t.Fatal("constants")
	}
}
