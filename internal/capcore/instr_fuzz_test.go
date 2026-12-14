package capcore

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// FuzzInstrBoundData fuzzes the client-controlled bound payload "d" of the
// instrumentation result after it passed the binding check: the state is
// computed from d with boundValues like a browser would, so every input
// reaches parseBound, boundDataValid, the gate, the detection and the behavior
// evaluation. Invariants: no panic, and a verdict is either accepted without a
// reason or rejected with a non-empty reason.
func FuzzInstrBoundData(f *testing.F) {
	type target struct {
		proto   instrumentationProtocol
		expect  json.RawMessage
		meta    instrMeta
		srv     *Server
		bhState behaviorPolicy
	}
	targets := make([]target, 0, 2)
	for _, block := range []bool{false, true} {
		s := instrServer(f, block)
		meta := sealedMeta(f, mustChallenge(f, s, ""))
		expect, err := json.Marshal(map[string]any{"instrMeta": meta})
		if err != nil {
			f.Fatal(err)
		}
		targets = append(targets, target{
			proto:   instrumentationProtocol{block: block},
			expect:  expect,
			meta:    meta,
			srv:     s,
			bhState: *newBehaviorPolicy(BehaviorPolicy{BlockAgents: 2, BlockAutomatedBehavior: true}),
		})
	}
	f.Add(minimalD)
	f.Add(strings.Replace(minimalD, `"p":null`, `"p":{}`, 1))
	f.Add(strings.Replace(minimalD, `"ag":[]`, `"ag":["automation"]`, 1))
	f.Add(strings.Replace(minimalD, `"ia":null`, `"ia":[1,2]`, 1))
	f.Add(strings.Replace(minimalD, `"bh":`+minimalTrace, `"bh":null`, 1))
	f.Add(`{}`)
	f.Add(`[`)
	f.Add("\xff\xfe")
	f.Fuzz(func(t *testing.T, d string) {
		for _, tg := range targets {
			raw := craftedInstr(t, tg.meta, d)
			now := t0.Add(time.Second)
			v := tg.proto.VerifyAfterConsume(tg.expect, Solution{Instr: raw, valid: true}, now)
			if v.Reason != "" {
				continue
			}
			out := tg.srv.evaluateBehavior(tg.bhState, v.Trace, now.UnixMilli()+60_000, Hints{UserAgent: "fuzz"}, v.Bound, now)
			if out.reason == "" && out.behavior == nil {
				t.Fatalf("accepted without behavior result for d=%q", d)
			}
		}
	})
}
