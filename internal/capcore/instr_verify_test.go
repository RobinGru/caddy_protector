package capcore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func checksHash(cs []detectCheck) string {
	rows := make([]string, len(cs))
	for i, c := range cs {
		rows[i] = fmt.Sprintf("%s\x1f%t\x1f%s\x1f%t", c.ID, c.Passed, c.Detail, c.Gating)
	}
	// Node hashes lone surrogates as U+FFFD; WTF-8 bytes would differ.
	sum := sha256.Sum256([]byte(strings.ToValidUTF8(strings.Join(rows, "\x1e"), "\ufffd")))
	return hex.EncodeToString(sum[:])
}

// Vectors come from the original verifyInstrumentationResult of capjs-core
// 0.1.25 (recorded browser runs and built payloads, tools/capvectors/gen-verify.mjs).
func TestVerifyInstrVectors(t *testing.T) {
	var f struct {
		Vectors []struct {
			Name      string          `json:"name"`
			Meta      json.RawMessage `json:"meta"`
			Payload   json.RawMessage `json:"payload"`
			Now       float64         `json:"now"`
			Valid     bool            `json:"valid"`
			Reason    *string         `json:"reason"`
			RiskFlags []string        `json:"riskFlags"`
			BlockedBy []string        `json:"blockedBy"`
			Checks    *string         `json:"checks"`
		} `json:"vectors"`
	}
	readVectors(t, "instr-verify-vectors.json", &f)
	if len(f.Vectors) < 200 {
		t.Fatalf("vectors missing: %d", len(f.Vectors))
	}
	reasons := map[string]bool{}
	for _, v := range f.Vectors {
		var meta *instrMeta
		if bytes.HasPrefix(v.Meta, []byte("{")) {
			meta = &instrMeta{}
			if err := json.Unmarshal(v.Meta, meta); err != nil {
				t.Fatalf("%s: meta: %v", v.Name, err)
			}
		}
		var out *instrOutput
		payload := v.Payload
		if bytes.Contains(payload, []byte(`"$repeat"`)) {
			var m map[string]any
			if err := json.Unmarshal(payload, &m); err != nil {
				t.Fatal(err)
			}
			rep := m["d"].(map[string]any)["$repeat"].([]any)
			m["d"] = strings.Repeat(rep[0].(string), int(rep[1].(float64)))
			payload, _ = json.Marshal(m)
		}
		if len(payload) > 0 {
			if err := json.Unmarshal(payload, &out); err != nil {
				t.Fatalf("%s: payload: %v", v.Name, err)
			}
		}
		got := verifyInstr(meta, out, time.UnixMilli(int64(v.Now)))
		want := ""
		if v.Reason != nil {
			want = *v.Reason
		}
		reasons[want] = true
		wantChecks := ""
		if v.Checks != nil {
			wantChecks = *v.Checks
		}
		gotChecks := ""
		if got.Checks != nil {
			gotChecks = checksHash(got.Checks)
		}
		if got.Valid != v.Valid || got.Reason != want ||
			(got.RiskFlags == nil) != (v.RiskFlags == nil) || !slices.Equal(got.RiskFlags, v.RiskFlags) ||
			(got.BlockedBy == nil) != (v.BlockedBy == nil) || !slices.Equal(got.BlockedBy, v.BlockedBy) ||
			gotChecks != wantChecks {
			t.Errorf("%s: got valid=%v reason=%q risk=%v blocked=%v checks=%.8s; want valid=%v reason=%q risk=%v blocked=%v checks=%.8s",
				v.Name, got.Valid, got.Reason, got.RiskFlags, got.BlockedBy, gotChecks, v.Valid, want, v.RiskFlags, v.BlockedBy, wantChecks)
		}
	}
	if len(reasons) < 12 {
		t.Errorf("vectors cover only %d verdicts", len(reasons))
	}
}
