package capcore

import (
	"encoding/json"
	"slices"
	"testing"
)

// setPath replays the path edits of tools/capvectors/gen-detect.mjs.
func setPath(o any, path []any, val any, del bool) any {
	if len(path) == 0 {
		return val
	}
	rest := path[1:]
	child := func(cur any) any {
		if len(rest) == 0 {
			return nil
		}
		switch cur.(type) {
		case map[string]any, []any:
			return cur
		}
		return map[string]any{}
	}
	switch c := o.(type) {
	case map[string]any:
		key := ""
		switch k := path[0].(type) {
		case string:
			key = k
		case float64:
			key = jsNumToString(k)
		}
		if len(rest) == 0 {
			if del {
				delete(c, key)
			} else {
				c[key] = val
			}
			return c
		}
		c[key] = setPath(child(c[key]), rest, val, del)
		return c
	case []any:
		k, ok := path[0].(float64)
		if !ok {
			return c // non-index property of an array does not survive JSON
		}
		i := int(k)
		for len(c) <= i {
			c = append(c, nil)
		}
		if len(rest) == 0 {
			if del {
				c[i] = nil
			} else {
				c[i] = val
			}
			return c
		}
		c[i] = setPath(child(c[i]), rest, val, del)
		return c
	}
	return o
}

func deepCopy(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Vectors come from the original capjs-core 0.1.25 detectAutomation, bases
// recorded from Chromium/Firefox (tools/capvectors/gen-detect.mjs).
func TestDetectVectors(t *testing.T) {
	var f struct {
		FontStackCount int `json:"fontStackCount"`
		Bases          []struct {
			Name   string  `json:"name"`
			Vector any     `json:"vector"`
			Result [][]any `json:"result"`
		} `json:"bases"`
		Vectors []struct {
			Name      string   `json:"name"`
			Base      int      `json:"base"`
			Sets      [][]any  `json:"sets"`
			Pass      bool     `json:"pass"`
			BlockedBy []string `json:"blockedBy"`
			RiskFlags []string `json:"riskFlags"`
			Diff      [][]any  `json:"diff"`
		} `json:"vectors"`
		Direct []struct {
			S   any          `json:"s"`
			Res detectResult `json:"res"`
		} `json:"direct"`
	}
	readVectors(t, "detect-vectors.json", &f)
	if len(f.Bases) < 4 || len(f.Vectors) < 400 {
		t.Fatalf("vectors missing: %d bases, %d vectors", len(f.Bases), len(f.Vectors))
	}
	rows := func(cs []detectCheck) [][]any {
		out := make([][]any, len(cs))
		for i, c := range cs {
			out[i] = []any{c.ID, c.Passed, c.Detail, c.Gating}
		}
		return out
	}
	toJSON := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for i, v := range f.Vectors {
		base := f.Bases[v.Base]
		vec := deepCopy(t, base.Vector)
		for _, s := range v.Sets {
			val, del := s[1], false
			if m, ok := val.(map[string]any); ok && m["$del"] == true {
				del = true
			}
			vec = setPath(vec, s[0].([]any), deepCopy(t, val), del)
		}
		want := make([][]any, len(base.Result))
		copy(want, base.Result)
		for _, d := range v.Diff {
			want[int(d[0].(float64))] = d[1:]
		}
		got := detectAutomation(vec, f.FontStackCount)
		if got.Pass != v.Pass || !slices.Equal(got.BlockedBy, v.BlockedBy) || !slices.Equal(got.RiskFlags, v.RiskFlags) {
			t.Errorf("[%d] %s/%s: pass=%v blockedBy=%v riskFlags=%v want pass=%v %v %v", i, base.Name, v.Name, got.Pass, got.BlockedBy, got.RiskFlags, v.Pass, v.BlockedBy, v.RiskFlags)
			continue
		}
		if g, w := toJSON(rows(got.Checks)), toJSON(want); g != w {
			t.Errorf("[%d] %s/%s: checks differ:\n got %s\nwant %s", i, base.Name, v.Name, g, w)
		}
	}
	for i, d := range f.Direct {
		got := detectAutomation(d.S, f.FontStackCount)
		if got.Pass != d.Res.Pass || !slices.Equal(got.BlockedBy, d.Res.BlockedBy) || len(got.Checks) != len(d.Res.Checks) {
			t.Errorf("direct[%d] %v: %+v want %+v", i, d.S, got, d.Res)
		}
	}
}
