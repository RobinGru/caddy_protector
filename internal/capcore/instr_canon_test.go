package capcore

import (
	"encoding/json"
	"os"
	"testing"
)

func readVectors(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// Vectors come from the original capjs-core 0.1.25 parseBound/serializeBound/
// boundValues (tools/capvectors/gen-canon.mjs).
func TestCanonVectors(t *testing.T) {
	var f struct {
		Canon []struct {
			D     string  `json:"d"`
			OK    bool    `json:"ok"`
			Canon *string `json:"canon"`
		} `json:"canon"`
		Bound []struct {
			Binding instrBinding `json:"binding"`
			D       string       `json:"d"`
			Values  []int64      `json:"values"`
		} `json:"bound"`
	}
	readVectors(t, "instr-canon-vectors.json", &f)
	if len(f.Canon) < 500 || len(f.Bound) < 100 {
		t.Fatalf("vectors missing: %d/%d", len(f.Canon), len(f.Bound))
	}
	for i, c := range f.Canon {
		if got := parseBound(c.D) != nil; got != c.OK {
			t.Errorf("canon[%d] %q: accepted=%v want %v", i, c.D, got, c.OK)
		}
		if v, ok := parseJSON(c.D); ok != (c.Canon != nil) {
			t.Errorf("canon[%d] %q: parse ok=%v want %v", i, c.D, ok, c.Canon != nil)
		} else if ok && !hasUnsafeKey(v) { // JS assigns __proto__ as prototype when canonicalizing; rejected anyway
			if got := serializeBound(v); got != *c.Canon {
				t.Errorf("canon[%d] %q: canonical %q want %q", i, c.D, got, *c.Canon)
			}
		}
	}
	for i, b := range f.Bound {
		got := boundValues(&b.Binding, b.D)
		for j := range b.Values {
			if got[j] != b.Values[j] {
				t.Errorf("bound[%d]: %v want %v", i, got, b.Values)
				break
			}
		}
	}
}

func TestJSNumToString(t *testing.T) {
	for in, want := range map[float64]string{
		1e21: "1e+21", 1e20: "100000000000000000000", 1e-7: "1e-7", 1e-6: "0.000001",
		123456789: "123456789", 0.1: "0.1", 5e-324: "5e-324", 1.5e300: "1.5e+300", -2.5e-5: "-0.000025",
	} {
		if got := jsNumToString(in); got != want {
			t.Errorf("%v: %q want %q", in, got, want)
		}
	}
}
