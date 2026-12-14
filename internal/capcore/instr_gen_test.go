package capcore

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"
)

// streamRand is the deterministic stream shared with the patched Node run in
// tools/capvectors/gen-instr-diff.mjs (SplitMix64; one draw per Math.random,
// randomInt and 8 bytes of randomBytes).
type streamRand struct {
	state uint64
	draws int
}

func (s *streamRand) next() uint64 {
	s.draws++
	s.state += 0x9e3779b97f4a7c15
	z := s.state
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

func (s *streamRand) Float64() float64 { return float64(s.next()>>11) / (1 << 53) }

func (s *streamRand) Int(lo, hi uint32) uint32 { return lo + uint32(s.next()%uint64(hi-lo)) }

func (s *streamRand) Bytes(n int) []byte {
	out := make([]byte, 0, n+8)
	for len(out) < n {
		out = binary.LittleEndian.AppendUint64(out, s.next())
	}
	return out[:n]
}

func (s *streamRand) Err() error { return nil }

type genGolden struct {
	NowMs int64 `json:"nowMs"`
	Cases []struct {
		Seed     uint64   `json:"seed"`
		Block    bool     `json:"block"`
		Behavior bool     `json:"behavior"`
		Draws    int      `json:"draws"`
		ID       string   `json:"id"`
		Iat      int64    `json:"iat"`
		Vars     []string `json:"vars"`
		Binding  struct {
			PV []int64 `json:"pv"`
			SL []int64 `json:"sl"`
			HS []int64 `json:"hs"`
			J  []int64 `json:"j"`
		} `json:"binding"`
		ScriptLength int    `json:"scriptLength"`
		ScriptSHA256 string `json:"scriptSha256"`
		Script       string `json:"script"`
	} `json:"cases"`
}

// TestGenerateInstrMatchesOriginal feeds the stream used by
// tools/capvectors/gen-instr-diff.mjs to the Go generator and compares it with
// the output of the original generateInstrumentation (level 2): same random
// draws in the same order, identical inflated script, identical binding.
func TestGenerateInstrMatchesOriginal(t *testing.T) {
	data, err := os.ReadFile("testdata/instr-gen-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var gold genGolden
	if err := json.Unmarshal(data, &gold); err != nil {
		t.Fatal(err)
	}
	if len(gold.Cases) < 48 {
		t.Fatalf("golden has only %d cases", len(gold.Cases))
	}
	for _, c := range gold.Cases {
		r := &streamRand{state: c.Seed}
		g, err := generateInstr(r, gold.NowMs, c.Block, c.Behavior)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("seed=%d block=%v behavior=%v", c.Seed, c.Block, c.Behavior)
		if r.draws != c.Draws {
			t.Errorf("%s: %d random draws, original %d", name, r.draws, c.Draws)
		}
		if g.ID != c.ID || g.Iat != c.Iat || !slices.Equal(g.Vars, c.Vars) ||
			!slices.Equal(g.PV, c.Binding.PV) || !slices.Equal(g.SL, c.Binding.SL) ||
			!slices.Equal(g.HS, c.Binding.HS) || !slices.Equal(g.J, c.Binding.J) {
			t.Errorf("%s: id/vars/binding differ from original: %+v", name, g)
		}
		if n := utf16Len(g.Script); n != c.ScriptLength {
			t.Errorf("%s: script length %d, original %d", name, n, c.ScriptLength)
		}
		if sum := sha256.Sum256([]byte(g.Script)); hex.EncodeToString(sum[:]) != c.ScriptSHA256 {
			t.Errorf("%s: script sha256 differs from original", name)
		}
		if c.Script != "" && g.Script != c.Script {
			t.Errorf("%s: script text differs from original at byte %d", name, firstDiff(g.Script, c.Script))
		}
		inflated := inflateBlob(t, g.Blob)
		if inflated != g.Script {
			t.Errorf("%s: blob does not inflate to the script", name)
		}
	}
}

func firstDiff(a, b string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return min(len(a), len(b))
}

func inflateBlob(tb testing.TB, blob string) string {
	tb.Helper()
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		tb.Fatal(err)
	}
	out, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		tb.Fatal(err)
	}
	return string(out)
}

func TestInstrSignalsIntegrity(t *testing.T) {
	sum := sha256.Sum256([]byte(instrSignals))
	if got := hex.EncodeToString(sum[:]); got != instrSignalsSHA256 {
		t.Fatalf("embedded SIGNALS sha256 %s, generated constant %s", got, instrSignalsSHA256)
	}
}

// TestCollapseWhitespace pins the JavaScript \s semantics of
// replace(/\n\s*/g, "\n").replace(/^\s+/gm, "") (Unicode space class, \r and
// U+2028/2029 start a line).
func TestCollapseWhitespace(t *testing.T) {
	cases := [][2]string{
		{"a\n  \t b", "a\nb"},
		{"a\n\n\n  b\n", "a\nb\n"},
		{"  a \n b", "a \nb"},
		{"a\r  b", "a\rb"},
		{"x\u2028 \u00a0y", "x\u2028y"},
		{"a\u3000b \u3000", "a\u3000b \u3000"},
		{"\ufeff\n\v x", "x"},
		{"emoji \U0001F600 \n  z", "emoji \U0001F600 \nz"},
	}
	for _, c := range cases {
		if got := collapseWhitespace(c[0]); got != c[1] {
			t.Errorf("collapseWhitespace(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}
