package capcore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// Port of capjs-core 0.1.25 behavior.js: validateTrace, analyzeBehavior and
// traceDigest. The input is a parsed trace value in the JS model of detect.go
// (nil = null, bool, float64, string, []any, map[string]any, undef sentinel
// for a missing value). validateTrace is replicated on that loose value
// exactly (the reason string is part of the result); everything after it runs
// on a typed copy (btrace), so attacker data cannot cause type assertions to
// panic.
//
// JS exactness: numbers are float64 like JS. Every product that feeds an
// addition or subtraction is wrapped in float64() so that no compiler fuses it
// into an FMA (arm64/ppc64/s390x), which JS never does. Math.hypot is V8's
// scaled Kahan algorithm (jsHypot), toFixed is exact half-up (jsToFixed) and
// Math.round is jsRound.

const (
	behaviorVersion = 1
	// weakCap caps the score unless a strong flag fired (or strict).
	weakCap             = 0.6
	suspiciousThreshold = 0.4

	maxMoves = 320
	maxKeys  = 64
	maxTime  = 6 * 60 * 60 * 1000
	maxCoord = 100_000

	fineClockMs = 2

	ptMouse = 0
	ptPen   = 1
	ptTouch = 2

	actPointer = 0
	actKey     = 1
	actClick   = 2

	runLen    = 8
	linearTol = 0.05
	polyTol   = 0.1
)

// Behavior verdicts.
const (
	verdictMissing       = "missing"
	verdictAutomated     = "automated"
	verdictSuspicious    = "suspicious"
	verdictNoInteraction = "no_interaction"
	verdictOK            = "ok"
)

const (
	flagMalformed = "bh_malformed"
	reasonMove    = "move"
	reasonKey     = "key"
)

// behaviorWeights is BEHAVIOR_WEIGHTS.
var behaviorWeights = map[string]float64{
	flagMalformed:             0.9,
	"bh_replayed":             0.95,
	"bh_untrusted_activation": 0.9,
	"bh_linear_path":          0.85,
	"bh_polynomial_path":      0.85,
	"bh_hidden_activation":    0.85,
	"bh_uniform_typing":       0.75,
	"bh_superhuman_typing":    0.5,
	"bh_activation_unseen":    0.7,
	"bh_too_fast":             0.6,
	"bh_screen_coords_leak":   0.5,
	"bh_warp_click":           0.35,
	"bh_instant_press":        0.3,
	"bh_center_hit":           0.3,
	"bh_instant_key":          0.2,
	"bh_idle_then_act":        0.15,
	"bh_touch_geometry":       0.15,
	"bh_unexplained_scroll":   0.3,
}

var strongFlags = map[string]bool{
	flagMalformed:             true,
	"bh_replayed":             true,
	"bh_untrusted_activation": true,
	"bh_linear_path":          true,
	"bh_polynomial_path":      true,
	"bh_hidden_activation":    true,
	"bh_uniform_typing":       true,
	"bh_superhuman_typing":    true,
	"bh_activation_unseen":    true,
	"bh_too_fast":             true,
	"bh_screen_coords_leak":   true,
}

// behaviorCtx is the ctx argument of analyzeBehavior. Threshold nil means
// defaultBehaviorThreshold (JS: ctx.threshold ?? default).
type behaviorCtx struct {
	Strict    bool
	Threshold *float64
	Replayed  bool
}

// BehaviorAnalysis is the return value of analyzeBehavior. Score is nil for
// verdict "missing" (JS null). Digest is "" where JS has null. Signals is the
// ordered signals object (empty for "missing").
type BehaviorAnalysis struct {
	Score   *float64
	Verdict string
	Flags   []string
	Signals *BehaviorSignals
	Digest  string
}

// BehaviorSignals is a JS object with insertion-ordered keys. Values are
// float64, string, nil (JS null) or *BehaviorSignals.
type BehaviorSignals struct {
	keys []string
	vals map[string]any
}

func newSignals() *BehaviorSignals { return &BehaviorSignals{vals: map[string]any{}} }

func (s *BehaviorSignals) set(k string, v any) {
	if _, ok := s.vals[k]; !ok {
		s.keys = append(s.keys, k)
	}
	s.vals[k] = v
}

// Get returns the value for k (nil for absent or null) and whether k is present.
func (s *BehaviorSignals) Get(k string) (any, bool) {
	if s == nil {
		return nil, false
	}
	v, ok := s.vals[k]
	return v, ok
}

// Keys returns the keys in insertion order.
func (s *BehaviorSignals) Keys() []string {
	if s == nil {
		return nil
	}
	return slices.Clone(s.keys)
}

// MarshalJSON writes the keys in insertion order with JSON.stringify number
// semantics (NaN/Infinity -> null, -0 -> 0).
func (s *BehaviorSignals) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range s.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		var vb []byte
		var err error
		if f, ok := s.vals[k].(float64); ok {
			if math.IsNaN(f) || math.IsInf(f, 0) {
				vb = []byte("null")
			} else {
				vb = []byte(jsNumToString(f))
			}
		} else {
			vb, err = json.Marshal(s.vals[k])
		}
		if err != nil {
			return nil, err
		}
		b.Write(vb)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

// ---- typed trace ----

type bMove struct {
	t, x, y, c float64
	pt         int
}

type bKey struct{ down, dwell float64 }

type bAct struct {
	k, tr, hid, pt               int
	t, u                         float64
	x, y, cx, cy, w, h, sox, soy float64
	cw, ch, pr                   float64
	cxRaw, cyRaw                 any // unvalidated for key/click activations
	hasPointer                   bool
}

type bTrace struct {
	res, now, vis, last, us float64
	env                     [8]float64
	n                       [11]float64
	m                       []bMove
	k                       []bKey
	a                       *bAct
}

// ---- JS number helpers ----

func inRange(x any, lo, hi float64) (float64, bool) {
	f, ok := x.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f < lo || f > hi {
		return 0, false
	}
	return f, true
}

func isTimeV(x any) (float64, bool)  { return inRange(x, -10_000, maxTime) }
func isCoordV(x any) (float64, bool) { return inRange(x, -maxCoord, maxCoord) }

// jsHypot is V8's Math.hypot for two arguments (scale by max, Kahan sum).
func jsHypot(a, b float64) float64 {
	a, b = math.Abs(a), math.Abs(b)
	nan := math.IsNaN(a) || math.IsNaN(b)
	mx := 0.0
	for _, v := range [2]float64{a, b} {
		if !math.IsNaN(v) && v > mx {
			mx = v
		}
	}
	switch {
	case math.IsInf(mx, 1):
		return math.Inf(1)
	case nan:
		return math.NaN()
	case mx == 0:
		return 0
	}
	sum, comp := 0.0, 0.0
	for _, v := range [2]float64{a, b} {
		n := v / mx
		summand := float64(n*n) - comp
		prelim := sum + summand
		comp = (prelim - sum) - summand
		sum = prelim
	}
	return math.Sqrt(sum) * mx
}

// jsToFixed is Number.prototype.toFixed(d) for any d >= 0: exact decimal
// expansion, ties go to the larger n (half-up on the magnitude).
func jsToFixed(x float64, d int) string {
	if math.IsNaN(x) {
		return "NaN"
	}
	if math.Abs(x) >= 1e21 {
		return jsNumToString(x)
	}
	neg := x < 0
	if neg {
		x = -x
	}
	r := new(big.Rat).SetFloat64(x)
	r.Mul(r, new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(d)), nil)))
	r.Add(r, big.NewRat(1, 2))
	s := new(big.Int).Quo(r.Num(), r.Denom()).String() // positive: Quo == floor
	if d > 0 {
		if len(s) <= d {
			s = strings.Repeat("0", d+1-len(s)) + s
		}
		s = s[:len(s)-d] + "." + s[len(s)-d:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

// bhRound is round(x, d) = Number(x.toFixed(d)).
func bhRound(x float64, d int) float64 {
	f, err := strconv.ParseFloat(jsToFixed(x, d), 64)
	if err != nil && !math.IsInf(f, 0) {
		return math.NaN()
	}
	return f
}

// roundSig returns round(x, d) as a signal value, nil for JS null.
func roundSig(x *float64, d int) any {
	if x == nil {
		return nil
	}
	return bhRound(*x, d)
}

func ptr(f float64) *float64 { return &f }

func bhMean(a []float64) float64 {
	s := 0.0
	for _, x := range a {
		s += x
	}
	if len(a) == 0 {
		return 0
	}
	return s / float64(len(a))
}

func bhCV(a []float64) *float64 {
	if len(a) < 2 {
		return nil
	}
	m := bhMean(a)
	if m == 0 {
		return ptr(0)
	}
	v := 0.0
	for _, x := range a {
		d := x - m
		v += float64(d * d)
	}
	return ptr(math.Sqrt(v/float64(len(a))) / math.Abs(m))
}

func sortedCopy(a []float64) []float64 {
	s := slices.Clone(a)
	slices.SortStableFunc(s, func(x, y float64) int {
		switch d := x - y; {
		case d < 0:
			return -1
		case d > 0:
			return 1
		}
		return 0
	})
	return s
}

func bhMedian(a []float64) *float64 {
	if len(a) == 0 {
		return nil
	}
	s := sortedCopy(a)
	mid := len(s) >> 1
	if len(s)%2 == 1 {
		return ptr(s[mid])
	}
	return ptr((s[mid-1] + s[mid]) / 2)
}

func bhNearMedian(a []float64, tol float64) *float64 {
	m := bhMedian(a)
	if m == nil || *m == 0 {
		return nil
	}
	mv := *m
	k := 0
	for _, x := range a {
		if math.Abs(x-mv) <= float64(tol*mv) {
			k++
		}
	}
	return ptr(float64(k) / float64(len(a)))
}

// ---- validation ----

// validateTrace returns the reason a trace is malformed, "" if it is valid.
func validateTrace(v any) string {
	_, reason := parseTrace(v)
	return reason
}

// parseTrace validates v exactly like validateTrace() and builds the typed
// trace. It returns (nil, reason) for a malformed trace.
func parseTrace(v any) (*bTrace, string) {
	t, ok := v.(map[string]any)
	if !ok {
		return nil, "type"
	}
	tr := &bTrace{}
	if f, ok := get(t, "v").(float64); !ok || f != behaviorVersion {
		return nil, "version"
	}
	var ok1, ok2, ok3, ok4 bool
	if tr.res, ok1 = inRange(get(t, "res"), 0, 1000); !ok1 {
		return nil, "res"
	}
	tr.now, ok1 = isTimeV(get(t, "now"))
	tr.vis, ok2 = isTimeV(get(t, "vis"))
	tr.last, ok3 = isTimeV(get(t, "last"))
	tr.us, ok4 = isTimeV(get(t, "us"))
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, "times"
	}
	if !parseEnvCounters(t, tr) {
		return nil, "env"
	}
	if r := parseCounters(t, tr); r != "" {
		return nil, r
	}
	if r := parseMoves(t, tr); r != "" {
		return nil, r
	}
	if r := parseKeys(t, tr); r != "" {
		return nil, r
	}
	if a := get(t, "a"); a != nil {
		act, ok := parseActivation(a)
		if !ok {
			return nil, "activation"
		}
		tr.a = act
	}
	return tr, ""
}

func parseEnvCounters(t map[string]any, tr *bTrace) bool {
	env, ok := get(t, "env").([]any)
	if !ok || len(env) != 8 {
		return false
	}
	for i, x := range env {
		f, ok := inRange(x, -maxCoord, maxCoord)
		if !ok {
			return false
		}
		tr.env[i] = f
	}
	return true
}

// parseCounters checks t.n (reason "counters").
func parseCounters(t map[string]any, tr *bTrace) string {
	n, ok := get(t, "n").([]any)
	if !ok || (len(n) != 10 && len(n) != 11) {
		return "counters"
	}
	for i, x := range n {
		f, ok := x.(float64)
		if !ok || !isInt(x) || f < 0 || f > 1e7 {
			return "counters"
		}
		tr.n[i] = f
	}
	return ""
}

func parseMoves(t map[string]any, tr *bTrace) string {
	m, ok := get(t, "m").([]any)
	if !ok || len(m) > maxMoves {
		return "moves"
	}
	prevT := math.Inf(-1)
	tr.m = make([]bMove, 0, len(m))
	for _, e := range m {
		p, ok := e.([]any)
		if !ok || len(p) != 5 {
			return reasonMove
		}
		pt, ok1 := isTimeV(p[0])
		x, ok2 := isCoordV(p[1])
		y, ok3 := isCoordV(p[2])
		if !ok1 || !ok2 || !ok3 {
			return reasonMove
		}
		c, isF := p[3].(float64)
		if !isF || !isInt(p[3]) || c < 0 || c > 1000 {
			return reasonMove
		}
		ptype, ok := p[4].(float64)
		if !ok || (ptype != ptMouse && ptype != ptPen && ptype != ptTouch) {
			return reasonMove
		}
		if pt < prevT-1000 {
			return "move_order"
		}
		prevT = math.Max(prevT, pt)
		tr.m = append(tr.m, bMove{t: pt, x: x, y: y, c: c, pt: int(ptype)})
	}
	return ""
}

func parseKeys(t map[string]any, tr *bTrace) string {
	k, ok := get(t, "k").([]any)
	if !ok || len(k) > maxKeys {
		return "keys"
	}
	tr.k = make([]bKey, 0, len(k))
	for _, e := range k {
		p, ok := e.([]any)
		if !ok || len(p) != 2 {
			return reasonKey
		}
		d, ok1 := isTimeV(p[0])
		w, ok2 := inRange(p[1], -1, 60_000)
		if !ok1 || !ok2 {
			return reasonKey
		}
		tr.k = append(tr.k, bKey{down: d, dwell: w})
	}
	return ""
}

func parseActivation(v any) (*bAct, bool) {
	a, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	k, ok := get(a, "k").(float64)
	if !ok || (k != actPointer && k != actKey && k != actClick) {
		return nil, false
	}
	act := &bAct{k: int(k)}
	trv, ok1 := get(a, "tr").(float64)
	hid, ok2 := get(a, "hid").(float64)
	if !ok1 || (trv != 0 && trv != 1) || !ok2 || (hid != 0 && hid != 1) {
		return nil, false
	}
	act.tr, act.hid = int(trv), int(hid)
	var okT, okU bool
	act.t, okT = isTimeV(get(a, "t"))
	act.u, okU = isTimeV(get(a, "u"))
	if !okT || !okU {
		return nil, false
	}
	act.cxRaw, act.cyRaw = get(a, "cx"), get(a, "cy")
	if act.k != actPointer {
		return act, true
	}
	act.hasPointer = true
	pt, ok := get(a, "pt").(float64)
	if !ok || (pt != ptMouse && pt != ptPen && pt != ptTouch) {
		return nil, false
	}
	act.pt = int(pt)
	fields := []*float64{&act.x, &act.y, &act.cx, &act.cy, &act.w, &act.h, &act.sox, &act.soy}
	for i, name := range [...]string{"x", "y", "cx", "cy", "w", "h", "sox", "soy"} {
		f, ok := isCoordV(get(a, name))
		if !ok {
			return nil, false
		}
		*fields[i] = f
	}
	var okW, okH, okP bool
	act.cw, okW = inRange(get(a, "cw"), 0, 10_000)
	act.ch, okH = inRange(get(a, "ch"), 0, 10_000)
	act.pr, okP = inRange(get(a, "pr"), 0, 1)
	if !okW || !okH || !okP {
		return nil, false
	}
	return act, true
}

// ---- digest ----

// traceDigest is the SHA-256 hex digest over the quantised trace.
func traceDigest(t *bTrace) string {
	q := func(x, s float64) string { return jsNumToString(jsRound(x / s)) }
	var parts []string
	for _, p := range t.m {
		parts = append(parts, q(p.t, 4), q(p.x, 2), q(p.y, 2))
	}
	parts = append(parts, "|")
	for _, k := range t.k {
		parts = append(parts, q(k.dwell, 4))
	}
	if t.a != nil {
		cx, cy := activationCentre(t.a)
		parts = append(parts, "|", strconv.Itoa(t.a.k), q(cx, 2), q(cy, 2))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:])
}

// activationCentre is (a.cx ?? 0, a.cy ?? 0) with JS coercion: validated
// numbers for pointer activations, arbitrary values for key/click ones.
func activationCentre(a *bAct) (cx, cy float64) {
	if a.hasPointer {
		return a.cx, a.cy
	}
	if !isNullish(a.cxRaw) {
		cx = toNumber(a.cxRaw)
	}
	if !isNullish(a.cyRaw) {
		cy = toNumber(a.cyRaw)
	}
	return cx, cy
}

// ---- path analysis ----

type runStatsT struct {
	samples      int
	displacement float64
	straightness *float64
	maxDeviation float64
	stepCv       *float64
	linear       bool
	polynomial   bool
}

func runStats(win []bMove) runStatsT {
	x0, y0 := win[0].x, win[0].y
	x1, y1 := win[len(win)-1].x, win[len(win)-1].y
	dx, dy := x1-x0, y1-y0
	disp := jsHypot(dx, dy)
	steps := make([]float64, 0, len(win))
	length, maxDev := 0.0, 0.0
	for i := 1; i < len(win); i++ {
		s := jsHypot(win[i].x-win[i-1].x, win[i].y-win[i-1].y)
		steps = append(steps, s)
		length += s
		if disp > 0 {
			num := float64(dy*win[i].x) - float64(dx*win[i].y)
			num += float64(x1 * y0)
			num -= float64(y1 * x0)
			if dev := math.Abs(num) / disp; dev > maxDev {
				maxDev = dev
			}
		}
	}
	rs := runStatsT{samples: len(win), displacement: disp, maxDeviation: maxDev, stepCv: bhCV(steps)}
	if disp > 0 {
		rs.straightness = ptr(length / disp)
	}
	return rs
}

func diffs(run []bMove, axis, order int) []float64 {
	d := make([]float64, len(run))
	for i, p := range run {
		d[i] = p.x
		if axis == 2 {
			d[i] = p.y
		}
	}
	for k := 0; k < order; k++ {
		next := make([]float64, 0, len(d))
		for i := 1; i < len(d); i++ {
			next = append(next, d[i]-d[i-1])
		}
		d = next
	}
	return d
}

func spread(a []float64) float64 {
	mx, mn := math.Inf(-1), math.Inf(1)
	for _, v := range a {
		mx, mn = math.Max(mx, v), math.Min(mn, v)
	}
	return mx - mn
}

func flat(a []float64) bool {
	for _, v := range a {
		if math.Abs(v) > linearTol {
			return false
		}
	}
	return true
}

func onGrid(run []bMove) bool {
	for _, p := range run {
		if !isInt(p.x*2) || !isInt(p.y*2) {
			return false
		}
	}
	return true
}

func runMoving(run []bMove) bool {
	for j := 1; j < len(run); j++ {
		if jsHypot(run[j].x-run[j-1].x, run[j].y-run[j-1].y) < 0.5 {
			return false
		}
	}
	return true
}

func polynomialRuns(win []bMove) (linear, polynomial bool) {
	for i := 0; i+runLen <= len(win); i++ {
		run := win[i : i+runLen]
		if !runMoving(run) {
			continue
		}
		first, last := run[0], run[len(run)-1]
		if jsHypot(last.x-first.x, last.y-first.y) < 60 {
			continue
		}
		if flat(diffs(run, 1, 2)) && flat(diffs(run, 2, 2)) {
			linear = true
			continue
		}
		if !onGrid(run) && spread(diffs(run, 1, 3)) <= polyTol && spread(diffs(run, 2, 3)) <= polyTol {
			polynomial = true
		}
	}
	return linear, polynomial
}

func approachPath(moves []bMove, a *bAct) *runStatsT {
	var win []bMove
	for _, p := range moves {
		if p.pt == ptMouse && p.t <= a.t && p.t >= a.t-1500 {
			win = append(win, p)
		}
	}
	if len(win) < 6 {
		return nil
	}
	rs := runStats(win)
	rs.linear, rs.polynomial = polynomialRuns(win)
	return &rs
}

// ---- typing ----

type typingStats struct {
	keys                                        int
	intervalMedian, intervalCv, intervalRegular *float64
	dwellCv, dwellRegular, dwellMedian          *float64
}

func typing(keys []bKey) *typingStats {
	if len(keys) < 7 {
		return nil
	}
	var dd, dwell []float64
	for i := 1; i < len(keys); i++ {
		if d := keys[i].down - keys[i-1].down; d > 0 && d < 2000 {
			dd = append(dd, d)
		}
	}
	for _, k := range keys {
		if k.dwell >= 0 {
			dwell = append(dwell, k.dwell)
		}
	}
	ts := &typingStats{keys: len(keys), dwellMedian: bhMedian(dwell)}
	if len(dd) >= 6 {
		ts.intervalMedian = bhMedian(dd)
	}
	if len(dd) >= 7 {
		ts.intervalCv = bhCV(dd)
		ts.intervalRegular = bhNearMedian(dd, 0.08)
	}
	if len(dwell) >= 7 {
		ts.dwellCv = bhCV(dwell)
		ts.dwellRegular = bhNearMedian(dwell, 0.12)
	}
	return ts
}

// ---- analysis ----

// analyzeBehavior is analyzeBehavior(trace, ctx). trace is the parsed bound
// value; nil and undef both mean "no trace" (verdict "missing").
func analyzeBehavior(trace any, ctx behaviorCtx) BehaviorAnalysis {
	if m, isMap := trace.(map[string]any); isNullish(trace) || (isMap && m == nil) {
		return BehaviorAnalysis{Verdict: verdictMissing, Flags: []string{}, Signals: newSignals()}
	}
	t, reason := parseTrace(trace)
	if t == nil {
		sig := newSignals()
		sig.set("malformed", reason)
		return behaviorFinish([]string{flagMalformed}, sig, nil, ctx, false)
	}
	flags := []string{}
	sig := newSignals()
	fineClock := t.res <= fineClockMs
	sig.set("clockRes", t.res)
	sig.set("moves", float64(len(t.m)))
	sig.set("untrustedPageEvents", t.n[0]+t.n[1])
	sig.set("unexplainedScrolls", t.n[7])

	if ctx.Replayed {
		flags = append(flags, "bh_replayed")
	}
	flags = typingFlags(t, sig, flags, fineClock)

	a := t.a
	if a == nil {
		sig.set("activation", "none")
		return behaviorFinish(flags, sig, t, ctx, true)
	}
	sig.set("activation", [...]string{"pointer", "key", "click"}[a.k])
	if a.tr == 0 {
		flags = append(flags, "bh_untrusted_activation")
	}
	if a.hid == 1 {
		flags = append(flags, "bh_hidden_activation")
	}
	var dwell *float64
	if a.u >= 0 {
		dwell = ptr(a.u - a.t)
	}
	sig.set("pressMs", roundSig(dwell, 1))
	var idle *float64
	if t.vis >= 0 {
		sig.set("sinceVisibleMs", bhRound(a.t-t.vis, 0))
	} else {
		sig.set("sinceVisibleMs", nil)
	}
	if t.last >= 0 {
		idle = ptr(bhRound(a.t-t.last, 0))
		sig.set("idleMs", *idle)
	} else {
		sig.set("idleMs", nil)
	}

	switch a.k {
	case actPointer:
		flags = pointerFlags(t, a, sig, flags, fineClock, dwell, idle)
	case actKey:
		if fineClock && dwell != nil && *dwell < 8 {
			flags = append(flags, "bh_instant_key")
		}
	}
	return behaviorFinish(flags, sig, t, ctx, false)
}

func typingFlags(t *bTrace, sig *BehaviorSignals, flags []string, fineClock bool) []string {
	kb := typing(t.k)
	if kb == nil {
		return flags
	}
	ty := newSignals()
	ty.set("keys", float64(kb.keys))
	ty.set("intervalMedian", roundSig(kb.intervalMedian, 1))
	ty.set("intervalCv", roundSig(kb.intervalCv, 3))
	ty.set("intervalRegular", roundSig(kb.intervalRegular, 3))
	ty.set("dwellCv", roundSig(kb.dwellCv, 3))
	ty.set("dwellRegular", roundSig(kb.dwellRegular, 3))
	ty.set("dwellMedian", roundSig(kb.dwellMedian, 1))
	sig.set("typing", ty)
	if fineClock && kb.intervalRegular != nil && *kb.intervalRegular >= 0.75 &&
		(kb.dwellRegular == nil || *kb.dwellRegular >= 0.6) {
		flags = append(flags, "bh_uniform_typing")
	}
	if fineClock && kb.intervalMedian != nil && *kb.intervalMedian < 25 {
		flags = append(flags, "bh_superhuman_typing")
	}
	return flags
}

func pointerFlags(t *bTrace, a *bAct, sig *BehaviorSignals, flags []string, fineClock bool, dwell, idle *float64) []string {
	sig.set("pointerType", [...]string{"mouse", "pen", "touch"}[a.pt])
	if t.vis < 0 {
		flags = append(flags, "bh_activation_unseen")
	} else if fineClock && a.t-t.vis < 120 {
		flags = append(flags, "bh_too_fast")
	}
	fullscreen, chromeH := t.env[4], t.env[5]
	if a.pt != ptTouch && a.sox == 0 && a.soy == 0 && fullscreen == 0 && chromeH >= 40 {
		flags = append(flags, "bh_screen_coords_leak")
	}
	if a.w >= 16 && a.h >= 16 && math.Abs(a.cx) < 0.75 && math.Abs(a.cy) < 0.75 {
		flags = append(flags, "bh_center_hit")
	}
	if t.us >= 0 && a.t >= t.us && a.t-t.us < 2000 {
		flags = append(flags, "bh_unexplained_scroll")
	}
	if fineClock && dwell != nil && *dwell < 8 {
		flags = append(flags, "bh_instant_press")
	}
	switch a.pt {
	case ptMouse:
		flags = mouseFlags(t, a, sig, flags, idle)
	case ptTouch:
		if a.cw <= 2 && a.ch <= 2 && (a.pr == 1 || a.pr == 0.5) {
			flags = append(flags, "bh_touch_geometry")
		}
	}
	return flags
}

func isWarped(before []bMove, a *bAct) bool {
	near := func(p bMove) bool { return jsHypot(p.x-a.x, p.y-a.y) <= 30 }
	i := len(before)
	for i > 0 && near(before[i-1]) {
		i--
	}
	if i == 0 {
		return len(before) <= 2
	}
	prev := before[i-1]
	if i < len(before) {
		first := before[i]
		return jsHypot(first.x-prev.x, first.y-prev.y) > 150 && first.c <= 1
	}
	return jsHypot(a.x-prev.x, a.y-prev.y) > 150
}

func mouseFlags(t *bTrace, a *bAct, sig *BehaviorSignals, flags []string, idle *float64) []string {
	var before []bMove
	for _, p := range t.m {
		if p.pt == ptMouse && p.t <= a.t {
			before = append(before, p)
		}
	}
	warped := isWarped(before, a)
	sig.set("approachSamples", float64(len(before)))
	if warped {
		flags = append(flags, "bh_warp_click")
		if idle != nil && *idle >= 3000 {
			flags = append(flags, "bh_idle_then_act")
		}
	}
	if path := approachPath(t.m, a); path != nil {
		ps := newSignals()
		ps.set("samples", float64(path.samples))
		ps.set("displacement", bhRound(path.displacement, 1))
		ps.set("straightness", roundSig(path.straightness, 4))
		ps.set("maxDeviation", bhRound(path.maxDeviation, 2))
		ps.set("stepCv", roundSig(path.stepCv, 3))
		sig.set("path", ps)
		if path.linear {
			flags = append(flags, "bh_linear_path")
		} else if path.polynomial {
			flags = append(flags, "bh_polynomial_path")
		}
	}
	return flags
}

func behaviorFinish(flags []string, sig *BehaviorSignals, t *bTrace, ctx behaviorCtx, noActivation bool) BehaviorAnalysis {
	keep := 1.0
	strong := false
	for _, f := range flags {
		keep *= 1 - behaviorWeights[f]
		if strongFlags[f] {
			strong = true
		}
	}
	score := 1 - keep
	if !strong && !ctx.Strict {
		score = math.Min(score, weakCap)
	}
	score = bhRound(score, 3)

	threshold := defaultBehaviorThreshold // evaluate_behavior.go
	if ctx.Threshold != nil {
		threshold = *ctx.Threshold
	}
	var verdict string
	switch {
	case score >= threshold:
		verdict = verdictAutomated
	case score >= suspiciousThreshold:
		verdict = verdictSuspicious
	case noActivation:
		verdict = verdictNoInteraction
	default:
		verdict = verdictOK
	}
	res := BehaviorAnalysis{Score: &score, Verdict: verdict, Flags: flags, Signals: sig}
	if t != nil && len(t.m)+len(t.k) >= 8 {
		res.Digest = traceDigest(t)
	}
	return res
}
