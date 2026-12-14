package capcore

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Port of capjs-core 0.1.25 generateInstrumentation (src/instrumentation.js)
// for obfuscation level 2 (whitespace stripping only), behavior and
// interaction detection off. The order of every random draw is identical to
// upstream so that, fed with the same stream, the generated script is
// byte-identical (see instr_gen_test.go and tools/capvectors/gen-instr-diff.mjs).
// Static script text lives in instr_templates.go (generated).

//go:embed instr_signals.js.txt
var instrSignalsFile string

// instrSignals is SIGNALS of capjs-core verbatim (the file's first line is the
// generated-file header).
var instrSignals = instrSignalsFile[strings.IndexByte(instrSignalsFile, '\n')+1:]

// instrRand is the randomness the generator consumes. The methods mirror the
// JavaScript sources so a test can feed one stream to both implementations.
type instrRand interface {
	// Float64 is Math.random(): a float in [0, 1).
	Float64() float64
	// Int is crypto.randomInt(lo, hi): uniform in [lo, hi).
	Int(lo, hi uint32) uint32
	// Bytes is crypto.randomBytes(n).
	Bytes(n int) []byte
	// Err reports the first failure of the underlying source.
	Err() error
}

// readerRand draws from an io.Reader (crypto/rand by default).
type readerRand struct {
	r   io.Reader
	err error
}

func newReaderRand(r io.Reader) *readerRand {
	if r == nil {
		r = rand.Reader
	}
	return &readerRand{r: r}
}

func (c *readerRand) Err() error { return c.err }

func (c *readerRand) Bytes(n int) []byte {
	b := make([]byte, n)
	if c.err == nil {
		_, c.err = io.ReadFull(c.r, b)
	}
	return b
}

func (c *readerRand) Float64() float64 {
	return float64(binary.LittleEndian.Uint64(c.Bytes(8))>>11) / (1 << 53)
}

func (c *readerRand) Int(lo, hi uint32) uint32 {
	span := hi - lo
	// Rejection sampling over the 32-bit range keeps the result unbiased.
	threshold := -span % span
	for c.err == nil {
		if x := binary.LittleEndian.Uint32(c.Bytes(4)); x >= threshold {
			return lo + x%span
		}
	}
	return lo
}

// tpl is a template literal of the upstream source: alternating static chunk
// and key of the interpolated expression, starting and ending with a chunk.
type tpl []string

func tp(parts ...string) tpl { return parts }

// instrBuilder carries the random source and the state the templates need.
type instrBuilder struct {
	rnd   instrRand
	err   error
	seed  int64             // checkSeed, resolves "h:<text>" keys
	names map[string]string // prelude names, resolves "N:$name" keys
}

// fill renders t; kv is a list of key, value pairs. "h:<text>" and "N:$name"
// keys are resolved implicitly. An unresolved key is a programming error and
// is reported through b.err.
func (b *instrBuilder) fill(t tpl, kv ...string) string {
	var sb strings.Builder
	for i, p := range t {
		if i%2 == 0 {
			sb.WriteString(p)
			continue
		}
		v, ok := "", false
		for j := 0; j+1 < len(kv); j += 2 {
			if kv[j] == p {
				v, ok = kv[j+1], true
				break
			}
		}
		if !ok {
			switch {
			case strings.HasPrefix(p, "h:"):
				v, ok = strconv.FormatUint(uint64(hashWith(b.seed, p[2:])), 10), true
			case strings.HasPrefix(p, "N:"):
				v, ok = b.names[p[2:]]
			}
		}
		if !ok && b.err == nil {
			b.err = fmt.Errorf("capcore: instrumentation template key %q unresolved", p)
		}
		sb.WriteString(v)
	}
	return sb.String()
}

func (b *instrBuilder) fastRnd(lo, hi int64) int64 {
	return lo + int64(b.rnd.Float64()*float64(hi-lo+1))
}

var instrReservedSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(instrReserved))
	for _, s := range instrReserved {
		m[s] = struct{}{}
	}
	return m
}()

// rVar is upstream's rVar; length 0 selects a random length of 4..10.
func (b *instrBuilder) rVar(length int) string {
	for {
		size := length
		if size == 0 {
			size = int(b.rnd.Float64()*7) + 4
		}
		buf := make([]byte, 0, size)
		buf = append(buf, instrVarLetters[int(b.rnd.Float64()*26)])
		for i := 1; i < size; i++ {
			buf = append(buf, instrVarChars[int(b.rnd.Float64()*36)])
		}
		if _, reserved := instrReservedSet[string(buf)]; !reserved {
			return string(buf)
		}
	}
}

func (b *instrBuilder) shuffle(a []string) []string {
	for i := len(a) - 1; i > 0; i-- {
		j := int(b.rnd.Float64() * float64(i+1))
		a[i], a[j] = a[j], a[i]
	}
	return a
}

// randomizeNames replaces every $name of src by a random variable name,
// reusing names for equal $names (upstream randomizeNames; names may be nil).
func (b *instrBuilder) randomizeNames(src string, names map[string]string) string {
	if names == nil {
		names = map[string]string{}
	}
	used := make(map[string]struct{}, len(names))
	for _, v := range names {
		used[v] = struct{}{}
	}
	var sb strings.Builder
	for i := 0; i < len(src); {
		if src[i] != '$' || i+1 >= len(src) || !isASCIILetter(src[i+1]) {
			sb.WriteByte(src[i])
			i++
			continue
		}
		j := i + 2
		for j < len(src) && (isASCIILetter(src[j]) || isDigit(src[j])) {
			j++
		}
		name := src[i:j]
		v, ok := names[name]
		if !ok {
			v = b.rVar(0)
			for {
				if _, dup := used[v]; !dup {
					break
				}
				v = b.rVar(0)
			}
			used[v] = struct{}{}
			names[name] = v
		}
		sb.WriteString(v)
		i = j
	}
	return sb.String()
}

func isASCIILetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// domSumMock is upstream's domSumMock: the DOM walk of the client helper
// evaluated on a linked list. Values are sign-extended int32s (int64 holds
// them, shifts and bit operations behave as on int32).
func domSumMock(x, y, z int64) int64 {
	type node struct {
		parent *node
		text   int64
	}
	root := &node{}
	chain := func(parent *node, val int64) *node {
		cur, v := parent, val
		for i := 0; i < 8; i++ {
			child := &node{parent: cur, text: v}
			if v&1 == 0 {
				cur = child
			}
			v >>= 1
		}
		return cur
	}
	var sum int64
	for n := chain(chain(chain(root, x), y), z); n != nil && n != root; n = n.parent {
		sum += n.text
	}
	return sum % 256
}

// jsSpace reports whether r matches the JavaScript regular expression class
// \s (Go's \s is ASCII only).
func jsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

func jsLineTerminator(r rune) bool { return r == '\n' || r == '\r' || r == 0x2028 || r == 0x2029 }

// collapseWhitespace is script.replace(/\n\s*/g, "\n").replace(/^\s+/gm, "").
func collapseWhitespace(s string) string {
	var first strings.Builder
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		first.WriteRune(rs[i])
		if rs[i] == '\n' {
			for i+1 < len(rs) && jsSpace(rs[i+1]) {
				i++
			}
		}
	}
	rs = []rune(first.String())
	var out strings.Builder
	for i := 0; i < len(rs); i++ {
		if i == 0 || jsLineTerminator(rs[i-1]) {
			for i < len(rs) && jsSpace(rs[i]) {
				i++
			}
			if i >= len(rs) {
				break
			}
		}
		out.WriteRune(rs[i])
	}
	return out.String()
}

// instrGenerated is the result of generateInstr: what upstream's
// generateInstrumentation returns, restricted to the supported options.
type instrGenerated struct {
	ID    string
	Iat   int64
	Vars  []string
	PV    []int64 // binding.pv
	SL    []int64 // binding.sl
	HS    []int64 // binding.hs
	J     []int64 // binding.j
	Block bool
	// Behavior is cfg.bh: the collector gathers the behavior trace and the
	// script runs in observe mode.
	Behavior bool
	// Script is the full client script (SIGNALS prelude included); Blob is
	// base64(deflate-raw(Script)) as sent in the challenge payload.
	Script string
	Blob   string
}

// jsNull is the JavaScript expression of the absent ia/bh data.
const jsNull = "null"

func quoteJS(s string) string {
	var sb strings.Builder
	writeJSString(&sb, s)
	return sb.String()
}

func numsJSON[T uint32 | int64](a []T) string {
	var sb strings.Builder
	sb.WriteByte('[')
	for i, v := range a {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.FormatInt(int64(v), 10))
	}
	sb.WriteByte(']')
	return sb.String()
}

func hashAll(seed int64, markers []string) string {
	hs := make([]uint32, len(markers))
	for i, m := range markers {
		hs[i] = hashWith(seed, m)
	}
	return numsJSON(hs)
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// generateInstr mirrors generateInstrumentation({obfuscationLevel: 2,
// blockAutomatedBrowsers: block, behavior: behavior}) with nowMs as
// Date.now().
func generateInstr(rnd instrRand, nowMs int64, block, behavior bool) (instrGenerated, error) {
	b := &instrBuilder{rnd: rnd}
	id := hex32(rnd.Bytes(32))
	vars := make([]string, 4)
	for i := range vars {
		vars[i] = b.rVar(12)
	}
	initVals, vals, clientEqs := b.clientEquations(vars)

	salts := make([]int64, 4)
	for i := range salts {
		salts[i] = b.fastRnd(100_000, 999_999)
	}
	seeds := []uint32{rnd.Int(1, 0x7fffffff), rnd.Int(1, 0x7fffffff)}
	checkSeed := rnd.Int(1, 0x7fffffff)
	b.seed = int64(checkSeed)
	valStrs := make([]string, len(vals))
	for i, v := range vals {
		valStrs[i] = itoa(v)
	}
	joined := strings.Join(valStrs, ",")
	seedKeys := make([][2]int64, 2)
	for i, seed := range seeds {
		c := rnd.Int(1, 0x7fffffff)
		seedKeys[i] = [2]int64{int64(c), signed32(seed ^ hashWith(int64(c), joined))}
	}
	first := b.fastRnd(0, 3)
	fold := []int64{first, (first + b.fastRnd(1, 3)) % 4}
	sg := b.rVar(12)

	script := b.buildClientScript(id, vars, initVals, clientEqs, block, behavior, seedKeys, salts, fold, sg)
	if b.err != nil {
		return instrGenerated{}, b.err
	}
	if err := rnd.Err(); err != nil {
		return instrGenerated{}, fmt.Errorf("capcore: instrumentation randomness: %w", err)
	}

	final := collapseWhitespace(script)
	full := b.fill(instrTplGenerateInstrumentation[9], "sg", sg, "SIGNALS", instrSignals, "finalScript", final)
	blob, err := deflateBase64(full)
	if err != nil {
		return instrGenerated{}, err
	}
	return instrGenerated{
		ID: id, Iat: nowMs, Vars: vars, PV: vals, SL: salts, HS: []int64{int64(seeds[0]), int64(seeds[1])}, J: fold,
		Block: block, Behavior: behavior, Script: full, Blob: blob,
	}, nil
}

// signed32 reinterprets x as an int32 (JavaScript's toInt32 of a uint32).
func signed32(x uint32) int64 {
	if x >= 1<<31 {
		return int64(x) - 1<<32
	}
	return int64(x)
}

// clientEquations is the re-roll loop of generateInstrumentation: it draws the
// initial values and 20 random operations, emits their client code and
// evaluates them (int32 semantics) to the values the client must reach. The
// values are sign-extended int32s held in int64.
func (b *instrBuilder) clientEquations(vars []string) (initVals, vals []int64, clientEqs string) {
	t := instrTplGenerateInstrumentation
	for {
		initVals = make([]int64, 4)
		for i := range initVals {
			initVals[i] = b.fastRnd(10, 250)
		}
		vals = append([]int64(nil), initVals...)

		correctKey := b.fastRnd(1000, 9000)
		badKey := b.fastRnd(1000, 9000)
		for badKey == correctKey {
			badKey = b.fastRnd(1000, 9000)
		}
		vals[0] ^= correctKey

		fnHelper, domHelper := b.rVar(0), b.rVar(0)
		helperDecls := b.fill(t[0], "fnHelper", fnHelper) + b.fill(t[1], "domHelper", domHelper)
		clientEqs = b.fill(t[2], "helperDecls", helperDecls, "vars[0]", vars[0],
			"correctKey", itoa(correctKey), "badKey", itoa(badKey))

		for i := 0; i < 20; i++ {
			op := b.fastRnd(0, 5)
			dest, src1, src2, src3 := b.fastRnd(0, 3), b.fastRnd(0, 3), b.fastRnd(0, 3), b.fastRnd(0, 3)
			clientEqs += b.fill(t[3+op], "vD", vars[dest], "vS1", vars[src1], "vS2", vars[src2], "vS3", vars[src3],
				"fnHelper", fnHelper, "domHelper", domHelper)
			switch op {
			case 0:
				vals[dest] = ^(vals[dest] & vals[src1])
			case 1:
				vals[dest] ^= vals[src1]
			case 2:
				vals[dest] |= vals[src1]
			case 3:
				vals[dest] &= vals[src1]
			case 4:
				vals[dest] = (vals[src2] ^ vals[src1]) | (vals[dest] ^ vals[src2])
			default:
				vals[dest] = domSumMock(vals[src1], vals[src2], vals[src3])
			}
		}
		if countNonZero(vals) >= 2 {
			return initVals, vals, clientEqs
		}
	}
}

func countNonZero(vals []int64) int {
	n := 0
	for _, v := range vals {
		if v != 0 {
			n++
		}
	}
	return n
}

func hex32(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 32)
	for _, c := range b[:16] {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

func deflateBase64(s string) (string, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestSpeed)
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(w, s); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// buildClientScript is upstream's buildClientScript (ia off; behavior sets
// cfg.bh, the trace collector and the observe handshake).
func (b *instrBuilder) buildClientScript(id string, vars []string, initVals []int64, clientEqs string,
	block, behavior bool, seedKeys [][2]int64, salts, fold []int64, sg string) string {
	t := instrTplBuildClientScript
	pn := map[string]string{}
	prelude := b.randomizeNames(instrNativePrelude, pn)
	b.names = pn
	hF := b.rVar(0)
	hSet := b.rVar(0)
	evalLocalVar := b.rVar(0)
	evalSecret := int64(b.rnd.Int(1_000_000, 0x7fffffff))
	evalA, evalB, evalC := b.rVar(0), b.rVar(0), b.rVar(0)
	helpers := b.fill(t[0], "hF", hF, "checkSeed", itoa(b.seed)) + b.fill(t[1], "hSet", hSet)

	blockChecks := ""
	if block {
		blockChecks = b.buildBlockChecks(b.rVar(0), id, hF, hSet)
	}

	dvKey, nKey, outKey, pKey := b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0)
	agAll, col, fin, finP, t0 := b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0)
	data, ser, g1, g2, mk := b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0)
	st, res, emit, lw, iso := b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0)
	nonce := quoteJS(id)
	mixParts := make([]string, len(vars))
	for i, v := range vars {
		mixParts[i] = b.fill(t[2], "dvKey", dvKey, "json:v", quoteJS(v))
	}
	mix := strings.Join(mixParts, `+","+`)
	agentScan := b.buildAgentScan(agAll, hF, hSet)

	leak7 := hashAll(b.seed, []string{"Bun", "process", "module", "require", "global", "__dirname", "Deno"})
	leak6 := hashAll(b.seed, []string{"Bun", "process", "require", "global", "__dirname", "Deno"})
	evalBody := b.fill(t[11],
		"evalLocalVar", evalLocalVar, "evalSecret", itoa(evalSecret), "evalA", evalA,
		"evalLocalVar.slice(0, 2)", evalLocalVar[:2], "evalB", evalB, "evalLocalVar.slice(2)", evalLocalVar[2:],
		"evalC", evalC, "evalSecret + 1", itoa(evalSecret+1), "evalSecret * 2", itoa(evalSecret*2))
	envChecks := []string{
		b.fill(t[3], "nKey", nKey),
		b.fill(t[4]),
		b.fill(t[5], "nKey", nKey, "hF", hF),
		b.fill(t[6], "nKey", nKey),
		b.fill(t[7], "nKey", nKey, "leakHashes7", leak7, "hSet", hSet, "hF", hF),
		b.fill(t[8], "nKey", nKey, "leakHashes6", leak6, "hSet", hSet, "hF", hF),
		b.fill(t[9], "nKey", nKey, "leakHashes7", leak7, "hSet", hSet, "hF", hF),
		b.fill(t[10], "evalBodyJSON", quoteJS(evalBody)),
	}

	var folds strings.Builder
	for i, v := range vars {
		k := quoteJS(v)
		extra := ""
		if int64(i) == fold[0] {
			extra += b.fill(t[13], "g1", g1)
		}
		if int64(i) == fold[1] {
			extra += b.fill(t[14], "g2", g2)
		}
		folds.WriteString(b.fill(t[15], "st", st, "k", k, "dvKey", dvKey, "salts[i]", itoa(salts[i]), "extra", extra))
	}

	bhExpr, collectorTrace, observe, observeEarly, bhCfg := jsNull, "", "false", "", "0"
	if behavior {
		bhExpr = b.fill(t[26], "col", col)
		collectorTrace = instrCollectorTrace
		observe, bhCfg = "true", "1"
	}
	collected := b.shuffle([]string{
		b.fill(t[16]),
		b.fill(t[17], "t0", t0),
		b.fill(t[18], "pKey", pKey),
		b.fill(t[19], "col", col),
		b.fill(t[20], "col", col),
		b.fill(t[21], "agAll", agAll, "MAX_BOUND_CODES", itoa(instrMaxBoundCodes)),
		b.fill(t[22]),
		b.fill(t[23], "iaExpr", jsNull),
		b.fill(t[25], "bhExpr", bhExpr),
	})
	post := func(m string) string { return b.fill(t[28], "m", m) }
	if behavior {
		observeEarly = b.fill(t[32], "postEarly", post(b.fill(t[33], "nonce", nonce, "emit", emit)), "finP", finP)
	}

	// Left-to-right evaluation order of the big template literal.
	collector := b.randomizeNames(instrCollectorHead+collectorTrace+instrCollectorTail, nil)
	envJoined := strings.Join(b.shuffle(envChecks), "")
	probe := b.buildProbe(pKey, sg)

	cfgJSON := `{"bh":` + bhCfg + `,"ia":0,"sens":` + instrCfgSensJSON + `,"marks":` + instrCfgMarksJSON + `,"attrs":` + instrCfgAttrsJSON + `}`
	return b.fill(t[29],
		"prelude", prelude, "nonce", nonce, "helpers", helpers, "iso", iso, "t0", t0, "fin", fin, "finP", finP,
		"col", col, "collector", collector, "cfgJSONJSON", quoteJS(cfgJSON), "CDP_PROBE", instrCdpProbe,
		"postReady", post(b.fill(t[31], "nonce", nonce, "observe", observe)),
		"dvKey", dvKey, "agAll", agAll, "envChecks", envJoined, "blockChecks", blockChecks, "agentScan", agentScan,
		"vars[0]", vars[0], "initVals[0]", itoa(initVals[0]),
		"vars[1]", vars[1], "initVals[1]", itoa(initVals[1]),
		"vars[2]", vars[2], "initVals[2]", itoa(initVals[2]),
		"vars[3]", vars[3], "initVals[3]", itoa(initVals[3]),
		"clientEqs", clientEqs, "outKey", outKey, "probe", probe,
		"emit", emit, "lw", lw, "mk", mk, "data", data, "collected", strings.Join(collected, ","),
		"ser", ser, "seedKeys[0][1]", itoa(seedKeys[0][1]), "mix", mix, "seedKeys[0][0]", itoa(seedKeys[0][0]),
		"g1", g1, "g2", g2, "seedKeys[1][1]", itoa(seedKeys[1][1]), "seedKeys[1][0]", itoa(seedKeys[1][0]),
		"folds", folds.String(), "observeEarly", observeEarly, "res", res, "st", st,
		"postResult", post(b.fill(t[34], "nonce", nonce, "res", res)),
		"postError", post(b.fill(t[35], "nonce", nonce, "dvKey", dvKey)),
	)
}
