package capcore

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// JS-exact canonical JSON for the bound instrumentation payload (capjs-core
// 0.1.25: parseBound, serializeBound, hashWith, boundValues).
//
// Value model of parsed JSON (JS semantics, see detect.go for the accessors):
// nil = null, bool, float64, string, []any, map[string]any.
// JS strings are UTF-16 and may hold lone surrogates; Go strings cannot. Parsed
// strings are therefore kept as WTF-8 (lone surrogates as 3-byte sequences) and
// converted with toUTF16/fromUTF16 whenever UTF-16 semantics matter (length,
// ordering, hashing, escaping).
//
// Known deviation: depth is not capped (JS throws a RangeError at roughly 10k
// levels and the payload is rejected there). The 65536-unit length cap bounds
// the depth anyway.

// maxBoundData is MAX_BOUND_DATA (UTF-16 code units).
const maxBoundData = 65536

// toUTF16 converts a (WTF-8) Go string to UTF-16 code units. Invalid bytes map
// to U+FFFD, one unit per byte.
func toUTF16(s string) []uint16 {
	out := make([]uint16, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			out = append(out, uint16(c))
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// WTF-8 encoded surrogate: ED A0..BF 80..BF
			if c == 0xED && i+2 < len(s) && s[i+1] >= 0xA0 && s[i+1] <= 0xBF && s[i+2]&0xC0 == 0x80 {
				out = append(out, uint16(c&0x0F)<<12|uint16(s[i+1]&0x3F)<<6|uint16(s[i+2]&0x3F))
				i += 3
				continue
			}
			out = append(out, 0xFFFD)
			i++
			continue
		}
		out = utf16.AppendRune(out, r)
		i += size
	}
	return out
}

func isHigh(u uint16) bool { return u >= 0xD800 && u <= 0xDBFF }
func isLow(u uint16) bool  { return u >= 0xDC00 && u <= 0xDFFF }

// fromUTF16 converts UTF-16 units to a WTF-8 Go string (pairs combined, lone
// surrogates kept as 3-byte sequences).
func fromUTF16(u []uint16) string {
	var b strings.Builder
	b.Grow(len(u))
	for i := 0; i < len(u); i++ {
		c := u[i]
		switch {
		case isHigh(c) && i+1 < len(u) && isLow(u[i+1]):
			b.WriteRune(0x10000 + (rune(c)-0xD800)<<10 + (rune(u[i+1]) - 0xDC00))
			i++
		case isHigh(c) || isLow(c):
			b.WriteByte(0xE0 | byte(c>>12&0x0F))
			b.WriteByte(0x80 | byte(c>>6&0x3F))
			b.WriteByte(0x80 | byte(c&0x3F))
		default:
			b.WriteRune(rune(c))
		}
	}
	return b.String()
}

// utf16Len is the JS String.length of s.
func utf16Len(s string) int { return len(toUTF16(s)) }

// sliceU16 is s.slice(0, n) on UTF-16 units.
func sliceU16(s string, n int) string {
	u := toUTF16(s)
	if len(u) <= n {
		return s
	}
	return fromUTF16(u[:n])
}

// hashWith is the FNV-1a style 32-bit hash over UTF-16 code units (I:441).
func hashWith(seed int64, s string) uint32 {
	h := uint32(seed & 0xFFFFFFFF)
	for _, u := range toUTF16(s) {
		h ^= uint32(u)
		h *= 16777619
	}
	return h
}

// toI32 is ToInt32 kept in int64 (sign-extended), so XOR of two results is
// the sign-extended XOR of the int32 values.
func toI32(x int64) int64 {
	v := x & 0xFFFFFFFF
	if v >= 1<<31 {
		v -= 1 << 32
	}
	return v
}

// boundValues is boundValues() of upstream. Missing array entries behave like
// JS undefined (coerced to 0 by ^).
func boundValues(b *instrBinding, serialized string) []int64 {
	g1 := toI32(int64(hashWith(at64(b.HS, 0), serialized)))
	g2 := toI32(int64(hashWith(at64(b.HS, 1), serialized)))
	out := make([]int64, len(b.PV))
	for i, v := range b.PV {
		x := toI32(v) ^ toI32(at64(b.SL, i))
		if len(b.J) > 0 && int64(i) == b.J[0] {
			x ^= g1
		}
		if len(b.J) > 1 && int64(i) == b.J[1] {
			x ^= g2
		}
		out[i] = (x&0x7fffffff)%900000 + 100000
	}
	return out
}

func at64(s []int64, i int) int64 {
	if i < len(s) {
		return s[i]
	}
	return 0
}

// jsNumToString is ECMAScript Number::toString (radix 10).
func jsNumToString(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case f == 0:
		return "0"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	// d.ddde±XX with the shortest round-trip digits.
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expStr, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	exp, _ := strconv.Atoi(expStr)
	k := len(digits)
	n := exp + 1 // decimal point position
	var r string
	switch {
	case k <= n && n <= 21:
		r = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		r = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		r = "0." + strings.Repeat("0", -n) + digits
	default:
		ee := n - 1
		es := "+"
		if ee < 0 {
			es = "-"
			ee = -ee
		}
		if k == 1 {
			r = digits + "e" + es + strconv.Itoa(ee)
		} else {
			r = digits[:1] + "." + digits[1:] + "e" + es + strconv.Itoa(ee)
		}
	}
	return sign + r
}

// ---- JSON.parse emulation ----

type jsonParser struct {
	s string
	i int
}

// parseJSON emulates JSON.parse (no reviver). ok=false where JS would throw.
func parseJSON(s string) (v any, ok bool) {
	p := &jsonParser{s: s}
	p.ws()
	v, ok = p.value()
	if !ok {
		return nil, false
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, false
	}
	return v, true
}

func (p *jsonParser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) lit(word string, v any) (any, bool) {
	if strings.HasPrefix(p.s[p.i:], word) {
		p.i += len(word)
		return v, true
	}
	return nil, false
}

func (p *jsonParser) value() (any, bool) {
	if p.i >= len(p.s) {
		return nil, false
	}
	switch c := p.s[p.i]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		str, ok := p.str()
		return str, ok
	case c == 't':
		return p.lit("true", true)
	case c == 'f':
		return p.lit("false", false)
	case c == 'n':
		return p.lit("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return nil, false
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (p *jsonParser) digits() bool {
	start := p.i
	for p.i < len(p.s) && isDigit(p.s[p.i]) {
		p.i++
	}
	return p.i > start
}

func (p *jsonParser) number() (any, bool) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	switch {
	case p.i >= len(p.s):
		return nil, false
	case p.s[p.i] == '0':
		p.i++
	case !p.digits():
		return nil, false
	}
	if p.i < len(p.s) && p.s[p.i] == '.' {
		p.i++
		if !p.digits() {
			return nil, false
		}
	}
	if p.i < len(p.s) && (p.s[p.i] == 'e' || p.s[p.i] == 'E') {
		p.i++
		if p.i < len(p.s) && (p.s[p.i] == '+' || p.s[p.i] == '-') {
			p.i++
		}
		if !p.digits() {
			return nil, false
		}
	}
	f, err := strconv.ParseFloat(p.s[start:p.i], 64)
	if err != nil && !math.IsInf(f, 0) {
		return nil, false
	}
	return f, true // ±Inf on overflow, like JS
}

func hexVal(c byte) (uint16, bool) {
	switch {
	case c >= '0' && c <= '9':
		return uint16(c - '0'), true
	case c >= 'a' && c <= 'f':
		return uint16(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return uint16(c-'A') + 10, true
	}
	return 0, false
}

func (p *jsonParser) str() (string, bool) {
	p.i++ // opening quote
	var units []uint16
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return fromUTF16(units), true
		case c < 0x20:
			return "", false
		case c == '\\':
			p.i++
			if p.i >= len(p.s) {
				return "", false
			}
			e := p.s[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				units = append(units, uint16(e))
			case 'b':
				units = append(units, '\b')
			case 'f':
				units = append(units, '\f')
			case 'n':
				units = append(units, '\n')
			case 'r':
				units = append(units, '\r')
			case 't':
				units = append(units, '\t')
			case 'u':
				if p.i+4 > len(p.s) {
					return "", false
				}
				var u uint16
				for j := 0; j < 4; j++ {
					h, ok := hexVal(p.s[p.i+j])
					if !ok {
						return "", false
					}
					u = u<<4 | h
				}
				p.i += 4
				units = append(units, u)
			default:
				return "", false
			}
		default:
			// Raw character(s): copy one rune as UTF-16 (invalid byte = U+FFFD).
			r, size := utf8.DecodeRuneInString(p.s[p.i:])
			units = utf16.AppendRune(units, r)
			p.i += size
		}
	}
	return "", false
}

func (p *jsonParser) array() (any, bool) {
	p.i++
	arr := []any{}
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return arr, true
	}
	for {
		p.ws()
		v, ok := p.value()
		if !ok {
			return nil, false
		}
		arr = append(arr, v)
		p.ws()
		if p.i >= len(p.s) {
			return nil, false
		}
		switch p.s[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return arr, true
		default:
			return nil, false
		}
	}
}

func (p *jsonParser) object() (any, bool) {
	p.i++
	obj := map[string]any{}
	p.ws()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return obj, true
	}
	for {
		p.ws()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, false
		}
		k, ok := p.str()
		if !ok {
			return nil, false
		}
		p.ws()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, false
		}
		p.i++
		p.ws()
		v, ok := p.value()
		if !ok {
			return nil, false
		}
		obj[k] = v // duplicate keys: last wins
		p.ws()
		if p.i >= len(p.s) {
			return nil, false
		}
		switch p.s[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return obj, true
		default:
			return nil, false
		}
	}
}

// ---- canonical serialization ----

// arrayIndex reports whether k is a canonical array index ("0".."4294967294")
// and its value; V8 enumerates such keys first, ascending.
func arrayIndex(k string) (uint32, bool) {
	if k == "" || len(k) > 10 || (len(k) > 1 && k[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(k); i++ {
		if !isDigit(k[i]) {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(k, 10, 64)
	if err != nil || n > 4294967294 {
		return 0, false
	}
	return uint32(n), true
}

func lessU16(a, b []uint16) bool {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// orderedKeys returns Object.keys order of an object built by inserting the
// keys sorted with the default JS sort (UTF-16 order): integer-like keys
// ascending first, then the rest in UTF-16 order.
func orderedKeys(m map[string]any) []string {
	type ik struct {
		n uint32
		k string
	}
	var idx []ik
	type sk struct {
		u []uint16
		k string
	}
	var rest []sk
	for k := range m {
		if n, ok := arrayIndex(k); ok {
			idx = append(idx, ik{n, k})
		} else {
			rest = append(rest, sk{toUTF16(k), k})
		}
	}
	sort.Slice(idx, func(a, b int) bool { return idx[a].n < idx[b].n })
	sort.Slice(rest, func(a, b int) bool { return lessU16(rest[a].u, rest[b].u) })
	keys := make([]string, 0, len(m))
	for _, x := range idx {
		keys = append(keys, x.k)
	}
	for _, x := range rest {
		keys = append(keys, x.k)
	}
	return keys
}

const hexDigits = "0123456789abcdef"

// writeJSString is JSON.stringify for a string (well-formed escaping).
func writeJSString(b *strings.Builder, s string) {
	u := toUTF16(s)
	b.WriteByte('"')
	for i := 0; i < len(u); i++ {
		c := u[i]
		switch {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20, (isHigh(c) && (i+1 >= len(u) || !isLow(u[i+1]))) || (isLow(c) && (i == 0 || !isHigh(u[i-1]))):
			b.WriteString(`\u`)
			b.WriteByte(hexDigits[c>>12])
			b.WriteByte(hexDigits[c>>8&0xF])
			b.WriteByte(hexDigits[c>>4&0xF])
			b.WriteByte(hexDigits[c&0xF])
		case isHigh(c):
			b.WriteRune(0x10000 + (rune(c)-0xD800)<<10 + (rune(u[i+1]) - 0xDC00))
			i++
		default:
			b.WriteRune(rune(c))
		}
	}
	b.WriteByte('"')
}

func writeCanonical(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			b.WriteString("null")
		} else {
			b.WriteString(jsNumToString(x))
		}
	case string:
		writeJSString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonical(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		b.WriteByte('{')
		for i, k := range orderedKeys(x) {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSString(b, k)
			b.WriteByte(':')
			writeCanonical(b, x[k])
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
}

// serializeBound is JSON.stringify(canonicalize(v)).
func serializeBound(v any) string {
	var b strings.Builder
	writeCanonical(&b, v)
	return b.String()
}

var unsafeKeys = map[string]bool{"__proto__": true, "constructor": true, "prototype": true}

func hasUnsafeKey(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if unsafeKeys[k] || hasUnsafeKey(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasUnsafeKey(e) {
				return true
			}
		}
	}
	return false
}

// parseBound is parseBound() of upstream: nil unless d parses, has no unsafe
// key, is a plain object and re-serializes to exactly d.
func parseBound(d string) map[string]any {
	v, ok := parseJSON(d)
	if !ok {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok || hasUnsafeKey(m) {
		return nil
	}
	if serializeBound(m) != d {
		return nil
	}
	return m
}
