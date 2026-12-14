package capcore

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Port of detectAutomation() (capjs-core 0.1.25 detect.js) over parsed bound
// data. Values use the JS model of instr_canon.go (nil = null, bool, float64,
// string, []any, map[string]any) plus the undef sentinel for "undefined".
// Object key order is the canonical order (orderedKeys), which equals the
// textual order of a verified payload.

type undefT struct{}

// undef is JS undefined (missing property).
var undef any = undefT{}

// detectCheck is one entry of detectAutomation().checks.
type detectCheck struct {
	ID     string `json:"id"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
	Gating bool   `json:"gating"`
}

// detectResult is the return value of detectAutomation().
type detectResult struct {
	Pass      bool          `json:"pass"`
	Checks    []detectCheck `json:"checks"`
	BlockedBy []string      `json:"blockedBy"`
	RiskFlags []string      `json:"riskFlags"`
}

// ---- JS semantics helpers ----

// get is x?.[k] / x.k; non-objects and null/undefined yield undefined.
func get(x any, k string) any {
	if m, ok := x.(map[string]any); ok {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return undef
}

func idx(x any, i int) any {
	if a, ok := x.([]any); ok && i < len(a) {
		return a[i]
	}
	return undef
}

func isNum(x any) bool {
	f, ok := x.(float64)
	return ok && !math.IsNaN(f) && !math.IsInf(f, 0)
}

func isInt(x any) bool {
	f, ok := x.(float64)
	return ok && !math.IsInf(f, 0) && f == math.Trunc(f)
}

func isPlain(x any) bool { _, ok := x.(map[string]any); return ok }
func isArr(x any) bool   { _, ok := x.([]any); return ok }
func isStr(x any) bool   { _, ok := x.(string); return ok }

func isNullish(x any) bool { return x == nil || x == undef }

func truthy(x any) bool {
	switch v := x.(type) {
	case nil, undefT:
		return false
	case bool:
		return v
	case float64:
		return v != 0 && !math.IsNaN(v)
	case string:
		return v != ""
	}
	return true
}

// jsEq is ===. Objects and arrays are never equal here (distinct parses).
func jsEq(a, b any) bool {
	switch x := a.(type) {
	case nil:
		return b == nil
	case undefT:
		return b == undef
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	case string:
		y, ok := b.(string)
		return ok && x == y
	}
	return false
}

func eqNum(x any, n float64) bool { return jsEq(x, n) }

func typeofJS(x any) string {
	switch x.(type) {
	case undefT:
		return jsUndefined
	case bool:
		return jsBoolean
	case float64:
		return jsNumber
	case string:
		return jsString
	}
	return jsObject
}

// jsStr is String(x) for JSON values.
func jsStr(x any) string {
	switch v := x.(type) {
	case undefT:
		return jsUndefined
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return jsNumToString(v)
	case string:
		return v
	case []any:
		parts := make([]string, len(v))
		for i, e := range v {
			if !isNullish(e) {
				parts[i] = jsStr(e)
			}
		}
		return strings.Join(parts, ",")
	}
	return "[object Object]"
}

const jsSpaces = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"

// toNumber is ToNumber for the value kinds a JSON document can hold.
func toNumber(x any) float64 {
	switch v := x.(type) {
	case nil:
		return 0
	case bool:
		if v {
			return 1
		}
		return 0
	case float64:
		return v
	case string:
		return strToNumber(v)
	case []any:
		return strToNumber(jsStr(v))
	}
	return math.NaN()
}

var reDecimal = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)

func strToNumber(s string) float64 {
	s = strings.Trim(s, jsSpaces)
	switch s {
	case "":
		return 0
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if len(s) > 2 && s[0] == '0' {
		base := 0
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		}
		if base != 0 {
			n, err := strconv.ParseUint(s[2:], base, 64)
			if err != nil {
				return math.NaN()
			}
			return float64(n)
		}
	}
	if !reDecimal.MatchString(s) {
		return math.NaN()
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !math.IsInf(f, 0) {
		return math.NaN()
	}
	return f
}

// jsGt is `x > n` (n a number).
func jsGt(x any, n float64) bool {
	if s, ok := x.(string); ok {
		return strToNumber(s) > n
	}
	return toNumber(x) > n
}

func jsRound(x float64) float64 {
	r := math.Floor(x)
	if x-r >= 0.5 {
		r++
	}
	return r
}

func trimJS(s string) string { return strings.Trim(s, jsSpaces) }

// asciiLower lowers A-Z only, so that lowercase-literal regexps behave like
// JS /i without the Unicode case folding Go's (?i) adds.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, s)
}

func strList(x any) []string {
	var out []string
	if a, ok := x.([]any); ok {
		for _, e := range a {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func sliceStrs(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}

func uniq(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ---- constants ----

const (
	jsUndefined        = "undefined"
	jsBoolean          = "boolean"
	jsNumber           = "number"
	jsString           = "string"
	jsObject           = "object"
	kindArray          = "array"
	kindNullableObject = "nullableObject"
	fieldWebdriver     = "webdriver"
	fieldBrands        = "brands"
	fieldPlatform      = "platform"
	archARM            = "arm"
	archX86            = "x86"
)

const (
	maxFontWidths    = 64
	maxTamperKeys    = 8
	maxTamperKeyLen  = 32
	maxDetailFields  = 6
	outerHeightSlack = 20
)

var (
	reMobileUA    = regexp.MustCompile(`android|iphone|ipad|ipod|iemobile|blackberry|mobile safari|; mobile|silk|kindle|tizen|opera mini`)
	reCrOS        = regexp.MustCompile(`\bCrOS\b`)
	reLinuxW      = regexp.MustCompile(`\bLinux\b`)
	reAndroidW    = regexp.MustCompile(`\bAndroid\b`)
	reX11Linux    = regexp.MustCompile(`\bX11; Linux\b`)
	reQt          = regexp.MustCompile(`qtwebengine`)
	reIOSPlat     = regexp.MustCompile(`^(iPad|iPhone|iPod)`)
	reGeckoDesk   = regexp.MustCompile(`^Mozilla/5\.0 \(X11; Linux x86_64; rv:(\d+)\.0\) Gecko/20100101 Firefox/(\d+)\.0$`)
	reGeckoDroid  = regexp.MustCompile(`^Mozilla/5\.0 \(Android [\d.]+; (?:Mobile|Tablet|TV); rv:(\d+)\.0\) Gecko/(\d+)\.0 Firefox/(\d+)\.0$`)
	reChromeSlash = regexp.MustCompile(`\bChrome/`)
	reVivo        = regexp.MustCompile(`\bAndroid [\d.]+; V\d{4}[A-Z]{0,2}\b`)
	reChromeVer   = regexp.MustCompile(`Chrome/(\d+)`)
	reClaimsUnix  = regexp.MustCompile(`Macintosh|Mac OS X|X11|Linux x86_64|CrOS`)
	reBlink       = regexp.MustCompile(`Chrome/|CriOS/`)
	reSafari      = regexp.MustCompile(`Safari/`)
	reFirefox     = regexp.MustCompile(`Firefox/`)
	reSoftGL      = regexp.MustCompile(`swiftshader|llvmpipe|softpipe|mesa offscreen|microsoft basic render`)
	reArmPlat     = regexp.MustCompile(`^Linux (armv|aarch64)`)
	reGoogleChr   = regexp.MustCompile(`(^|[\s\x0b\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}])Google Chrome/`)
	reGoogleChrC  = regexp.MustCompile(`(^|[\s\x0b\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff},])Google Chrome/`)
	reAutoAttr    = regexp.MustCompile(`playwright|puppeteer|selenium|webdriver|cdp|automation|crawl|scrap`)
	reAzerty      = regexp.MustCompile(`^fr-(fr|be|lu|mc)$`)
	reQwertz      = regexp.MustCompile(`^(de(-\w+)?|fr-ch|cs(-cz)?|sk(-sk)?|hu(-hu)?|sl(-si)?|hr(-hr)?)$`)
	reNvidia      = regexp.MustCompile(`nvidia|geforce|quadro|rtx`)
	reAMD         = regexp.MustCompile(`\bamd\b|radeon|\bati\b`)
	reMali        = regexp.MustCompile(`\bmali\b|\barm\b`)
	reQualcomm    = regexp.MustCompile(`qualcomm|adreno`)
	reSwift       = regexp.MustCompile(`swiftshader|google`)
	reMetal       = regexp.MustCompile(`metal|^apple gpu$`)
)

// The ASCII \s of Go misses the Unicode spaces of JS \s; the (^|\s) classes
// above spell them out. Plain-space regexps need no such care.

var braveScreens = map[string]bool{
	"1280x800": true, "1366x768": true, "1440x900": true, "1680x1050": true,
	"1920x1080": true, "2560x1440": true, "3840x2160": true,
}

var (
	signalAutomation = []string{"headless_chrome", "nightmarejs", "phantomjs", "selenium", fieldWebdriver}
	signalBadGlobals = []string{"beef", "BeefJS", "beef_init", "CoinHive"}
	signalRequired   = []string{"mathRandom", "nodeProcess", "automationMarkers", "frameWebdriver"}
	signalIntegrity  = []string{"vendorGlobals", "pluginPrototypes", "mimeTypePrototypes", "navigatorMethodNames", "createElementOverride", "instanceOverrides", "eventIsTrusted"}
)

var probeFieldTypes = []struct{ name, kind string }{
	{"ua", jsString}, {"productSub", jsString}, {"oscpu", jsString},
	{"uaDataPresent", jsBoolean}, {"uaData", kindNullableObject},
	{"plugins", jsObject}, {"engine", jsObject}, {"screen", jsObject},
	{"outerWH", kindArray}, {"isExtended", "nullableBoolean"},
	{"fontWidths", kindArray}, {"maxTouchPoints", jsNumber},
	{"mainNav", jsObject}, {"tamper", kindNullableObject},
}

func typeOk(v any, kind string) bool {
	switch kind {
	case jsString:
		return isStr(v)
	case jsBoolean:
		_, ok := v.(bool)
		return ok
	case jsNumber:
		return isNum(v)
	case jsObject:
		return isPlain(v)
	case kindArray:
		return isArr(v)
	case kindNullableObject:
		return v == nil || isPlain(v)
	case "nullableBoolean":
		_, ok := v.(bool)
		return v == nil || ok
	}
	return false
}

func isMobileVector(s any) bool {
	if get(get(s, "uaData"), "mobile") == true {
		return true
	}
	ua, _ := get(s, "ua").(string)
	return reMobileUA.MatchString(asciiLower(ua))
}

func probeCompleteness(s any, fontStackCount int) []string {
	if !isPlain(s) {
		return []string{"probe"}
	}
	var bad []string
	for _, f := range probeFieldTypes {
		if !typeOk(get(s, f.name), f.kind) {
			bad = append(bad, f.name)
		}
	}
	if fw, ok := get(s, "fontWidths").([]any); ok && len(fw) != fontStackCount {
		bad = append(bad, "fontWidths.length")
	}
	return bad
}

type geoStats struct{ count, blank, distinct, n int }

func geometryStats(fontWidths any) *geoStats {
	fw, _ := fontWidths.([]any)
	if len(fw) > maxFontWidths {
		fw = fw[:maxFontWidths]
	}
	var w []float64
	for _, x := range fw {
		if isNum(x) {
			w = append(w, x.(float64))
		}
	}
	if len(w) < 6 {
		return nil
	}
	g := &geoStats{n: len(w)}
	distinct := map[float64]bool{}
	for _, x := range w {
		if x <= 0 {
			g.blank++
		}
		if math.Trunc(x) == x {
			g.count++
			distinct[x] = true
		}
	}
	g.distinct = len(distinct)
	return g
}

func withoutDdg(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	var keep []string
	for _, x := range strings.Split(s, ",") {
		if !strings.HasPrefix(x, "DuckDuckGo/") {
			keep = append(keep, x)
		}
	}
	return strings.Join(keep, ",")
}

func gpuFamily(x any) string {
	s := ""
	if !isNullish(x) {
		s = asciiLower(jsStr(x))
	}
	switch {
	case reNvidia.MatchString(s):
		return "nvidia"
	case reAMD.MatchString(s):
		return "amd"
	case strings.Contains(s, "intel"):
		return "intel"
	case strings.Contains(s, "apple"):
		return "apple"
	case reQualcomm.MatchString(s):
		return "qualcomm"
	case reMali.MatchString(s):
		return archARM
	case reSwift.MatchString(s):
		return "google"
	}
	return ""
}

func ifStr(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

func joinSlices(l []string, n, sliceLen int) string {
	l = sliceStrs(l, n)
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = sliceU16(s, sliceLen)
	}
	return strings.Join(out, ", ")
}

// detector carries the values shared by the checks of detectAutomation.
// mn, wn, host and hn are nil unless they are plain objects.
type detector struct {
	fontStackCount int
	ua             string
	checks         []detectCheck

	s, engine, uaDataPresent, webdriver, maxTouch, screen any
	mn, wn, host, hn                                      any

	gecko, chromium, mobile, claimsWindows, claimsUnix bool
	brands, gl                                         string
}

func (d *detector) add(id string, passed bool, detail string) {
	d.checks = append(d.checks, detectCheck{ID: id, Passed: passed, Detail: detail, Gating: true})
}

// soft adds a non-gating check that failed when bad is set.
func (d *detector) soft(id string, bad bool, detail string) {
	d.checks = append(d.checks, detectCheck{ID: id, Passed: !bad, Detail: detail})
}

func plainOrNil(x any) any {
	if isPlain(x) {
		return x
	}
	return nil
}

func newDetector(s any, fontStackCount int) *detector {
	d := &detector{s: s, fontStackCount: fontStackCount}
	d.ua, _ = get(s, "ua").(string)
	d.engine = get(s, "engine")
	d.uaDataPresent = get(s, "uaDataPresent")
	d.webdriver = get(s, fieldWebdriver)
	d.maxTouch = get(s, "maxTouchPoints")
	d.screen = get(s, "screen")
	d.mn = plainOrNil(get(s, "mainNav"))
	d.wn = plainOrNil(get(s, "workerNav"))
	d.host = plainOrNil(get(s, "host"))
	d.hn = plainOrNil(get(d.host, "nav"))
	oscpu, oscpuIsStr := get(s, "oscpu").(string)
	d.gecko = get(d.engine, "hasMozInnerScreenX") == true ||
		(jsEq(get(s, "productSub"), "20100101") && d.uaDataPresent == false) ||
		(oscpuIsStr && oscpu != "__undefined")
	d.chromium = d.uaDataPresent == true || get(d.engine, "hasChrome") == true
	d.mobile = isMobileVector(s)
	if isArr(get(get(s, "uaData"), fieldBrands)) {
		d.brands = strings.Join(strList(get(get(s, "uaData"), fieldBrands)), " ")
	}
	d.gl, _ = get(d.mn, "gl").(string)
	d.claimsWindows = strings.Contains(d.ua, "Windows NT")
	d.claimsUnix = reClaimsUnix.MatchString(d.ua)
	return d
}

// detectAutomation ports detectAutomation(S, {fontStackCount}).
func detectAutomation(s any, fontStackCount int) detectResult {
	switch s.(type) {
	case map[string]any, []any:
	default:
		return detectResult{Pass: false, Checks: []detectCheck{}, BlockedBy: []string{"probe_missing"}, RiskFlags: []string{}}
	}
	d := newDetector(s, fontStackCount)
	for _, step := range []func(){
		d.probeIncomplete, d.geometry, d.webdriverChecks, d.geckoContradiction, d.windowChecks,
		d.headlessChecks, d.stealthChecks, d.chromeMissing, d.workerMismatch, d.nativeTamper,
		d.engineMismatch, d.osMismatch, d.timezone, d.libc, d.editing, d.languages,
		d.frameMismatch, d.documentAndCDP, d.softwareRenderer, d.canvasNoise, d.archMismatch,
		d.injectedGlobals, d.devtoolsGlobals, d.navigatorOrder, d.shaderMismatch, d.webgpuMismatch,
		d.voicesMissing, d.osFonts, d.htmlAttr, d.osPlatform, d.chromeBuild, d.screenOverride,
		d.keyboard, d.eventCounts, d.appChecks, d.signalsBot, d.signalsHints, d.signalsTamper,
	} {
		step()
	}
	res := detectResult{Checks: d.checks, BlockedBy: []string{}, RiskFlags: []string{}}
	for _, c := range d.checks {
		switch {
		case c.Passed:
		case c.Gating:
			res.BlockedBy = append(res.BlockedBy, c.ID)
		default:
			res.RiskFlags = append(res.RiskFlags, c.ID)
		}
	}
	res.Pass = len(res.BlockedBy) == 0
	return res
}

func (d *detector) probeIncomplete() {
	bad := probeCompleteness(d.s, d.fontStackCount)
	d.add("probe_incomplete", len(bad) == 0,
		ifStr(len(bad) > 0, "missing or malformed: "+strings.Join(sliceStrs(bad, maxDetailFields), ", "), "all fields present"))
}

func (d *detector) hintedText(dprV any) bool {
	if !isNum(dprV) || d.mobile {
		return false
	}
	dpr := dprV.(float64)
	whole := jsRound(dpr) == dpr
	switch {
	case reCrOS.MatchString(d.ua) && whole:
		return true
	case reLinuxW.MatchString(d.ua) && !reAndroidW.MatchString(d.ua) && (dpr <= 1 || (d.gecko && whole)):
		return true
	}
	return d.claimsWindows && d.chromium && !d.gecko
}

func (d *detector) geometry() {
	geo := geometryStats(get(d.s, "fontWidths"))
	if geo == nil {
		d.add("geometry_quantized", true, "not measured")
		d.add("geometry_unmeasured", true, "not measured")
		return
	}
	hinted := d.hintedText(get(d.screen, "dpr"))
	threshold := 5
	if d.gecko {
		threshold = geo.n
	}
	quantized := geo.count >= threshold && geo.distinct >= 3 && !hinted
	d.add("geometry_quantized", !quantized,
		strconv.Itoa(geo.count)+"/"+strconv.Itoa(geo.n)+" whole-px, "+strconv.Itoa(geo.distinct)+" distinct"+ifStr(hinted, ", hinted text expected", ""))
	d.add("geometry_unmeasured", geo.blank < geo.n, strconv.Itoa(geo.blank)+"/"+strconv.Itoa(geo.n)+" widths are zero")
}

func (d *detector) webdriverChecks() {
	_, isBool := d.webdriver.(bool)
	d.add("webdriver_true", d.webdriver != true, "webdriver="+ifStr(isBool, jsStr(d.webdriver), typeofJS(d.webdriver)))
	stripped := d.chromium && d.webdriver == undef
	d.add("webdriver_stripped", !stripped, ifStr(d.chromium, ifStr(stripped, "removed", "ok"), "not a chromium engine"))
}

func (d *detector) geckoContradiction() {
	bad := d.gecko && (isNum(get(d.s, "deviceMemory")) || d.uaDataPresent == true)
	d.add("gecko_contradiction", !bad, ifStr(d.gecko, "gecko engine", "n/a"))
}

func (d *detector) windowChecks() {
	scW, scH := get(d.screen, "width"), get(d.screen, "height")
	ow, _ := get(d.s, "outerWH").([]any)
	iw, _ := get(d.s, "innerWH").([]any)
	appWindow := get(d.host, "dm") == true
	braveScreen := get(d.mn, "brave") == true && braveScreens[jsStr(scW)+"x"+jsStr(scH)]
	singleMonitor := get(d.s, "isExtended") == false && !braveScreen
	ow1 := idx(ow, 1)
	outerTaller := isNum(ow1) && isNum(scH) && ow1.(float64) > scH.(float64)+outerHeightSlack
	desktopModePhone := reX11Linux.MatchString(d.ua) && isNum(d.maxTouch) && d.maxTouch.(float64) > 0 && isNum(scW) && scW.(float64) < 600
	exceeds := !d.mobile && !desktopModePhone && !appWindow && outerTaller && singleMonitor
	var detail string
	switch {
	case singleMonitor && exceeds:
		detail = "outerHeight " + jsStr(ow1) + " > screen.height " + jsStr(scH)
	case singleMonitor && d.mobile:
		detail = "mobile browser"
	case singleMonitor:
		detail = "ok"
	case braveScreen:
		detail = "brave screen bucket"
	default:
		detail = "monitor layout unknown"
	}
	d.add("window_exceeds_screen", !exceeds, detail)

	iw0, iw1 := idx(iw, 0), idx(iw, 1)
	viewportIsScreen := !d.mobile && !braveScreen && !appWindow && isNum(iw0) && isNum(iw1) &&
		jsEq(iw0, scW) && jsEq(iw1, scH) && isNum(ow1) && ow1.(float64) > iw1.(float64)
	d.add("viewport_override", !viewportIsScreen, ifStr(viewportIsScreen,
		"viewport "+jsStr(iw0)+"x"+jsStr(iw1)+" == screen, window "+jsStr(ow1)+" tall", "ok"))
}

func (d *detector) headlessChecks() {
	headless := strings.Contains(asciiLower(d.brands), "headlesschrome") || strings.Contains(asciiLower(d.ua), "headlesschrome")
	d.add("headless_token", !headless, ifStr(headless, "HeadlessChrome present", "absent"))
	uaBrands := get(get(d.s, "uaData"), fieldBrands)
	blank := d.chromium && !d.mobile && d.uaDataPresent == true && isArr(uaBrands) && len(uaBrands.([]any)) == 0
	d.soft("ua_hints_blank", blank, ifStr(blank, "user agent overridden without client hints", "ok"))
}

func (d *detector) stealthChecks() {
	st := get(d.s, "stealth")
	var hits []string
	for _, k := range []string{"iframe", "runtime"} {
		if get(st, k) == true {
			hits = append(hits, k)
		}
	}
	d.add("stealth_patches", len(hits) == 0, ifStr(len(hits) > 0, "patched: "+strings.Join(hits, ", "), "ok"))
	juggler := d.gecko && get(d.s, "juggler") == true
	d.add("juggler_package", !juggler, ifStr(d.gecko, ifStr(juggler, "chrome://juggler registered", "absent"), "not a gecko engine"))
}

func (d *detector) chromeMissing() {
	bad := d.uaDataPresent == true && !d.mobile && eqNum(d.maxTouch, 0) && get(d.engine, "hasChrome") == false &&
		!reQt.MatchString(asciiLower(d.ua))
	d.add("chrome_object_missing", !bad, ifStr(bad, "chromium without window.chrome", "ok"))
}

// strOrEmpty is `x ?? ""` coerced to a string.
func strOrEmpty(x any) string {
	if isNullish(x) {
		return ""
	}
	return jsStr(x)
}

func (d *detector) geckoDesktopMode() bool {
	if !d.gecko {
		return false
	}
	desk := reGeckoDesk.FindStringSubmatch(strOrEmpty(get(d.mn, "ua")))
	droid := reGeckoDroid.FindStringSubmatch(strOrEmpty(get(d.wn, "ua")))
	if desk == nil || droid == nil {
		return false
	}
	set := map[string]bool{}
	for _, g := range append(append([]string{}, desk[1:]...), droid[1:]...) {
		set[g] = true
	}
	return len(set) == 1
}

func (d *detector) noisedCores() bool {
	mnHc, wnHc := get(d.mn, "hc"), get(d.wn, "hc")
	if !reChromeSlash.MatchString(d.ua) || !isInt(mnHc) || !isInt(wnHc) {
		return false
	}
	n := int32(math.Min(16, math.Max(2, wnHc.(float64)))) &^ 1
	m := mnHc.(float64)
	return m == float64(n) || (n > 2 && m == float64(n-2)) || (n > 4 && m == float64(n-4))
}

func (d *detector) vivoCores() bool {
	mnHc, wnHc := get(d.mn, "hc"), get(d.wn, "hc")
	return reVivo.MatchString(d.ua) && isInt(mnHc) && isInt(wnHc) && mnHc.(float64) <= 2 && wnHc.(float64) > mnHc.(float64)
}

func (d *detector) workerMismatch() {
	if d.mn == nil || d.wn == nil {
		d.add("worker_mismatch", true, "not measured")
		return
	}
	fields := []string{"ua", fieldPlatform, "tz", fieldBrands}
	if get(d.mn, "brave") != true {
		fields = append(fields, "languages", "hc", "gl")
	}
	iosDesktop := jsEq(get(d.mn, fieldPlatform), "MacIntel") && reIOSPlat.MatchString(strOrEmpty(get(d.wn, fieldPlatform))) && jsGt(d.maxTouch, 1)
	geckoDesk := d.geckoDesktopMode()
	coresOK := d.noisedCores() || d.vivoCores()
	var mismatched []string
	for _, f := range fields {
		a, b := get(d.mn, f), get(d.wn, f)
		switch {
		case isNullish(a) || isNullish(b):
			continue
		case f == fieldPlatform && iosDesktop, f == "ua" && geckoDesk:
			continue
		case f == "hc" && (coresOK || (get(d.mn, "ddg") == true && (eqNum(a, 4) || eqNum(a, 8)))):
			continue
		case f == fieldBrands && get(d.mn, "ddg") == true && jsEq(withoutDdg(a), withoutDdg(b)):
			continue
		}
		if !jsEq(a, b) {
			mismatched = append(mismatched, f)
		}
	}
	d.add("worker_mismatch", len(mismatched) == 0, ifStr(len(mismatched) > 0, "differs in worker: "+strings.Join(mismatched, ", "), "consistent"))
}

func (d *detector) nativeTamper() {
	var keys []string
	if t, ok := get(d.s, "tamper").(map[string]any); ok {
		for _, k := range orderedKeys(t) {
			if t[k] == false {
				keys = append(keys, k)
			}
		}
	}
	tampered := uniq(append(keys, strList(get(d.s, "lies"))...))
	d.soft("native_tamper", len(tampered) > 0,
		ifStr(len(tampered) > 0, "JS-overridden: "+joinSlices(tampered, maxTamperKeys, maxTamperKeyLen), "native"))
}

func (d *detector) engineMismatch() {
	claimsGecko := reFirefox.MatchString(d.ua) && !strings.Contains(asciiLower(d.ua), "seamonkey")
	claimsBlink := reBlink.MatchString(d.ua)
	claimsWebkit := reSafari.MatchString(d.ua) && !claimsBlink
	v := get(d.s, "evalLen")
	if !isNum(v) {
		d.soft("engine_mismatch", false, "not measured")
		return
	}
	n := v.(float64)
	lie := !d.mobile && ((n == 33 && (claimsGecko || claimsWebkit)) || (n == 37 && claimsBlink))
	d.soft("engine_mismatch", lie, ifStr(lie, "eval source length "+jsStr(n)+" contradicts the user agent", "consistent"))
}

func (d *detector) osMismatch() {
	at := get(d.s, "activeText")
	major := 0.0
	if m := reChromeVer.FindStringSubmatch(d.ua); m != nil {
		major, _ = strconv.ParseFloat(m[1], 64)
	}
	lie := d.claimsWindows && major >= 138 && jsEq(idx(at, 0), "rgb(255, 0, 0)") && idx(at, 1) == false
	d.soft("os_mismatch", lie, ifStr(lie, "claims Windows but renders like Linux or macOS", "ok"))
}

func (d *detector) timezone() {
	v := get(d.s, "tzo")
	if !isNum(v) {
		d.soft("timezone_override", false, "not measured")
		return
	}
	tzo := v.(float64)
	shift := tzo != 0 && math.Mod(tzo, 15) == 0 && math.Abs(tzo) <= 1680
	d.soft("timezone_override", shift, ifStr(shift, "Intl is "+jsNumToString(-tzo)+" minutes off the system clock", "consistent"))
}

func (d *detector) libc() {
	lc := get(d.s, "lc")
	win := eqNum(idx(lc, 0), 2147483647) && idx(lc, 1) == false
	unix := eqNum(idx(lc, 0), 1215752191) && idx(lc, 1) == true
	lie := !d.mobile && ((d.claimsWindows && unix) || (d.claimsUnix && !d.claimsWindows && win))
	switch {
	case !win && !unix:
		d.soft("libc_mismatch", lie, "not measured")
	case lie:
		d.soft("libc_mismatch", lie, "C library behaves like "+ifStr(win, "Windows", "Linux or macOS"))
	default:
		d.soft("libc_mismatch", lie, "consistent")
	}
}

func (d *detector) editing() {
	ws := 0
	if eqNum(get(d.s, "ws"), 3) {
		ws = 3
	} else if eqNum(get(d.s, "ws"), 4) {
		ws = 4
	}
	if ws == 0 {
		d.soft("editing_mismatch", false, "not measured")
		return
	}
	lie := !d.mobile && d.chromium && !d.gecko && ((d.claimsWindows && ws == 3) || (d.claimsUnix && !d.claimsWindows && ws == 4))
	d.soft("editing_mismatch", lie, ifStr(lie, "word step "+strconv.Itoa(ws)+" contradicts the claimed OS", "consistent"))
}

func (d *detector) languages() {
	lg := get(d.s, "langs")
	l0 := idx(lg, 0)
	empty := eqNum(l0, 0)
	odd := empty || (isNum(l0) && l0.(float64) > 0 && idx(lg, 1) == false)
	d.soft("languages_inconsistent", odd, ifStr(odd, ifStr(empty, "navigator.languages is empty", "languages[0] differs from language"), "ok"))
}

func (d *detector) frameMismatch() {
	if d.hn == nil {
		d.soft("frame_mismatch", false, "not measured")
		return
	}
	var diff []string
	if d.mn != nil {
		diff = d.frameDiff()
	}
	d.soft("frame_mismatch", len(diff) > 0, ifStr(len(diff) > 0, "page and Cap frame differ in: "+strings.Join(diff, ", "), "consistent"))
}

func (d *detector) frameDiff() []string {
	fields := []string{fieldPlatform, fieldBrands}
	brave, ddg := get(d.mn, "brave") == true, get(d.mn, "ddg") == true
	if !brave {
		fields = append(fields, "languages")
	}
	if !brave && !ddg && get(d.hn, "ddg") != true {
		fields = append(fields, "hc")
	}
	var diff []string
	for _, f := range fields {
		a, b := get(d.mn, f), get(d.hn, f)
		if isNullish(a) || isNullish(b) {
			continue
		}
		if f == fieldBrands && (ddg || get(d.hn, "ddg") == true) && jsEq(withoutDdg(a), withoutDdg(b)) {
			continue
		}
		if !jsEq(a, b) {
			diff = append(diff, f)
		}
	}
	if get(d.hn, fieldWebdriver) == true && d.webdriver != true {
		diff = append(diff, fieldWebdriver)
	}
	return diff
}

func (d *detector) documentAndCDP() {
	intercepted := get(d.host, "doc") == true
	d.soft("document_intercepted", intercepted, ifStr(intercepted, "the page was served by an automation tool", "ok"))
	trap := get(get(d.s, "cdp"), "trap") == true
	d.soft("cdp_console_trap", trap, ifStr(trap, "a DevTools client formatted logged errors", "not attached"))
	shadow := get(get(d.s, "cdp"), "shadow") == false
	d.soft("attach_shadow_patched", shadow, ifStr(shadow, "attachShadow is not native", "native"))
}

func (d *detector) softwareRenderer() {
	fallback := !d.mobile && get(get(d.s, "gpu"), "f") == true
	soft := fallback || (!d.mobile && reSoftGL.MatchString(asciiLower(d.gl)))
	if d.gl == "" && !fallback {
		d.soft("software_renderer", soft, "not measured")
		return
	}
	d.soft("software_renderer", soft, ifStr(soft, ifStr(fallback, "WebGPU gave a fallback adapter", sliceU16(d.gl, 80)), "hardware"))
}

func (d *detector) canvasNoise() {
	cv := get(d.s, "cv")
	cvArr := isArr(cv)
	pageNoisy := cvArr && eqNum(idx(cv, 0), 0) && isNum(idx(cv, 1)) && idx(cv, 1).(float64) > 64
	offscreenNoisy := eqNum(get(d.wn, "cn"), 0) || eqNum(get(d.mn, "cn"), 0)
	noisy := pageNoisy || offscreenNoisy
	measured := cvArr || eqNum(get(d.wn, "cn"), 1) || eqNum(get(d.mn, "cn"), 1) || offscreenNoisy
	switch {
	case !measured:
		d.soft("canvas_noise", noisy, "not measured")
	case !noisy:
		d.soft("canvas_noise", noisy, "stable")
	default:
		d.soft("canvas_noise", noisy, ifStr(pageNoisy, "two identical drawings read back differently", "two identical offscreen drawings read back differently"))
	}
}

func (d *detector) archMismatch() {
	arch := ""
	if ar, ok := get(plainOrNil(get(d.s, "hev")), "ar").(string); ok {
		arch = strings.ToLower(ar)
	}
	nan := ""
	if eqNum(get(d.s, "na"), 255) {
		nan = archX86
	} else if eqNum(get(d.s, "na"), 127) {
		nan = archARM
	}
	desktopMode := arch == archX86 && nan == archARM && reArmPlat.MatchString(strOrEmpty(get(d.mn, fieldPlatform)))
	lie := nan != "" && (arch == archX86 || arch == archARM) && arch != nan && !desktopMode
	if nan == "" || arch == "" {
		d.add("arch_mismatch", !lie, "not measured")
		return
	}
	d.add("arch_mismatch", !lie, ifStr(lie, "client hints say "+arch+", the CPU behaves like "+nan, ifStr(desktopMode, "Android in desktop mode", "consistent")))
}

func (d *detector) injectedGlobals() {
	if !isArr(get(d.s, "ig")) {
		d.soft("injected_globals", false, "not measured")
		return
	}
	ig := sliceStrs(strList(get(d.s, "ig")), 12)
	d.soft("injected_globals", len(ig) > 0, ifStr(len(ig) > 0, "added to every frame: "+joinSlices(ig, maxTamperKeys, maxTamperKeyLen), "none"))
}

func (d *detector) devtoolsGlobals() {
	var forged, rest []string
	for _, k := range strList(get(d.s, "sd")) {
		if k == "isTrusted" || k == "objectToInspect" {
			forged = append(forged, k)
		} else {
			rest = append(rest, k)
		}
	}
	d.add("devtools_globals", len(forged) == 0, ifStr(len(forged) > 0, "found: "+strings.Join(forged, ", "), "ok"))
	patched := sliceStrs(rest, maxTamperKeys)
	d.soft("stealth_descriptors", len(patched) > 0, ifStr(len(patched) > 0, "redefined: "+strings.Join(patched, ", "), "ok"))
}

func (d *detector) navigatorOrder() {
	blink := d.chromium || eqNum(get(d.s, "evalLen"), 33)
	var no []string
	if blink {
		no = strList(get(d.s, "no"))
	}
	d.soft("navigator_order", len(no) > 0,
		ifStr(blink, ifStr(len(no) > 0, "re-added after the fact: "+strings.Join(sliceStrs(no, maxTamperKeys), ", "), "ok"), "not a chromium engine"))
}

// glRenderer is glsh.r when it is a string, else the main-frame renderer.
func (d *detector) glRenderer() string {
	if r, ok := get(get(d.s, "glsh"), "r").(string); ok {
		return r
	}
	return d.gl
}

func (d *detector) shaderMismatch() {
	renderer := d.glRenderer()
	claimsMetal := reMetal.MatchString(asciiLower(renderer))
	translated := ""
	if t, ok := get(get(d.s, "glsh"), "t").(string); ok && (t == "hlsl" || t == "metal" || t == "glsl") {
		translated = t
	}
	lie := !d.gecko && renderer != "" && translated != "" && claimsMetal != (translated == "metal")
	var detail string
	switch {
	case d.gecko:
		detail = "gecko sanitizes the renderer string"
	case renderer == "" || translated == "":
		detail = "not measured"
	case !lie:
		detail = "consistent"
	case claimsMetal:
		detail = "renderer claims Metal, shaders compile to " + translated
	default:
		detail = "renderer hides Metal, shaders compile to metal"
	}
	d.soft("shader_mismatch", lie, detail)
}

func (d *detector) webgpuMismatch() {
	gpu := plainOrNil(get(d.s, "gpu"))
	fam := ""
	if gpu != nil && !truthy(get(gpu, "n")) {
		fam = gpuFamily(get(gpu, "v"))
	}
	glFam := gpuFamily(d.glRenderer())
	if fam == "" || glFam == "" {
		d.soft("webgpu_mismatch", false, "not measured")
		return
	}
	lie := fam != glFam && !d.mobile
	d.soft("webgpu_mismatch", lie, ifStr(lie, "WebGL says "+glFam+", WebGPU says "+fam, "consistent"))
}

func (d *detector) voicesMissing() {
	vc := get(d.s, "voices")
	branded := reGoogleChr.MatchString(d.brands) && !d.mobile
	missing := branded && isNum(idx(vc, 0)) && idx(vc, 0).(float64) > 0 && eqNum(idx(vc, 1), 0)
	switch {
	case !branded:
		d.soft("voices_missing", missing, "not Google Chrome")
	case !isArr(vc):
		d.soft("voices_missing", missing, "not measured")
	default:
		d.soft("voices_missing", missing, ifStr(missing, "Google Chrome without its Google voices", "ok"))
	}
}

func (d *detector) osFonts() {
	fw, _ := get(d.s, "fontWidths").([]any)
	fm := get(d.s, "fm")
	has := func(i int) bool {
		v := idx(fw, i)
		return isNum(v) && isNum(fm) && math.Abs(v.(float64)-fm.(float64)) > 0.5
	}
	if !isNum(fm) || len(fw) < 13 {
		d.soft("os_fonts_mismatch", false, "not measured")
		return
	}
	win := d.claimsWindows && !d.mobile && !has(6)
	mac := strings.Contains(d.ua, "Macintosh") && !has(8)
	switch {
	case win:
		d.soft("os_fonts_mismatch", true, "claims Windows without Segoe UI")
	case mac:
		d.soft("os_fonts_mismatch", true, "claims macOS without Helvetica Neue")
	default:
		d.soft("os_fonts_mismatch", false, "consistent")
	}
}

func (d *detector) htmlAttr() {
	var attrs []string
	for _, k := range strList(get(d.host, "ha")) {
		if reAutoAttr.MatchString(asciiLower(k)) {
			attrs = append(attrs, k)
		}
	}
	d.soft("html_automation_attr", len(attrs) > 0, ifStr(len(attrs) > 0, "on <html>: "+strings.Join(sliceStrs(attrs, maxTamperKeys), ", "), "ok"))
}

func (d *detector) osPlatform() {
	nl := -1
	if eqNum(get(d.s, "nl"), 1) {
		nl = 1
	} else if eqNum(get(d.s, "nl"), 0) {
		nl = 0
	}
	urlq, urlMeasured := get(d.s, "urlq").(string)
	endings := nl != -1 && ((d.claimsWindows && nl == 0) || (d.claimsUnix && !d.claimsWindows && nl == 1))
	drive := d.chromium && !d.gecko && d.claimsUnix && !d.claimsWindows && urlMeasured && strings.HasPrefix(urlq, "file:")
	lie := !d.mobile && (endings || drive)
	switch {
	case nl == -1 && !urlMeasured:
		d.soft("os_platform_mismatch", lie, "not measured")
	case lie:
		d.soft("os_platform_mismatch", lie, ifStr(drive, "drive-letter URLs resolve like Windows", "text line endings are "+ifStr(nl == 1, "Windows", "Linux or macOS")+" style"))
	default:
		d.soft("os_platform_mismatch", lie, "consistent")
	}
}

func (d *detector) chromeBuild() {
	mnBrands, _ := get(d.mn, fieldBrands).(string)
	claims := !d.mobile && reGoogleChrC.MatchString(d.brands+" "+mnBrands)
	mc := get(d.s, "mc")
	eme := get(d.s, "eme")
	noH264 := eqNum(idx(mc, 0), 0)
	noWidevine := eqNum(eme, 0)
	lie := claims && (noH264 || noWidevine)
	switch {
	case !claims:
		d.soft("chrome_build_mismatch", lie, "not Google Chrome")
	case !isArr(mc) && !eqNum(eme, 0) && !eqNum(eme, 1):
		d.soft("chrome_build_mismatch", lie, "not measured")
	case lie:
		var parts []string
		if noH264 {
			parts = append(parts, ifStr(eqNum(idx(mc, 1), 1), "no H.264, though canPlayType claims it", "no H.264"))
		}
		if noWidevine {
			parts = append(parts, "no Widevine")
		}
		d.soft("chrome_build_mismatch", lie, strings.Join(parts, ", "))
	default:
		d.soft("chrome_build_mismatch", lie, "ok")
	}
}

func (d *detector) screenOverride() {
	sm := get(d.s, "sm")
	lie := !d.mobile && eqNum(sm, 0) && get(d.mn, "brave") != true && get(d.mn, "ddg") != true
	if !eqNum(sm, 0) && !eqNum(sm, 1) {
		d.soft("screen_override", lie, "not measured")
		return
	}
	d.soft("screen_override", lie, ifStr(lie, "CSS device size disagrees with screen.width and screen.height", "consistent"))
}

func (d *detector) keyboard() {
	kb, ok := get(d.s, "kbd").([]any)
	for _, k := range kb {
		ok = ok && isStr(k)
	}
	if !ok {
		d.soft("keyboard_language_mismatch", false, "not measured")
		return
	}
	lang0, _, _ := strings.Cut(strOrEmpty(get(d.mn, "languages")), ",")
	lang0 = strings.ToLower(trimJS(lang0))
	layout := ""
	if reAzerty.MatchString(lang0) {
		layout = "AZERTY"
	} else if reQwertz.MatchString(lang0) {
		layout = "QWERTZ"
	}
	qwerty := jsEq(idx(kb, 0), "q") && jsEq(idx(kb, 1), "z")
	lie := !d.mobile && d.chromium && layout != "" && qwerty
	d.soft("keyboard_language_mismatch", lie, ifStr(lie, "languages start with "+lang0+", which expects "+layout+", but the keyboard is QWERTY", "consistent"))
}

// numList returns the elements of x when it is an array of finite numbers
// with at least min (exactly min when exact) entries.
func numList(x any, n int, exact bool) []float64 {
	a, ok := x.([]any)
	if !ok || len(a) < n || (exact && len(a) != n) {
		return nil
	}
	out := make([]float64, 0, len(a))
	for _, e := range a {
		if !isNum(e) {
			return nil
		}
		out = append(out, e.(float64))
	}
	return out
}

func (d *detector) eventCounts() {
	ec := numList(get(d.host, "ec"), 3, true)
	bn := numList(get(d.s, "bhn"), 7, false)
	if ec == nil || bn == nil {
		d.soft("event_counts_mismatch", false, "not measured")
		return
	}
	act := get(d.s, "bha")
	below := func(i int) bool { return ec[i] < 1 }
	k := get(act, "k")
	actLie := eqNum(get(act, "tr"), 1) &&
		((eqNum(k, 0) && (below(0) || below(1))) || (eqNum(k, 2) && below(1)) || (eqNum(k, 1) && below(2)))
	lie := ec[0] < bn[6] || ec[2] < bn[5] || actLie
	d.soft("event_counts_mismatch", lie, ifStr(lie,
		"the trace reports more trusted input than the browser counted ("+jsNumToString(ec[0])+"/"+jsNumToString(ec[1])+"/"+jsNumToString(ec[2])+" counted)", "consistent"))
}

func (d *detector) appChecks() {
	mct := get(d.s, "mct") == true
	d.soft("webmcp_testing", mct, ifStr(mct, "navigator.modelContextTesting is exposed", "absent"))
	app, _ := get(d.host, "app").(string)
	if app != "tauri" && app != "electron" {
		app = ""
	}
	d.soft("desktop_app", app != "", ifStr(app != "", ifStr(app == "tauri", "Tauri", "Electron")+" app", "browser"))
}

// signals reads the Cap signal result: entry(name) is sg[name] when a plain
// object, sgv(name) its value when s === 0.
type signals struct{ sg map[string]any }

func (g signals) entry(name string) map[string]any {
	e, _ := g.sg[name].(map[string]any)
	return e
}

func (g signals) value(name string) any {
	if e := g.entry(name); e != nil && eqNum(get(e, "s"), 0) {
		return get(e, "v")
	}
	return undef
}

func (d *detector) signals() (signals, bool) {
	sg, ok := get(d.s, "sg").(map[string]any)
	return signals{sg}, ok
}

func (g signals) automation() []string { return strList(g.value("automationMarkers")) }

// bot lists the bot indicators of the signals result.
func (g signals) bot() []string {
	var bot []string
	if g.value("nodeProcess") == true {
		bot = append(bot, "node_process")
	}
	if g.value("frameWebdriver") == true {
		bot = append(bot, "frame_webdriver")
	}
	if a, ok := g.value("mathRandom").([]any); ok && len(a) > 1 && sameValueZeroAll(a) {
		bot = append(bot, "math_random")
	}
	for _, k := range g.automation() {
		if contains(signalAutomation, k) {
			bot = append(bot, "automation:"+k)
		}
	}
	return bot
}

// absent lists the required signals that are missing or failed.
func (g signals) absent() []string {
	var absent []string
	for _, name := range signalRequired {
		e := g.entry(name)
		if e == nil {
			absent = append(absent, name)
			continue
		}
		_, failed := e["e"]
		s := get(e, "s")
		alwaysOK := name == "mathRandom" || name == "automationMarkers"
		if failed || !eqNum(s, 0) && (alwaysOK || !eqNum(s, -1)) {
			absent = append(absent, name)
		}
	}
	return absent
}

func (d *detector) signalsBot() {
	g, ok := d.signals()
	if !ok {
		d.add("signals_bot", false, "no signal result")
		return
	}
	bot, absent := g.bot(), g.absent()
	parts := bot
	if len(absent) > 0 {
		parts = append(parts, "missing: "+strings.Join(absent, ", "))
	}
	d.add("signals_bot", len(bot) == 0 && len(absent) == 0, ifStr(len(parts) > 0, strings.Join(parts, ", "), "ok"))
}

func (d *detector) signalsHints() {
	g, ok := d.signals()
	var hints []string
	if g.value("strippedBrowser") == true {
		hints = append(hints, "stripped_browser")
	}
	for _, k := range g.automation() {
		if !contains(signalAutomation, k) {
			hints = append(hints, "automation:"+k)
		}
	}
	for _, k := range strList(g.value("attackGlobals")) {
		if contains(signalBadGlobals, k) {
			hints = append(hints, "global:"+k)
		}
	}
	switch {
	case !ok:
		d.soft("signals_bot_hints", len(hints) > 0, "not measured")
	default:
		d.soft("signals_bot_hints", len(hints) > 0, ifStr(len(hints) > 0, strings.Join(sliceStrs(hints, maxTamperKeys), ", "), "ok"))
	}
}

func (d *detector) signalsTamper() {
	g, ok := d.signals()
	var t []string
	flag := func(cond bool, name string) {
		if cond {
			t = append(t, name)
		}
	}
	su, isSU := g.value("userAgent").(string)
	names, isNames := g.value("navigatorMethodNames").([]any)
	flag(g.value("languagesWritable") == true, "languages_writable")
	flag(g.value("getterToStringTrap") == true, "getter_to_string")
	flag(isSU && d.ua != "" && su != d.ua, "user_agent")
	flag(isNames && len(names) > 0, "method_names")
	flag(g.value("pluginPrototypes") == false, "plugin_prototypes")
	flag(g.value("mimeTypePrototypes") == false, "mime_type_prototypes")
	for _, name := range signalIntegrity {
		_, threw := g.entry(name)["e"]
		flag(threw, name+"_threw")
	}
	if !ok {
		d.soft("signals_tamper", len(t) > 0, "not measured")
		return
	}
	d.soft("signals_tamper", len(t) > 0, ifStr(len(t) > 0, strings.Join(sliceStrs(t, maxTamperKeys), ", "), "ok"))
}

// sameValueZeroAll reports whether new Set(a).size === 1 (SameValueZero).
// Arrays and objects are distinct identities and never collapse.
func sameValueZeroAll(a []any) bool {
	for _, x := range a {
		switch x.(type) {
		case []any, map[string]any:
			return false
		}
	}
	for _, x := range a[1:] {
		if !jsEq(a[0], x) {
			return false
		}
	}
	return true
}
