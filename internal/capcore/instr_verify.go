package capcore

import (
	"encoding/json"
	"math"
	"regexp"
	"time"
)

// Port of verifyInstrumentationResult() (capjs-core 0.1.25) with the exact
// verdict order. The behavior trace and the bound agent data are returned in
// instrVerdict.Trace/Bound; their analysis lives in evaluate_behavior.go.
//
// API for the protocol layer:
//
//	var meta instrMeta   // json.Unmarshal of the decrypted sealed meta (nil pointer = absent)
//	var out  instrOutput // json.Unmarshal of the solution entry's "instr" object
//	v := verifyInstr(&meta, &out, now)
//
// v.Valid is false with v.Reason set to the upstream reason string
// (missing_meta, missing_output, id_mismatch, invalid_state, invalid_meta,
// failed_challenge, instr_oversized, instr_stale, instr_host_unreachable,
// instr_isolated, instr_widget_outdated, instr_wasm_available,
// instr_automated_interaction, instr_automated_browser, instr_probe_missing,
// behavior_missing). On success RiskFlags is the logging list in upstream
// order; BlockedBy/Checks come from detectAutomation (informative unless
// meta.blockAutomatedBrowsers, in which case a failing detection is rejected).
//
// Known deviations from upstream: strings in the payload arrive via
// encoding/json, which maps lone surrogate escapes to U+FFFD (JS keeps them;
// either way such a `d` is rejected or hashed identically only if it matches,
// so nothing is gained); meta.id is compared as a string (corrupt meta with a
// missing id would match a missing payload id upstream).

const (
	reasonFailed = "failed_challenge"

	clockSlackMS = 5000
	// probeFontStacks is PROBE_FONT_STACKS.length of the probe script.
	probeFontStacks = 17
)

// instrBinding is meta.binding {pv, sl, hs, j}.
type instrBinding struct {
	PV []int64 `json:"pv"`
	SL []int64 `json:"sl"`
	HS []int64 `json:"hs"`
	J  []int64 `json:"j"`
}

// instrMeta is the sealed instrumentation meta (sealedInstrMeta, X:268).
// Absent iat/expires are nil; ExpectedVals is the legacy no-binding path.
type instrMeta struct {
	ID                          string        `json:"id"`
	IAT                         *float64      `json:"iat,omitempty"`
	Vars                        []string      `json:"vars"`
	Binding                     *instrBinding `json:"binding,omitempty"`
	ExpectedVals                []int64       `json:"expectedVals,omitempty"`
	BlockAutomatedBrowsers      bool          `json:"blockAutomatedBrowsers"`
	BlockAutomatedInteractions  bool          `json:"blockAutomatedInteractions"`
	DetectAutomatedInteractions bool          `json:"detectAutomatedInteractions"`
	Behavior                    bool          `json:"behavior"`
	BehaviorEnforced            *bool         `json:"behaviorEnforced,omitempty"`
	NoWasm                      bool          `json:"noWasm,omitempty"`
	Expires                     *float64      `json:"expires,omitempty"`
}

// instrOutput is the client result {i, state, d} (+ legacy vp/p/ts keys). It
// keeps the loosely typed JSON object so that the verdict order of upstream
// (type checks on i, state values, d, extra keys) is reproduced exactly.
// A JSON value that is not an object leaves the output "not plain"
// (missing_output); a JSON null leaves a *instrOutput nil.
type instrOutput struct {
	fields map[string]any
}

// UnmarshalJSON implements json.Unmarshaler.
func (o *instrOutput) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	o.fields, _ = v.(map[string]any)
	return nil
}

// instrVerdict is the structured result of verifyInstr.
type instrVerdict struct {
	Valid     bool
	Reason    string // upstream reason when !Valid
	RiskFlags []string
	BlockedBy []string
	Checks    []detectCheck
	// Trace is the bound behavior trace data.bh (nil when null or when the
	// result carries no bound data) and Bound the agent-relevant bound data
	// (nil without binding), as verifyInstrumentationResult returns
	// {trace, agent} on success.
	Trace map[string]any
	Bound *boundAgent
}

// boundAgent is upstream's `agent` object of verifyInstrumentationResult:
// the bound data evaluateBehavior needs. Browser is "brave", "chrome" or "".
type boundAgent struct {
	All                    []string
	Host, Legacy, Isolated bool
	Browser                string
}

var (
	reBraveBrand  = regexp.MustCompile(`(^|,)Brave/`)
	reChromeBrand = regexp.MustCompile(`(^|,)Google Chrome/`)
)

// newBoundAgent derives the bound agent info from validated bound data.
func newBoundAgent(data map[string]any, fm frameMode) *boundAgent {
	var brands string
	for i, b := range []any{get(get(data["hp"], "nav"), "brands"), get(get(data["p"], "mainNav"), "brands")} {
		if i > 0 {
			brands += ","
		}
		if s, ok := b.(string); ok {
			brands += s
		}
	}
	a := &boundAgent{Host: data["hp"] != nil, Legacy: fm.legacy, Isolated: fm.isolated}
	for _, c := range data["ag"].([]any) {
		a.All = append(a.All, c.(string))
	}
	switch {
	case get(get(data["p"], "mainNav"), "brave") == true || reBraveBrand.MatchString(brands):
		a.Browser = "brave"
	case reChromeBrand.MatchString(brands):
		a.Browser = "chrome"
	}
	return a
}

func reject(reason string) instrVerdict { return instrVerdict{Reason: reason} }

var reAgCode = regexp.MustCompile(`^[a-z_]{1,24}$`)

var dataKeys = map[string]bool{
	"v": true, "el": true, "p": true, "vp": true, "hp": true, "ag": true,
	"ia": true, "bh": true, "ce": true, "lw": true, "is": true, "wa": true,
}

var payloadKeys = map[string]bool{"i": true, "state": true, "d": true, "vp": true, "p": true, "ts": true}

const maxBoundCodes = 32

func canonicalCodes(x any, limit int) bool {
	list, ok := x.([]any)
	if !ok || len(list) > limit {
		return false
	}
	prev := ""
	for i, e := range list {
		c, ok := e.(string)
		if !ok || !reAgCode.MatchString(c) || (i > 0 && prev >= c) {
			return false
		}
		prev = c
	}
	return true
}

func isNumPair(x any) bool {
	a, ok := x.([]any)
	return ok && len(a) == 2 && isNum(a[0]) && isNum(a[1])
}

// optional is optional(x, ok): undefined and null pass.
func optional(x any, ok func(any) bool) bool { return isNullish(x) || ok(x) }

// optionalFieldsValid checks the optional typed fields of d (hp.nav.brands,
// p.mainNav.brands, p.ua, p.webdriver, p.uaData.brands, p.langs).
func optionalFieldsValid(d map[string]any) bool {
	p := d["p"]
	boolean := func(x any) bool { _, ok := x.(bool); return ok }
	allStrings := func(x any) bool {
		a, ok := x.([]any)
		for _, e := range a {
			ok = ok && isStr(e)
		}
		return ok
	}
	langs := func(x any) bool {
		_, secondBool := idx(x, 1).(bool)
		return isArr(x) && isNum(idx(x, 0)) && secondBool
	}
	return optional(get(get(d["hp"], "nav"), "brands"), isStr) &&
		optional(get(get(p, "mainNav"), "brands"), isStr) &&
		optional(get(p, "ua"), isStr) &&
		optional(get(p, "webdriver"), boolean) &&
		optional(get(get(p, "uaData"), "brands"), allStrings) &&
		optional(get(p, "langs"), langs)
}

// iaValid: ia is null or [int 0..255, int 0..255].
func iaValid(ia any) bool {
	if ia == nil {
		return true
	}
	a, ok := ia.([]any)
	if !ok || len(a) != 2 {
		return false
	}
	for _, n := range a {
		if !isInt(n) || n.(float64) < 0 || n.(float64) > 255 {
			return false
		}
	}
	return true
}

func boundDataValid(d map[string]any) bool {
	for k := range d {
		if !dataKeys[k] {
			return false
		}
	}
	if !jsEq(d["v"], 1.0) || !isInt(get(d, "el")) || d["el"].(float64) < 0 || !canonicalCodes(get(d, "ag"), maxBoundCodes) {
		return false
	}
	// null or plain: a missing key (undefined) is rejected.
	for _, k := range []string{"p", "hp", "bh"} {
		if x := get(d, k); x != nil && !isPlain(x) {
			return false
		}
	}
	if x := get(d, "vp"); x != nil && !isNumPair(x) {
		return false
	}
	if ce := get(d, "ce"); ce != undef && !eqNum(ce, 0) && !eqNum(ce, 1) && !eqNum(ce, 2) {
		return false
	}
	if wa := get(d, "wa"); wa != undef && !eqNum(wa, 0) && !eqNum(wa, 1) {
		return false
	}
	for _, k := range []string{"lw", "is"} {
		if x := get(d, k); x != undef && (!eqNum(x, 1) || get(d, "ia") != nil || get(d, "bh") != nil) {
			return false
		}
	}
	return iaValid(get(d, "ia")) && optionalFieldsValid(d)
}

func hasAg(d map[string]any, code string) bool {
	for _, e := range d["ag"].([]any) {
		if e == code {
			return true
		}
	}
	return false
}

// checkShape is the part of the verdict order up to the state/vars checks.
func checkShape(meta *instrMeta, out *instrOutput) (payload, state map[string]any, reason string) {
	if meta == nil {
		return nil, nil, "missing_meta"
	}
	if out == nil || out.fields == nil {
		return nil, nil, "missing_output"
	}
	payload = out.fields
	if !jsEq(payload["i"], meta.ID) {
		return nil, nil, "id_mismatch"
	}
	state, ok := payload["state"].(map[string]any)
	if !ok {
		return nil, nil, "invalid_state"
	}
	if meta.Vars == nil {
		return nil, nil, "invalid_meta"
	}
	for k := range payload {
		if !payloadKeys[k] {
			return nil, nil, reasonFailed
		}
	}
	if len(state) != len(meta.Vars) {
		return nil, nil, reasonFailed
	}
	for _, name := range meta.Vars {
		if x, has := state[name]; !has || !isInt(x) {
			return nil, nil, reasonFailed
		}
	}
	return payload, state, ""
}

// stateMatches is vars.every((v, i) => state[v] === expected[i]).
func stateMatches(vars []string, state map[string]any, expected []int64) bool {
	for i, name := range vars {
		if i >= len(expected) || state[name].(float64) != float64(expected[i]) {
			return false
		}
	}
	return true
}

// verifyLegacy is the path without binding (expectedVals): no bound data.
func verifyLegacy(meta *instrMeta, state map[string]any) instrVerdict {
	if meta.ExpectedVals == nil {
		return reject("invalid_meta")
	}
	switch {
	case !stateMatches(meta.Vars, state, meta.ExpectedVals):
		return reject(reasonFailed)
	case meta.BlockAutomatedBrowsers || meta.NoWasm:
		return reject("instr_probe_missing")
	case meta.Behavior:
		return reject("behavior_missing")
	}
	return instrVerdict{Valid: true, RiskFlags: []string{}}
}

// stale is the instr_stale check on the elapsed time el reported by the client.
func stale(meta *instrMeta, el float64, now time.Time) bool {
	if meta.IAT == nil || math.IsNaN(*meta.IAT) || math.IsInf(*meta.IAT, 0) {
		return false
	}
	ttl := math.Inf(1)
	if meta.Expires != nil {
		ttl = *meta.Expires - *meta.IAT
	}
	return *meta.IAT+el > float64(now.UnixMilli())+clockSlackMS || el > ttl+clockSlackMS
}

// frameMode classifies reduced (legacy/isolated) frames and the reason used
// when the host or the interaction counters are unreachable.
type frameMode struct {
	legacy, isolated, reduced bool
	outdated, unreachable     string
}

func newFrameMode(data map[string]any) frameMode {
	m := frameMode{legacy: eqNum(data["lw"], 1)}
	m.isolated = eqNum(data["is"], 1) && !m.legacy
	m.reduced = m.legacy || m.isolated
	m.outdated = "instr_widget_outdated"
	if m.isolated {
		m.outdated = "instr_isolated"
	}
	m.unreachable = "instr_host_unreachable"
	if m.reduced {
		m.unreachable = m.outdated
	}
	return m
}

// gate applies the rejections before detection and returns the base risk flags.
func gate(meta *instrMeta, data map[string]any, fm frameMode) (reason string, flags []string) {
	if meta.Behavior && data["bh"] == nil {
		if !fm.reduced {
			return "behavior_missing", nil
		}
		if meta.BehaviorEnforced == nil || *meta.BehaviorEnforced {
			return fm.outdated, nil
		}
	}
	if data["hp"] == nil && meta.BlockAutomatedBrowsers {
		return fm.unreachable, nil
	}
	if data["ia"] == nil && ((fm.reduced && meta.BlockAutomatedInteractions) || (!fm.reduced && meta.DetectAutomatedInteractions)) {
		return fm.unreachable, nil
	}
	flags = []string{}
	if data["hp"] == nil {
		flags = append(flags, "host_unreachable")
	}
	if fm.legacy {
		flags = append(flags, "legacy_widget")
	}
	if fm.isolated {
		flags = append(flags, "isolated_frame")
	}
	if ce, ok := data["ce"].(float64); ok && ce > 0 {
		flags = append(flags, "csp_eval_blocked")
	}
	if meta.NoWasm {
		if !eqNum(data["wa"], 0) {
			return "instr_wasm_available", nil
		}
		flags = append(flags, "wasm_fallback")
	}
	return "", flags
}

// interactionFlags are the synthetic-interaction indicators of data.ia.
func interactionFlags(meta *instrMeta, data map[string]any) []string {
	flags := []string{}
	if !meta.DetectAutomatedInteractions || data["ia"] == nil {
		return flags
	}
	ia := data["ia"].([]any)
	if ia[0].(float64) >= 3 {
		flags = append(flags, "interaction_synthetic_clicks")
	}
	if ia[1].(float64) >= 3 {
		flags = append(flags, "interaction_synthetic_keydowns")
	}
	return flags
}

// probeVector builds the vector handed to detectAutomation from the bound data.
func probeVector(data, p map[string]any) map[string]any {
	vector := make(map[string]any, len(p)+6)
	for k, x := range p {
		vector[k] = x
	}
	if truthy(data["vp"]) {
		vector["innerWH"] = data["vp"]
	}
	vector["cdp"] = map[string]any{
		"trap":   hasAg(data, "cdp_trap") || get(data["hp"], "cdp") == true,
		"shadow": !hasAg(data, "shadow_patched"),
	}
	if truthy(data["hp"]) {
		vector["host"] = data["hp"]
	}
	if bh, ok := data["bh"].(map[string]any); ok {
		vector["bhn"] = get(bh, "n")
		vector["bha"] = get(bh, "a")
	}
	return vector
}

func concat(lists ...[]string) []string {
	out := []string{}
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// verifyInstr verifies the instrumentation result against the sealed meta.
// now is the verification time (Date.now()).
func verifyInstr(meta *instrMeta, out *instrOutput, now time.Time) instrVerdict {
	payload, state, reason := checkShape(meta, out)
	if reason != "" {
		return reject(reason)
	}
	if meta.Binding == nil {
		return verifyLegacy(meta, state)
	}
	serialized, ok := payload["d"].(string)
	if !ok {
		return reject(reasonFailed)
	}
	if utf16Len(serialized) > maxBoundData {
		return reject("instr_oversized")
	}
	if !stateMatches(meta.Vars, state, boundValues(meta.Binding, serialized)) {
		return reject(reasonFailed)
	}
	data := parseBound(serialized)
	if data == nil || !boundDataValid(data) {
		return reject(reasonFailed)
	}
	if stale(meta, data["el"].(float64), now) {
		return reject("instr_stale")
	}
	fm := newFrameMode(data)
	reason, riskFlags := gate(meta, data, fm)
	if reason != "" {
		return reject(reason)
	}
	interaction := interactionFlags(meta, data)
	trace, _ := data["bh"].(map[string]any)
	agent := newBoundAgent(data, fm)
	if meta.BlockAutomatedInteractions && len(interaction) > 0 {
		return instrVerdict{Reason: "instr_automated_interaction", BlockedBy: interaction}
	}
	bound := []string{}
	if hasAg(data, "automation") {
		bound = append(bound, "automation_globals")
	}
	p, ok := data["p"].(map[string]any)
	if !ok {
		if meta.BlockAutomatedBrowsers {
			return reject("instr_probe_missing")
		}
		return instrVerdict{Valid: true, RiskFlags: concat([]string{"probe_incomplete"}, interaction, bound, riskFlags), Trace: trace, Bound: agent}
	}
	det := detectAutomation(probeVector(data, p), probeFontStacks)
	if meta.BlockAutomatedBrowsers && !det.Pass {
		return instrVerdict{Reason: "instr_automated_browser", BlockedBy: det.BlockedBy, Checks: det.Checks}
	}
	return instrVerdict{Valid: true, RiskFlags: concat(det.RiskFlags, interaction, bound, riskFlags), BlockedBy: det.BlockedBy, Checks: det.Checks, Trace: trace, Bound: agent}
}
