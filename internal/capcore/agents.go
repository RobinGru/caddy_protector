package capcore

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Port of capjs-core 0.1.25 agents.js without verifyWebBotAuth (it needs
// outbound fetches): agentFromCodes, agentFromHeaders, agentFromTrace,
// parseSignatureAgent and summarizeAgent. Request headers arrive as Hints
// (evaluate_behavior.go); header values are byte strings as Node reads them
// (Latin-1), so every length and index is in bytes.
//
// Regexps: Go's `\b` and `\d` are ASCII like JS's. JS `/i` (only
// meta-externalfetcher and parseSignatureAgent) folds ASCII only, whereas Go's
// (?i) also folds U+017F and U+212A; so those patterns are lowercase and run on
// an ASCII-lowercased copy of the input (lowerASCII, byte for byte, so indices
// stay valid).
//
// hostOf (JS: new URL(url).host.toLowerCase()) is a documented subset of the
// WHATWG URL parser, see hostOf.

const (
	confLow    = "low"
	confMedium = "medium"
	confHigh   = "high"

	agentCIC    = "claude-in-chrome"
	agentManus  = "manus"
	agentRtrvr  = "rtrvr"
	agentMonica = "monica"
	agentSider  = "sider"
	agentKernel = "kernel"
)

type agentArtifact struct{ agent, confidence string }

// agentArtifacts is AGENT_ARTIFACTS (agent name and confidence per code; the
// detail text is not used by any consumer).
var agentArtifacts = map[string]agentArtifact{
	"cic_active":       {agentCIC, confHigh},
	"cic_shared":       {agentCIC, confMedium},
	"browser_use":      {"browser-use", confHigh},
	"cic_legacy":       {agentCIC, confMedium},
	"codex":            {"codex", confMedium},
	"chrome_mcp":       {"chrome-mcp", confMedium},
	"zcode":            {"zcode", confMedium},
	"browserflow":      {"browserflow", confMedium},
	"thunderbit":       {"thunderbit", confMedium},
	"fellou":           {"fellou", confMedium},
	"stagehand":        {"stagehand", confHigh},
	"twocaptcha":       {"2captcha-solver", confMedium},
	"comet":            {"perplexity-comet", confMedium},
	"genspark":         {"genspark", confMedium},
	"sigma":            {"sigma", confMedium},
	"manus":            {agentManus, confMedium},
	"antigravity":      {"google-antigravity", confMedium},
	"cursor":           {"cursor", confMedium},
	"skyvern":          {"skyvern", confMedium},
	"rtrvr":            {agentRtrvr, confHigh},
	"rtrvr_installed":  {agentRtrvr, confLow},
	"harpa_installed":  {"harpa", confLow},
	"monica":           {agentMonica, confHigh},
	"monica_installed": {agentMonica, confLow},
	"sider":            {agentSider, confHigh},
	"sider_installed":  {agentSider, confLow},
	"maxai_installed":  {"maxai", confLow},
	"nova_act":         {"nova-act", confHigh},
	"agentql":          {"agentql", confHigh},
	"hyperagent":       {"hyperagent", confHigh},
	"agent_browser":    {"agent-browser", confHigh},
	"do_browser":       {"do-browser", confHigh},
	"nanobrowser":      {"nanobrowser", confHigh},
	"dassi":            {"dassi", confMedium},
	"kimi":             {"kimi", confHigh},
	"magnitude":        {"magnitude", confMedium},
	"lavague":          {"lavague", confMedium},
	agentKernel:        {agentKernel, confMedium}, // code and agent name coincide
}

// confidence ranks (RANK).
var agentRank = map[string]int{confLow: 1, confMedium: 2, confHigh: 3}

// agentEvidence is one found-entry. Agent is "" for JS null; SignatureAgent is
// only set by agentFromHeaders.
type agentEvidence struct {
	Agent          string
	Confidence     string
	Evidence       string
	SignatureAgent string
}

// Agent is the summarizeAgent() result: the AI-agent verdict of a redeem.
// Name is "" for JS null.
type Agent struct {
	Detected   bool     `json:"detected"`
	Name       string   `json:"name"`
	Confidence string   `json:"confidence"`
	Verified   bool     `json:"verified"`
	Evidence   []string `json:"evidence"`
}

// agentVerification is the verifyWebBotAuth result summarizeAgent accepts.
// Nothing produces one (not ported); kept for upstream fidelity.
type agentVerification struct {
	Verified bool
	Agent    string
	Origin   string
}

// agentFromCodes maps bound agent codes (data.ag) to evidence. Unknown codes
// are ignored.
func agentFromCodes(codes []string) []agentEvidence {
	var found []agentEvidence
	for _, code := range codes {
		if a, ok := agentArtifacts[code]; ok {
			found = append(found, agentEvidence{Agent: a.agent, Confidence: a.confidence, Evidence: "artifact:" + code})
		}
	}
	return found
}

type uaToken struct {
	re         *regexp.Regexp
	agent      string
	confidence string
	lower      bool // /i: match against the ASCII-lowercased UA
}

var uaTokens = []uaToken{
	{regexp.MustCompile(`\bClaude-Agent/\d`), "claude-agent", confHigh, false},
	{regexp.MustCompile(`\bGoogle-Agent\b`), "google-agent", confHigh, false},
	{regexp.MustCompile(`\bManus-User/\d`), agentManus, confHigh, false},
	{regexp.MustCompile(`\bChatGPT-User/\d`), "chatgpt-user", confHigh, false},
	{regexp.MustCompile(`\bGrokAgent\b`), "grok-bot", confMedium, false},
	{regexp.MustCompile(`\bAgent-NovaAct/\d`), "nova-act", confHigh, false},
	{regexp.MustCompile(`\bTwinAgent/\d`), "twin", confHigh, false},
	{regexp.MustCompile(`\bCloudflareBrowserRenderingCrawler/\d`), "cloudflare-browser-run", confHigh, false},
	{regexp.MustCompile(`\bClaude-User\b`), "claude-user", confHigh, false},
	{regexp.MustCompile(`\bclaude-code/\d`), "claude-code", confHigh, false},
	{regexp.MustCompile(`\bPerplexity-User/\d`), "perplexity-user", confHigh, false},
	{regexp.MustCompile(`\bMistralAI-User/\d`), "mistral-user", confHigh, false},
	{regexp.MustCompile(`\bmeta-externalfetcher/`), "meta-externalfetcher", confHigh, true},
	{regexp.MustCompile(`\bHarkBot/\d`), "harkbot", confHigh, false},
	{regexp.MustCompile(`\) Claude/\d+\.\d+[\d.]* Chrome/\d`), "claude-desktop", confMedium, false},
}

var signatureAgents = map[string]string{
	"chatgpt.com":           "chatgpt-agent",
	"agent.bot.goog":        "google-agent",
	"api.manus.im":          "manus",
	"cursorusercontent.com": "grok-bot",
	"www.browserbase.com":   "browserbase",
	"www.kernel.sh":         "kernel",
	"search.bot.kernel.sh":  "kernel",
	"hark.com":              "harkbot",
	"www.hyperbrowser.ai":   "hyperbrowser",
	"api.hyperbrowser.ai":   "hyperbrowser",
	"api.anchorbrowser.io":  "anchor-browser",
	"web-bot-auth.cloudflare-browser-rendering-085.workers.dev": "cloudflare-browser-run",
	"api.agi.tech": "agi-agent",
}

var reAWSAgentCore = regexp.MustCompile(`^[a-z0-9-]+\.keydirectory\.signer\.[a-z0-9-]+\.on\.aws$`)

func signatureAgentFor(host string) string {
	if a, ok := signatureAgents[host]; ok {
		return a
	}
	if reAWSAgentCore.MatchString(host) {
		return "aws-agentcore"
	}
	return ""
}

// lowerASCII lowers A-Z byte-wise (invalid UTF-8 and non-ASCII bytes stay).
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// signatureAgentRef is one parsed Signature-Agent entry; HasLabel is false for
// JS null.
type signatureAgentRef struct {
	Label    string
	HasLabel bool
	URL      string
}

var reSignatureAgent = regexp.MustCompile(`(?:([a-z*][a-z0-9_.*-]*)=)?"(https://[^"]+)"`)

// parseSignatureAgent extracts the quoted https URLs (with optional label) of
// a Signature-Agent header value; only the first 2048 bytes are scanned.
func parseSignatureAgent(value string) []signatureAgentRef {
	if value == "" {
		return nil
	}
	if len(value) > 2048 {
		value = value[:2048]
	}
	var out []signatureAgentRef
	for _, m := range reSignatureAgent.FindAllStringSubmatchIndex(lowerASCII(value), -1) {
		ref := signatureAgentRef{URL: value[m[4]:m[5]]}
		if m[2] >= 0 {
			ref.Label, ref.HasLabel = value[m[2]:m[3]], true
		}
		out = append(out, ref)
	}
	return out
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isHexDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if _, ok := hexVal(s[i]); !ok {
			return false
		}
	}
	return true
}

// hostOf is new URL(url).host.toLowerCase() for the subset of the WHATWG URL
// parser that matters here: scheme https, ASCII host names, optional
// userinfo and port. host is "" and ok false where JS throws (empty host,
// forbidden host code point, bad port). supported is false for input outside
// the subset, which behaves like a failure for the caller: non-ASCII host
// (IDNA), percent escapes, "[" IPv6 literals, "xn--" labels and every host
// that ends in a number unless it is a plain dotted quad without leading
// zeros (IPv4 normalisation).
func hostOf(raw string) (host string, ok, supported bool) {
	raw = strings.TrimFunc(raw, func(r rune) bool { return r <= 0x20 })
	raw = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(raw)
	if len(raw) < 6 || lowerASCII(raw[:6]) != "https:" {
		return "", false, false
	}
	rest := strings.TrimLeft(raw[6:], `/\`)
	if i := strings.IndexAny(rest, `/?#\`); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if strings.HasPrefix(rest, "[") {
		return "", false, false
	}
	name, portStr, hasPort := strings.Cut(rest, ":")
	if name == "" {
		return "", false, true
	}
	if valid, known := checkHostName(name); !valid || !known {
		return "", false, known
	}
	var port string
	if hasPort && portStr != "" {
		if !isDigits(portStr) {
			return "", false, true
		}
		p := strings.TrimLeft(portStr, "0")
		if len(p) > 5 {
			return "", false, true
		}
		n, _ := strconv.Atoi("0" + p)
		if n > 65535 {
			return "", false, true
		}
		if n != 443 {
			port = ":" + strconv.Itoa(n)
		}
	}
	return lowerASCII(name) + port, true, true
}

// checkHostName validates a non-empty host name for hostOf.
func checkHostName(name string) (ok, supported bool) {
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c >= 0x80 || c == '%':
			return false, false
		case c <= 0x20 || c == 0x7f || strings.IndexByte("<>[]^|", c) >= 0:
			return false, true // forbidden host code point: URL fails
		}
	}
	lower := lowerASCII(name)
	parts := strings.Split(lower, ".")
	for _, p := range parts {
		if strings.HasPrefix(p, "xn--") {
			return false, false
		}
	}
	if parts[len(parts)-1] == "" && len(parts) > 1 {
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	numeric := isDigits(last) || (len(last) >= 2 && last[0] == '0' && last[1] == 'x' && isHexDigits(last[2:]))
	if !numeric {
		return true, true
	}
	if len(parts) != 4 || strings.HasSuffix(lower, ".") {
		return false, false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if !isDigits(p) || err != nil || n > 255 || (len(p) > 1 && p[0] == '0') {
			return false, false
		}
	}
	return true, true
}

// agentFromHeaders derives evidence from the request header hints.
func agentFromHeaders(h Hints) []agentEvidence {
	var found []agentEvidence
	ua := h.UserAgent
	uaLower := lowerASCII(ua)
	for _, t := range uaTokens {
		s := ua
		if t.lower {
			s = uaLower
		}
		if t.re.MatchString(s) {
			found = append(found, agentEvidence{Agent: t.agent, Confidence: t.confidence, Evidence: "ua:" + t.agent})
		}
	}

	for _, ref := range parseSignatureAgent(h.SignatureAgent) {
		host, ok, _ := hostOf(ref.URL)
		if !ok || host == "" {
			continue
		}
		name := signatureAgentFor(host)
		if name == "" {
			name = "signed:" + host
		}
		found = append(found, agentEvidence{
			Agent: name, Confidence: confMedium, Evidence: "signature_agent:" + host, SignatureAgent: ref.URL,
		})
	}

	if platform := strings.ReplaceAll(h.ChUAPlatform, `"`, ""); platform != "" {
		var uaPlatform string
		switch {
		case strings.Contains(ua, "Windows"):
			uaPlatform = "Windows"
		case strings.Contains(ua, "Mac OS X") || strings.Contains(ua, "Macintosh"):
			uaPlatform = "macOS"
		case strings.Contains(ua, "Android"):
			uaPlatform = "Android"
		case strings.Contains(ua, "Linux") || strings.Contains(ua, "X11"):
			uaPlatform = "Linux"
		}
		if uaPlatform != "" && platform != uaPlatform && (uaPlatform != "Linux" || platform != "Chrome OS") {
			found = append(found, agentEvidence{
				Confidence: confLow, Evidence: "ua_platform_mismatch:" + uaPlatform + "/" + platform,
			})
		}
	}
	return found
}

// agentFromTrace derives evidence from a behavior trace (parsed JS value). An
// invalid trace yields no evidence (upstream only calls it for valid traces).
func agentFromTrace(trace any) []agentEvidence {
	t, reason := parseTrace(trace)
	if reason != "" {
		return nil
	}
	var found []agentEvidence
	add := func(agent, confidence, evidence string) {
		found = append(found, agentEvidence{Agent: agent, Confidence: confidence, Evidence: evidence})
	}
	fine := t.res <= 2
	if a := t.a; a != nil && a.k == actPointer && a.pt == ptMouse {
		if a.u >= 0 {
			if agent, conf, ev, ok := clickEvidence(t, a, fine); ok {
				add(agent, conf, ev)
			}
		}
		if a.pr == 0 && a.u >= 0 && a.u-a.t < 1 && math.Abs(a.cx) <= 0.5 && math.Abs(a.cy) <= 0.5 &&
			!slices.ContainsFunc(t.m, func(p bMove) bool { return p.pt == ptMouse && p.t <= a.t && p.t > a.t-1000 }) {
			add("", confLow, "click:ax_simulated")
		}
	}

	if fine && len(t.k) >= 7 {
		iv := keyIntervals(t.k)
		var held []float64
		for _, k := range t.k {
			if k.dwell >= 0 {
				held = append(held, k.dwell)
			}
		}
		if len(iv) >= 6 && len(held) >= 6 &&
			mid(held) >= 20 && mid(held) <= 32 && mid(iv) >= 42 && mid(iv) <= 62 &&
			quartileSpread(iv) <= 8 && quartileSpread(held) <= 6 {
			add("gemini-in-chrome", confMedium, "typing:chrome_actor")
		}
	}
	if t.n[10] >= 2 {
		add("", confLow, "typing:phantom_shift")
	}
	if fine && len(t.k) >= 7 {
		iv := sortedCopy(keyIntervals(t.k))
		if len(iv) >= 6 && iv[len(iv)>>1] < 25 {
			add("", confMedium, "typing:superhuman")
		}
	}
	if t.n[8] > 0 {
		add("", confLow, "typing:keyless_insert")
	}
	if t.n[9] > 0 {
		add("", confLow, "input:untrusted")
	}
	return found
}

// keyIntervals are the key-down gaps 0 <= d < 2000.
func keyIntervals(keys []bKey) []float64 {
	var iv []float64
	for i := 1; i < len(keys); i++ {
		if d := keys[i].down - keys[i-1].down; d >= 0 && d < 2000 {
			iv = append(iv, d)
		}
	}
	return iv
}

func mid(xs []float64) float64 { return sortedCopy(xs)[len(xs)>>1] }

func quartileSpread(xs []float64) float64 {
	s := sortedCopy(xs)
	return s[int(math.Floor(float64(len(s))*0.75))] - s[int(math.Floor(float64(len(s))*0.25))]
}

// clickEvidence is the first block of agentFromTrace (pointer click of a
// mouse without a preceding path).
func clickEvidence(t *bTrace, a *bAct, fine bool) (agent, confidence, evidence string, ok bool) {
	var before, recent []bMove
	for _, p := range t.m {
		if p.pt == ptMouse && p.t <= a.t {
			before = append(before, p)
			if p.t > a.t-1000 {
				recent = append(recent, p)
			}
		}
	}
	if len(before) == 0 || !fine {
		return "", "", "", false
	}
	last := before[len(before)-1]
	if !(jsHypot(last.x-a.x, last.y-a.y) < 1 && len(recent) <= 2) {
		return "", "", "", false
	}
	gap := a.t - last.t
	dwell := a.u - a.t
	exactCenter := math.Abs(a.cx) < 0.01 && math.Abs(a.cy) < 0.01
	intCoords := isInt(a.x) && isInt(a.y)
	switch {
	case gap < 6 && dwell < 4:
		return "cdp-automation", confMedium, "click:cdp_default", true
	case exactCenter && gap >= 35 && gap <= 90 && dwell >= 65 && dwell <= 130:
		return "browser-use", confMedium, "click:browser_use", true
	case intCoords && dwell >= 9 && dwell <= 30 && gap >= 80 && gap <= 900:
		return agentCIC, confMedium, "click:claude_in_chrome", true
	case intCoords && math.Abs(a.cx) <= 1 && math.Abs(a.cy) <= 1 && gap >= 4 && gap <= 15 && dwell >= 4 && dwell <= 15:
		return "gemini-in-chrome", confMedium, "click:chrome_actor", true
	case exactCenter && a.w >= 16 && a.h >= 16:
		return "", confMedium, "click:exact_center_warp", true
	}
	return "", "", "", false
}

// summarizeAgent condenses the evidence; nil when there is none. An optional
// verified verification replaces the signature_agent evidence like upstream.
func summarizeAgent(found []agentEvidence, verification ...*agentVerification) *Agent {
	verified := false
	if len(verification) > 0 && verification[0] != nil && verification[0].Verified {
		v := verification[0]
		verified = true
		nf := []agentEvidence{{Agent: v.Agent, Confidence: confHigh, Evidence: "web_bot_auth:" + v.Origin}}
		for _, f := range found {
			if !strings.HasPrefix(f.Evidence, "signature_agent:") {
				nf = append(nf, f)
			}
		}
		found = nf
	}
	if len(found) == 0 {
		return nil
	}
	best := 0
	var named *agentEvidence
	evidence := make([]string, len(found))
	for i := range found {
		f := &found[i]
		rank := agentRank[f.Confidence]
		best = max(best, rank)
		evidence[i] = f.Evidence
		if f.Agent != "" && (named == nil || rank > agentRank[named.Confidence]) {
			named = f
		}
	}
	res := &Agent{Verified: verified, Evidence: evidence}
	for _, c := range []string{confLow, confMedium, confHigh} {
		if agentRank[c] == best {
			res.Confidence = c
		}
	}
	if named != nil {
		res.Name = named.Agent
		res.Detected = agentRank[named.Confidence] >= agentRank[confMedium]
	}
	return res
}
