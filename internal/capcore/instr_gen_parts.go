package capcore

import "strings"

// buildProbe is upstream's buildProbe(P, sg): the probe collection code.
func (b *instrBuilder) buildProbe(p, sg string) string {
	t := instrTplBuildProbe
	sf, nat := b.rVar(0), b.rVar(0)
	const nFields = 35
	fields := make([]string, nFields)
	for i := range fields {
		fields[i] = b.fill(t[i], "sf", sf, "nat", nat, "json:PROBE_FONT_STACKS", instrFontStacksJSON)
	}
	b.shuffle(fields)
	nv, gpP, vcP, lcP, nlP, mcP, emP, kbP := b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0)
	collect := t[35][0]
	var sb strings.Builder
	sb.WriteString(b.fill(t[36], "P", p, "sf", sf))
	sb.WriteString(b.fill(t[37], "nat", nat))
	sb.WriteString(strings.Join(fields, ""))
	sb.WriteString(b.fill(t[38], "nv", nv, "collect", collect, "sf", sf, "sg", sg))
	for i, v := range []string{gpP, vcP, lcP, nlP, mcP, emP, kbP} {
		sb.WriteString(b.fill(t[39+i], []string{"gpP", "vcP", "lcP", "nlP", "mcP", "emP", "kbP"}[i], v))
	}
	sb.WriteString(b.fill(t[46], "P", p))
	worker := quoteJS(b.fill(t[48], "collect", collect))
	sb.WriteString(b.fill(t[47], "P", p, "workerScriptJSON", worker))
	sb.WriteString(b.fill(t[49], "P", p, "gpP", gpP, "vcP", vcP, "lcP", lcP, "nlP", nlP, "mcP", mcP, "emP", emP, "kbP", kbP))
	return sb.String()
}

// buildAgentScan is upstream's buildAgentScan(agAll, hF, hSet, h).
func (b *instrBuilder) buildAgentScan(agAll, hF, hSet string) string {
	t := instrTplBuildAgentScan
	add, cdpProbe, c, i, list, el, cs, err := b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0), b.rVar(0)
	winHashes := hashAll(b.seed, instrWindowPropMarkers)
	prefixHashes := hashAll(b.seed, instrWindowPrefixMarkers)
	kv := []string{
		"list", list, "json:frameGlobals", instrFrameGlobalsJSON, "i", i, "c", c, "add", add, "err", err,
		"hSet", hSet, "winHashes", winHashes, "prefixHashes", prefixHashes, "hF", hF, "el", el, "cs", cs,
		"cdpProbe", cdpProbe,
	}
	parts := make([]string, 5)
	for n := range parts {
		parts[n] = b.fill(t[n], kv...)
	}
	return b.fill(t[5], "add", add, "c", c, "agAll", agAll, "cdpProbe", cdpProbe, "CDP_PROBE", instrCdpProbe,
		"parts", strings.Join(b.shuffle(parts), ""))
}

// buildBlockChecks is upstream's buildBlockChecks(b, id, hF, hSet, h): the
// hashed automation checks that make the script post {blocked:true}.
func (b *instrBuilder) buildBlockChecks(flag, id, hF, hSet string) string {
	t := instrTplBuildBlockChecks
	seed := b.seed
	hv := func(s string) string { return itoa(int64(hashWith(seed, s))) }
	base := []string{"b", flag, "hF", hF, "hSet", hSet}
	with := func(i int, kv ...string) string { return b.fill(t[i], append(append([]string{}, base...), kv...)...) }

	checks := make([]string, 0, 17)
	checks = append(checks, with(0))
	a := b.rVar(0)
	checks = append(checks, with(1, "a", a, "json:navOwnHashes", hashAll(seed, instrNavOwnPropMarkers)))
	a = b.rVar(0)
	checks = append(checks, with(2, "a", a, "json:winPrefixHashes", hashAll(seed, instrWindowPrefixMarkers)))
	a = b.rVar(0)
	checks = append(checks, with(3, "a", a, "json:winHashes", hashAll(seed, instrWindowPropMarkers)))
	a = b.rVar(0)
	checks = append(checks, with(4, "a", a, "json:docHashes", hashAll(seed, instrDocPropMarkers)))
	a = b.rVar(0)
	checks = append(checks, with(5, "a", a, "json:attrSubHashes", hashAll(seed, instrAttrSubstringMarkers)))
	a = b.rVar(0)
	st := b.rVar(0)
	checks = append(checks, with(6, "a", a, "st", st, "json:stackSubHashes", hashAll(seed, instrStackSubstringMarkers)))
	checks = append(checks, with(7))
	a = b.rVar(0)
	checks = append(checks, with(8, "a", a, "json:uaTokHashes", hashAll(seed, instrUaTokenMarkers)))
	checks = append(checks, with(9, "webglVendorHash", hv(instrWebglVendorMarker), "webglRendererHash", hv(instrWebglRendererMarker)))
	checks = append(checks, with(10), with(11), with(12))
	checks = append(checks, with(13, "sequentumHash", hv(instrSequentumMarker)))
	ok, i := b.rVar(0), b.rVar(0)
	checks = append(checks, with(14, "ok", ok, "i", i))
	ua, ps := b.rVar(0), b.rVar(0)
	checks = append(checks, with(15, "ua", ua, "ps", ps, "productSubGeckoHash", hv(instrProductsubGecko)))
	k := b.rVar(0)
	checks = append(checks, with(16, "k", k))

	b.shuffle(checks)
	return b.fill(t[17], "b", flag, "checks", strings.Join(checks, ""), "json:id", quoteJS(id))
}
