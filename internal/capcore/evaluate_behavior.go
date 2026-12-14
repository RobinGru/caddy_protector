package capcore

import (
	"slices"
	"time"
)

// Port of the behavior step of capjs-core 0.1.25 validateChallengeV2:
// behaviorPolicy() and evaluateBehavior() (index.js). The analysis itself
// lives in behavior.go and agents.go.
//
// Not ported: verifyWebBotAuth (needs outbound fetches), hence allowVerifiedAgents
// is fixed to 0 and agent verification is always null.

// Reasons of the behavior step (capjs-core). All reject the redeem after the
// challenge was consumed.
const (
	ReasonBehaviorAgent         = "behavior_agent"
	ReasonBehaviorAutomated     = "behavior_automated"
	ReasonBehaviorNoInteraction = "behavior_no_interaction"
	ReasonBehaviorMissing       = "behavior_missing"
)

// BehaviorPolicy is the configurable part of the behavior policy. The rest of
// capjs-core's behaviorPolicy is fixed: requireInteraction false (r=0),
// threshold 0.75, strict false (s=0), allowVerifiedAgents false (va=0).
type BehaviorPolicy struct {
	// BlockAgents is capjs-core's blockAgents: 0 none, 1 identified (reject
	// detected agents with high confidence), 2 all (reject every detected agent).
	BlockAgents int
	// BlockAutomatedBehavior rejects redeems whose behavior verdict is
	// "automated" (capjs-core behavior.block).
	BlockAutomatedBehavior bool
}

// defaultBehaviorThreshold is capjs-core's DEFAULT_BEHAVIOR_THRESHOLD.
const defaultBehaviorThreshold = 0.75

// behaviorPolicy is the `bh` object of the token payload (field order of
// behaviorPolicy() in capjs-core: b, s, r, th, ag, va).
type behaviorPolicy struct {
	B  int     `json:"b"`
	S  int     `json:"s"`
	R  int     `json:"r"`
	TH float64 `json:"th"`
	AG int     `json:"ag"`
	VA int     `json:"va"`
}

func newBehaviorPolicy(p BehaviorPolicy) *behaviorPolicy {
	bp := &behaviorPolicy{TH: defaultBehaviorThreshold, AG: p.BlockAgents}
	if p.BlockAutomatedBehavior {
		bp.B = 1
	}
	return bp
}

// enforced is meta.behaviorEnforced: b === 1 || ag > 0.
func (p behaviorPolicy) enforced() bool { return p.B == 1 || p.AG > 0 }

// Hints are the request header values agent detection reads, as Node's
// req.headers would present them: User-Agent (first value), Signature-Agent
// and Sec-CH-UA-Platform (values joined with ", "). Filled by the caller from
// the redeem HTTP request.
type Hints struct {
	UserAgent      string
	SignatureAgent string
	ChUAPlatform   string
}

// Behavior is the behavior verdict of a redeem (upstream `behavior` object
// without the nested agent, see Result.Agent). Signals hold analysis internals
// and must not be logged outside debugging.
type Behavior struct {
	Score   *float64         `json:"score"`   // nil (JS null) for verdict "missing"
	Verdict string           `json:"verdict"` // ok, suspicious, automated, agent, no_interaction, missing
	Flags   []string         `json:"flags"`
	Signals *BehaviorSignals `json:"signals"`
}

// BehaviorReplayStore records behavior trace digests (SHA-256 hex) to detect
// replayed traces. It has the method set of NonceStore, so NewMemoryNonceStore
// serves; keep it separate from the token nonce store so digests cannot fill
// it. TryConsume reports consumed=false, full=false for a digest seen before
// (replay) and full=true when it cannot record (the check fails open and
// adds the flag bh_replay_unchecked).
type BehaviorReplayStore interface {
	TryConsume(key string, ttl time.Duration, now time.Time) (consumed, full bool)
}

// behaviorOutcome is the result of evaluateBehavior: a rejection reason or
// the behavior to report.
type behaviorOutcome struct {
	reason   string // "" = accepted
	behavior *Behavior
	agent    *Agent
	flags    []string // appended to the risk flags on success
}

// confidenceHigh is the top agent confidence level.
const confidenceHigh = "high"

// hostUnreachableReason is the rejection when agent detection needs the
// instrumentation host data and it is missing.
func hostUnreachableReason(b *boundAgent) string {
	switch {
	case b.Isolated:
		return "instr_isolated"
	case b.Legacy:
		return "instr_widget_outdated"
	}
	return "instr_host_unreachable"
}

// analyzeWithReplay is analyzeBehavior plus the replay check of the trace
// digest: a seen digest re-runs the analysis as replayed, a store that cannot
// record fails open with the flag bh_replay_unchecked.
func (s *Server) analyzeWithReplay(tr any, ctx behaviorCtx, exp int64, now time.Time) BehaviorAnalysis {
	pre := analyzeBehavior(tr, ctx)
	if pre.Digest == "" || s.cfg.BehaviorReplay == nil {
		return pre
	}
	ttl := time.Duration(max(60_000, exp-now.UnixMilli())) * time.Millisecond
	consumed, full := s.cfg.BehaviorReplay.TryConsume(pre.Digest, ttl, now)
	switch {
	case full:
		pre.Flags = append(slices.Clone(pre.Flags), "bh_replay_unchecked")
	case !consumed:
		ctx.Replayed = true
		pre = analyzeBehavior(tr, ctx)
	}
	return pre
}

// agentEvidenceFor collects the evidence in upstream order: trace, bound
// codes (without duplicates of the trace evidence), request headers.
func agentEvidenceFor(tr any, bound *boundAgent, hints Hints) []agentEvidence {
	var evidence []agentEvidence
	if tr != nil && validateTrace(tr) == "" {
		evidence = agentFromTrace(tr)
		if bound != nil && bound.Browser == "brave" {
			for i := range evidence {
				if evidence[i].Agent == "gemini-in-chrome" {
					evidence[i].Agent = "brave-leo"
				}
			}
		}
	}
	if bound != nil {
		seen := make(map[string]bool, len(evidence))
		for _, e := range evidence {
			seen[e.Evidence] = true
		}
		for _, e := range agentFromCodes(bound.All) {
			if !seen[e.Evidence] {
				evidence = append(evidence, e)
			}
		}
	}
	return append(evidence, agentFromHeaders(hints)...)
}

// rejection is the behavior reason for the verdict ("" accepts).
func (p behaviorPolicy) rejection(pre BehaviorAnalysis, agent *Agent, bound *boundAgent) string {
	// va is fixed to 0, so a verification never exempts the agent.
	if agent != nil && agent.Detected && (p.AG == 2 || (p.AG == 1 && agent.Confidence == confidenceHigh)) {
		return ReasonBehaviorAgent
	}
	if pre.Verdict == verdictMissing {
		if bound != nil && (bound.Legacy || bound.Isolated) && p.B != 1 {
			return ""
		}
		return ReasonBehaviorMissing
	}
	switch {
	case p.B != 1:
	case pre.Verdict == verdictAutomated:
		return ReasonBehaviorAutomated
	case p.R == 1 && pre.Verdict == "no_interaction":
		return ReasonBehaviorNoInteraction
	}
	return ""
}

// evaluateBehavior mirrors evaluateBehavior() of capjs-core: trace is the
// bound data.bh (nil = null), bound the verified bound data (nil without
// binding), exp the token exp in Unix milliseconds.
func (s *Server) evaluateBehavior(pol behaviorPolicy, trace map[string]any, exp int64, hints Hints, bound *boundAgent, now time.Time) behaviorOutcome {
	if pol.AG > 0 && bound != nil && !bound.Host {
		return behaviorOutcome{reason: hostUnreachableReason(bound)}
	}
	var tr any // a typed-nil map must not become a non-nil interface
	if trace != nil {
		tr = trace
	}
	th := pol.TH
	pre := s.analyzeWithReplay(tr, behaviorCtx{Strict: pol.S == 1, Threshold: &th}, exp, now)
	agent := summarizeAgent(agentEvidenceFor(tr, bound, hints))

	verdict := pre.Verdict
	if agent != nil && agent.Detected && verdict != verdictAutomated {
		verdict = "agent"
	}
	flags := slices.Clone(pre.Flags)
	if pre.Verdict == verdictMissing {
		flags = []string{"bh_missing"}
	}
	if agent != nil && agent.Detected {
		flags = append(flags, "agent:"+agent.Name)
	}
	return behaviorOutcome{
		reason:   pol.rejection(pre, agent, bound),
		behavior: &Behavior{Score: pre.Score, Verdict: verdict, Flags: pre.Flags, Signals: pre.Signals},
		agent:    agent,
		flags:    flags,
	}
}
