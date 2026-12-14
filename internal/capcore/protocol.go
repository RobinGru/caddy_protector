package capcore

import (
	"context"
	"encoding/json"
	"io"
	"time"
)

// protocol is one challenge protocol of Cap format 2. A Server holds one
// instance per enabled protocol; the core flow (token, ev, replay) is
// protocol-agnostic. Adding a protocol means adding a file with an
// implementation and registering it in newProtocols. A protocol also
// implements exactly one of the verifier interfaces below.
type protocol interface {
	// Name is the wire name ("hashwx"); it is also the `protocol` field of the
	// expected entry stored in the encrypted `ev` blob.
	Name() string

	// Mint creates the challenge entries of this protocol, in order.
	Mint(env mintEnv) ([]mintedEntry, error)
}

// preConsumeVerifier is implemented by proof-of-work protocols: the solution
// is checked before the replay nonce is consumed, so a wrong solution does
// not burn the challenge.
type preConsumeVerifier interface {
	// Verify checks one solution against the expected entry decrypted from
	// `ev`. A (false, nil) result is an invalid solution, a non-nil error is
	// an internal failure (not the client's fault).
	Verify(ctx context.Context, expected json.RawMessage, sol Solution) (bool, error)
}

// postConsumeVerifier is implemented by protocols that capjs-core verifies
// after the replay nonce was consumed (instrumentation): a rejection burns
// the challenge.
type postConsumeVerifier interface {
	VerifyAfterConsume(expected json.RawMessage, sol Solution, now time.Time) verdict
}

// verdict is the structured outcome of a postConsumeVerifier.
type verdict struct {
	Reason    string   // "" means accepted; else the capjs-core reason string
	RiskFlags []string // detection flags, informative (also set when accepted)
	BlockedBy []string // failed gating detection checks, informative unless Reason is instr_automated_browser
	// Trace and Bound are the bound behavior trace and agent data of an
	// accepted instrumentation result, input of evaluateBehavior.
	Trace map[string]any
	Bound *boundAgent
}

// mintEnv carries the dependencies Mint may use.
type mintEnv struct {
	random io.Reader
	now    time.Time // token iat
	exp    int64     // token exp, Unix milliseconds
}

// mintedEntry is one minted sub-challenge.
type mintedEntry struct {
	// Payload is sent to the client as `challenges[i].payload`.
	Payload any
	// Expected is stored encrypted in `ev.expected[i]` and must contain a
	// `protocol` field equal to Name().
	Expected any
}

// expectedHeader extracts the protocol name from an expected entry.
type expectedHeader struct {
	Protocol string `json:"protocol"`
}

// newProtocols returns the protocols a Server runs, in mint order (hashwx,
// then instrumentation, as capjs-core and Cap Gate).
func newProtocols(cfg Config, h Hasher) []protocol {
	ps := []protocol{
		hashwxProtocol{hasher: h, difficulty: cfg.Difficulty, count: cfg.Count, noncesPerHash: cfg.NoncesPerHash},
	}
	if cfg.Instrumentation {
		ps = append(ps, instrumentationProtocol{block: cfg.BlockAutomatedBrowsers, policy: *newBehaviorPolicy(cfg.Behavior)})
	}
	return ps
}
