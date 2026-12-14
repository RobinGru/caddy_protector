package capcore

import (
	"context"
	"encoding/json"
	"io"
)

// protocol is one challenge protocol of Cap format 2. A Server holds one
// instance per enabled protocol; the core flow (token, ev, replay) is
// protocol-agnostic. Adding a protocol (e.g. "instrumentation") means adding
// a file with an implementation and registering it in newProtocols.
type protocol interface {
	// Name is the wire name ("hashwx"); it is also the `protocol` field of the
	// expected entry stored in the encrypted `ev` blob.
	Name() string

	// Mint creates the challenge entries of this protocol, in order.
	Mint(env mintEnv) ([]mintedEntry, error)

	// Verify checks one solution against the expected entry decrypted from
	// `ev`. A (false, nil) result is an invalid solution, a non-nil error is
	// an internal failure (not the client's fault).
	Verify(ctx context.Context, expected json.RawMessage, sol Solution) (bool, error)
}

// mintEnv carries the dependencies Mint may use.
type mintEnv struct {
	random io.Reader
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

// newProtocols returns the protocols a Server runs, in mint order. Stage 2
// adds "instrumentation" here.
func newProtocols(cfg Config, h Hasher) []protocol {
	return []protocol{
		hashwxProtocol{hasher: h, difficulty: cfg.Difficulty, count: cfg.Count, noncesPerHash: cfg.NoncesPerHash},
	}
}
