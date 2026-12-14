# capvectors

Dev tooling for `internal/capcore`: cross-implementation test vectors against the
**original** `capjs-core` (pinned to exactly `0.1.25`). The Go runtime and the Go
tests never execute Node; Node is only needed to regenerate or re-check vectors.

## Regenerate `internal/capcore/testdata/vectors.json`

```sh
cd tools/capvectors
npm ci --ignore-scripts
node gen.mjs
```

`vectors.json` is committed. It contains original-generated challenges with valid
solutions found by the original JS, tampered/edge cases with the verdict of the
original `validateChallenge`, hashwx hash outputs (`hashes`, so a Go test hasher can
answer without WASM), mint parameter vectors, raw JWT and AES-GCM vectors.
`goExpect` marks the few cases where the Go port is deliberately stricter or does
not support the upstream feature (exponent/fraction nonce numbers, sha256-pow,
format 1).

## Check Go-minted tokens with the original capjs-core

```sh
CAPCORE_GO_VECTORS_OUT=$PWD/go-challenges.json \
  go test -count=1 -run TestGoMintedChallengesForNode ../../internal/capcore/
node check-go.mjs go-challenges.json
```

`check-go.mjs` solves every Go-minted challenge with the original implementation and
runs it through the original `validateChallenge` (success, replay, wrong scope,
wrong secret). Do not commit `go-challenges.json`.
