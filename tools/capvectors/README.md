# capvectors

Dev tooling for `internal/capcore`: cross-implementation test vectors against the
**original** `capjs-core` (pinned to exactly `0.1.25`). The Go runtime and the Go
tests never execute Node; Node is only needed to regenerate or re-check vectors.

## Regenerate `internal/capcore/testdata/vectors.json`

```sh
npm ci --ignore-scripts      # repository root (npm workspaces)
cd tools/capvectors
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

## Instrumentation

Dev dependencies: `playwright-core` (pinned, browsers are taken from
`~/.cache/ms-playwright`, nothing is downloaded) and `acorn` (reads the upstream
source). All scripts need `npm ci --ignore-scripts` at the repository root first.
`capjs.mjs` locates the pinned `capjs-core` for all scripts.

```sh
node gen-templates.mjs      # -> internal/capcore/instr_templates.go, instr_signals.js.txt (needs gofmt in PATH)
node gen-instr-diff.mjs     # -> internal/capcore/testdata/instr-gen-golden.json
node gen-instr-browser.mjs  # -> internal/capcore/testdata/instr-browser-fixtures.json (Chromium + Firefox)
```

- `gen-templates.mjs` evaluates the constants and cooked template literals of
  capjs-core's `instrumentation.js`/`signals.js` into Go. Re-run it only for a
  new capjs-core version; `--list` prints the template index `instr_gen.go`
  refers to.
- `gen-instr-diff.mjs` runs the original `generateInstrumentation` (level 2)
  with `Math.random`, `crypto.randomBytes`/`randomInt` and `Date.now` replaced by
  a seeded stream (SplitMix64, same code as `streamRand` in
  `instr_gen_test.go`). `TestGenerateInstrMatchesOriginal` feeds the stream to
  the Go generator and requires the same inflated script, binding and number of
  random draws.
- `gen-instr-browser.mjs` solves original-minted challenges in real browsers
  (`browser.mjs` copies the widget's iframe handshake) and records the original
  verdict; `TestInstrBrowserFixtures` redeems them with Go. The fixtures are
  not deterministic, regenerate only on purpose.

Recorders (browser output is not deterministic, regenerate only on purpose; they
fail if no browser could be launched):

```sh
npx playwright install chromium firefox
node record-instr.mjs out.json     # real instrumentation results, consumed by gen-detect.mjs / gen-verify.mjs via --record
node record-behavior.mjs out.json  # real behavior traces, consumed by gen-behavior.mjs via --real
```

Go-minted challenges, real browsers, original `validateChallenge`:

```sh
CAPCORE_GO_INSTR_OUT=$PWD/go-instr.json \
  go test -count=1 -run TestGoMintedInstrumentationForNode ../../internal/capcore/
node check-go-instr.mjs go-instr.json
```

Playwright's headless browsers announce themselves, so with
`blockAutomatedBrowsers` on the script answers `{blocked:true}`; the check
expects exactly that path. Do not commit `go-instr.json`.

## Behavior and agent detection

- `gen-instr-diff.mjs` also covers `behavior: true` (12 seeds x block x behavior,
  full text for three cases); `TestGenerateInstrMatchesOriginal` requires the
  same script, binding and random draws.
- `scenarios.mjs` lists the scripted inputs (`browser.mjs`: idle, moves, human,
  direct, key), request header sets (incl. high/medium agent UAs) and policies.
  `gen-instr-browser.mjs` mints with `behavior: {requireInteraction: false,
  ...}`, drives Chromium and Firefox, calls the original `validateChallenge`
  with `request.headers` and a replay check, and stores verdict, behavior and
  agent in `instr-browser-fixtures.json`; `TestInstrBrowserFixtures` compares.
- Reverse direction (Go-minted, original verdict compared with Go):

```sh
CAPCORE_GO_INSTR_OUT=$PWD/go-instr.json go test -count=1 -run TestGoMintedInstrumentationForNode ../../internal/capcore/
node check-go-instr.mjs go-instr.json --out solved.json
CAPCORE_GO_INSTR_SOLVED=$PWD/solved.json go test -count=1 -run TestGoRedeemsBrowserSolvedForNode ../../internal/capcore/
```
