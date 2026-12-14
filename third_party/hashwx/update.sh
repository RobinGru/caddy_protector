#!/usr/bin/env bash
# Download hashwx.wasm from a given Cap upstream ref and print its checksum.
# Usage: update.sh <git-ref-or-tag> [expected-sha256]
# Nothing downloaded is executed. The file is written to ./hashwx.wasm.new;
# review it and move it over hashwx.wasm manually, then update the pin.
set -euo pipefail
ref="${1:?usage: update.sh <git-ref> [expected-sha256]}"
expected="${2:-}"
dir="$(cd "$(dirname "$0")" && pwd)"
out="$dir/hashwx.wasm.new"
curl -fsSL "https://raw.githubusercontent.com/tiagozip/cap/${ref}/core/vendor/hashwx.wasm" -o "$out"
sum="$(sha256sum "$out" | cut -d' ' -f1)"
echo "size:   $(wc -c < "$out") bytes"
echo "sha256: $sum"
if [ -n "$expected" ] && [ "$expected" != "$sum" ]; then
	echo "checksum mismatch (expected $expected)" >&2
	rm -f "$out"
	exit 1
fi
echo "written to $out"
