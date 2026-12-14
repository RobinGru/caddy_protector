// Generates vectors.json with the ORIGINAL capjs-core 0.1.25 HashWX
// implementation (JS + wasm), used as the reference for the Go tests.
//
// Rerun (from any scratch directory; nothing is installed into the repo):
//   mkdir gen && cd gen && npm init -y
//   npm install --ignore-scripts --save-exact capjs-core@0.1.25
//   node /path/to/internal/hashwx/testdata/gen_vectors.mjs \
//        "$PWD/node_modules/capjs-core" /path/to/internal/hashwx/testdata/vectors.json
import { writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

const [pkgDir, outFile] = process.argv.slice(2);
if (!pkgDir || !outFile) {
  console.error("usage: gen_vectors.mjs <capjs-core dir> <output file>");
  process.exit(2);
}
const { hashwxReady, hashwxHash, hashwxSeed } = await import(
  pathToFileURL(`${pkgDir}/src/hashwx.js`).href
);
const state = await hashwxReady();

const seedHex = (s) => createHash("sha256").update(s).digest();
const seeds = [
  new Uint8Array(32),
  new Uint8Array(32).fill(0xff),
  Uint8Array.from({ length: 32 }, (_, i) => i),
  ...["a", "b", "caddy", "protector"].map(seedHex),
  hashwxSeed(new Uint8Array(32).fill(7), 0),
  hashwxSeed(new Uint8Array(32).fill(7), 1),
];
const U64 = (1n << 64n) - 1n;
const nonces = [0n, 1n, 2n, 65535n, 65536n, 1n << 32n, (1n << 63n) - 1n, 1n << 63n, U64 - 1n, U64, 123456789012345n];

const vectors = [];
for (const [i, seed] of seeds.entries()) {
  for (const nonce of [nonces[i % nonces.length], nonces[(i * 3 + 1) % nonces.length]]) {
    const hash = hashwxHash(state, seed, nonce);
    vectors.push({
      seed: Buffer.from(seed).toString("hex"),
      nonce: nonce.toString(),
      hash: hash.toString(),
    });
  }
}
// Every edge nonce against two fixed seeds.
for (const seed of [seeds[2], seeds[1]]) {
  for (const nonce of nonces) {
    vectors.push({
      seed: Buffer.from(seed).toString("hex"),
      nonce: nonce.toString(),
      hash: hashwxHash(state, seed, nonce).toString(),
    });
  }
}
writeFileSync(outFile, `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`wrote ${vectors.length} vectors`);
