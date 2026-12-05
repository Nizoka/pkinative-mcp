#!/bin/bash -eu
# pkinative-mcp — the ClusterFuzzLite build step (ported from pkinative-cli).
#
# The targets fuzz the server's READ PATHS through its own tool handlers:
# each one hands the fuzzer's bytes to `callToolDirect`, the function the
# `tools/call` handler runs — the Zod boundary, the caps, the shared input
# fragments, the engine under guard(), the result shaping (fuzz/_contract.ts).
# The engine's parsers are fuzzed on their own in pkinative; what is fuzzed
# here is everything this server puts around them. The targets are TypeScript
# that imports src/ directly (fuzz/*.ts); esbuild bundles each one with the
# server and its three runtime dependencies (pkinative, the MCP SDK, zod —
# pure JavaScript, no native addon) into dist/fuzz/<target>.js, which then
# needs no node_modules at all but one manifest (below).
# tests/tools/fuzz-targets.test.ts runs the same files against src/ on every
# test run: one file, two engines, and the half that can be checked anywhere
# is checked everywhere.

cd "$SRC/pkinative-mcp"

TARGETS="convert_pem decode_asn1 inspect_attribute_certificate inspect_certificate inspect_cms inspect_crl inspect_csr inspect_ocsp_request inspect_ocsp_response inspect_timestamp inspect_timestamp_request"

# --ignore-scripts, the same rule as every runner and every contributor
# machine (.npmrc): no dependency's lifecycle script runs while building a
# fuzzing image either. The OSS-Fuzz JavaScript base image ships Node.js 20,
# below the floor in `engines`: npm warns and installs (this repository's
# .npmrc does not set engine-strict). Nothing here is shipped: the install
# only feeds esbuild and tsx, the bundles target node20 (below), and the
# floor still holds every runner, contributor and user install.
npm ci --ignore-scripts

# esbuild is not a dependency this package declares: it is the bundler tsx
# runs on, pinned to one exact version by `overrides` in package.json and by
# the lockfile's integrity, so it is the single esbuild of the tree `npm ci`
# just installed. No banner: the bundle has no dynamic `require` to shim, and
# src/engine.ts declares its own `createRequire`.
entries=""
for target in $TARGETS; do entries="${entries}\"fuzz/${target}.ts\","; done
node --input-type=module -e "
import { build } from 'esbuild';
await build({
  entryPoints: [${entries}],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  outdir: 'dist/fuzz',
  logLevel: 'warning',
});
"

# Seed corpora from the public fixtures (fuzz/_seeds.ts): certificates, a
# request, CRLs, OCSP responses, CMS SignedData, RFC 3161 responses and
# tokens, PEM texts — never a key-bearing file. Starting from a structure
# that parses beats rediscovering the tag-length header from random bytes.
seeds="$(mktemp -d)"
npx tsx fuzz/_seeds.ts "$seeds"
for target in $TARGETS; do
  zip -j "$OUT/${target}_seed_corpus.zip" "$seeds/$target"/* >/dev/null
done

# The one file a bundle still reads from node_modules: src/engine.ts reports
# the engine's version from `pkinative/package.json` at load time. The
# manifest is kept across the swap below; the engine's code is in the bundle.
manifest="$(mktemp -d)"
cp node_modules/pkinative/package.json "$manifest/package.json"

# The fuzzing engine, never in the manifest. .clusterfuzzlite/engine/package.json
# names one exact version, and its package-lock.json pins every package of
# the engine's tree to a version and a sha512 integrity that `npm ci` checks
# before it unpacks anything. The project's node_modules is then replaced by
# the engine's: the bundles need nothing else from it, and the OSS-Fuzz
# wrapper runs `<project>/node_modules/@jazzer.js/core/dist/cli.js`.
# Its `overrides` pin a patched transitive package where the engine's own range
# cannot reach one: tar 8.1.3 under cmake-js (every tar up to 8.0.1 has
# high-severity advisories). cmake-js only builds the addon from source; the
# addon ships prebuilt and --ignore-scripts runs no build, so it is never called.
(cd .clusterfuzzlite/engine && npm ci --ignore-scripts)
rm -rf node_modules
mv .clusterfuzzlite/engine/node_modules node_modules
mkdir -p node_modules/pkinative
cp "$manifest/package.json" node_modules/pkinative/package.json

# No `--sync`: the tool handlers are asynchronous, so every target returns a
# promise and Jazzer.js awaits it.
for target in $TARGETS; do
  compile_javascript_fuzzer pkinative-mcp "dist/fuzz/${target}.js"
done
