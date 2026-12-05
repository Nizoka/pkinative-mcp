---
description: "Use when editing a GitHub Actions workflow, a ruleset, Dependabot, the fuzz targets or the ClusterFuzzLite build of pkinative-mcp."
applyTo: ".github/workflows/**,.github/rulesets/**,.github/dependabot.yml,.clusterfuzzlite/**,fuzz/**"
---
# CI and supply chain

`tests/tools/workflows.test.ts` holds every rule below: read the failing assertion before changing a workflow.

## Every workflow

- `permissions: contents: read` at the top; a job that needs more says so on the line, with the reason. Every job has a timeout.
- Every action is pinned by a 40-hex commit SHA with a `# vX.Y.Z` comment, ONE SHA per action across the tree; every checkout sets `persist-credentials: false`; `npm ci --ignore-scripts` everywhere.
- Every job starts with `step-security/harden-runner`, unconditionally, macOS included: `egress-policy: block` with an allow-list where the endpoints are known, `audit` with a dated reason otherwise (harden-runner only audits on Windows and macOS, so the `ci` and `interop` matrices run in audit mode).
- No expression of the event payload or of a step output inside a `run:` script: pass it through `env:`.
- `actions/setup-node` reads `.nvmrc`; only a matrix job names versions. OpenSSL, zlint and pkilint are runner tools, never dependencies: zlint is pinned by archive SHA-256, pkilint by `--require-hashes`.

## Required checks (`.github/rulesets/main.json`)

- Eleven contexts: `ci (22)`, `ci (24)`, `ci (26)`, `windows`, `macos`, `workflow lint`, `compat-previous`, `dependency-review`, `sample-regression`, `interop (ubuntu-24.04)`, `interop (windows-latest)`. A job name or a matrix value IS the context: renaming one means editing the ruleset in the same change.
- None is path-filtered. Advisory, never required: `fuzz.yml`, `docs.yml`, `audit.yml`, `scorecard.yml`, `codeql.yml`. There is no `node-current.yml`: Node 26 is a leg of the `ci` matrix.
- `ci.yml` runs the gate once per leg with `--require-all` and `PKINATIVE_INTEROP_REQUIRED=1`; `interop.yml` runs the OpenSSL corpus on four images (the Windows and macOS legs hold the 3.5+ floors of `KNOWN_OPENSSL_GAPS`).

## Fuzzing

- `fuzz.yml` is ClusterFuzzLite over the targets under `fuzz/` (`.clusterfuzzlite/`): five minutes on a pull request, thirty a week. Non-blocking means not a required check, never `continue-on-error`.
- Jazzer.js stays out of package.json: an isolated package under `.clusterfuzzlite/` with one exact version, its own lockfile and a base image pinned by digest.

## Publishing

- `publish.yml` starts from a published GitHub Release or a manual run, never from a tag push, and is four jobs: `guard` (refuses a branch, a mismatched tag or a 0.x version before any approval) → `build` (the publish gate with `--require-all`, one tarball with its digests) → `publish` (environment `npm-publish`, npm Trusted Publishing through OIDC, no NPM_TOKEN, a client pinned by content) → `attest` (the bytes npm serves, checked against the build; a CycloneDX and an SPDX SBOM, the Sigstore bundle and `SHA256SUMS` attached to the release).
- `id-token: write` only where nothing from the dev toolchain runs; no dependency cache in a release job.
- Exactly three runtime dependencies: `dependency-review.yml` reviews every pull request for vulnerabilities and licences, each exception named package by package. Tags are protected by `.github/rulesets/tags.json`.
