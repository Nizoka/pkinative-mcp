---
description: "Use when writing tests or examples, fixing coverage, debugging a failing suite, or touching the sample baseline, the OpenSSL corpus or the repository scripts of pkinative-mcp."
applyTo: "tests/**,vitest.config.ts,scripts/**,examples/**"
---
# Testing

## Suites and helpers

- vitest, `globals: false`, `pool: 'forks'`, `TZ=UTC`, no shuffle; one `tests/<name>.test.ts` per tool or module; `_`-prefixed helpers. Thresholds 94 / 90 / 95 / 94 (`vitest.config.ts`): never lowered.
- Prefer `callToolDirect` for tool behaviour; `tests/_mcp-harness.ts` / `tests/_http-fixture.ts` for transport contracts only; `tests/cli-stdio.test.ts` drives the BUILT binary. `tests/interop/` runs OpenSSL 3 and, on the publish profile, zlint + pkilint (waivers reviewed in `scripts/data/lint-waivers.json`); `tests/tools/` holds the tooling, the workflows, the rulesets and the agent files.
- Test success AND each error (`isError`, `[CODE]`, `_meta.error.code`), unknown keys at any depth, the exclusive members, the sandbox, the ceilings, the cache gate. One behaviour per test; assert codes, never prose. A test that closes an audit finding carries its id (`A-003: …`).
- Every verdict test pins `at: AT` (`2027-01-01T00:00:00Z`, inside the fixtures' validity), never the wall clock; a negative verdict is `valid: false`, not `isError`.
- Call `assertResultClean(result)` on EVERY result of a tool that takes a key, a PKCS#12 file or a password, and `assertNoSecret` on stderr, cache files and transcripts. A needle found anywhere is a leak, and a blocker.
- No brittle DER snapshots: assert structure (`assertValidDer`, fingerprints, the parsed-back view), and byte identity only where determinism is the contract.

## Fixtures

- `tests/fixtures/pki/`: 52 fixtures pinned by `tests/fixtures/SHA256SUMS`, each with a `PROVENANCE.md` row (`tests/fixtures.test.ts`). 42 were made by OpenSSL 3 (`tests/fixtures/make-test-pki.sh`); 10 were copied byte for byte from pkinative-cli 1.1.0 (ML-DSA and ML-KEM material from OpenSSL, attribute certificates from its `make-acert.ts`). All have FOREIGN provenance and are TEST-ONLY (password `test-only-password`, `PASSWORD` in `tests/_pki-fixtures.ts`).
- Never regenerated in place (a re-run makes new keys); a test never calls OpenSSL to make a fixture. Load through `tests/_pki-fixtures.ts`, never a hard-coded path. Hostile inputs are built in the test, never committed.
- `tests/_fixtures/` holds the generated contracts: never hand-edited. `tool-shape.json` is refreshed only for a deliberate schema change (`npm run build && npx tsx scripts/tool-shape.ts --write`, then review the diff); every `tool-shape.v*.json` is FROZEN — no tool, property or enum value removed, no new `required`, no tighter bound.

## Examples, samples and the corpus

- `examples/*.json` are executable payloads (`npm run examples:check`); `expectError: "<CODE>"` documents a refusal, `expectValid: true|false` holds the last step's verdict, `documentationOnly: true` is validated but not run.
- `npm run build && npm run test:generate` drives the BUILT server over every hermetic example (pinned instant, scrubbed environment) into `test-output/samples/`; `npx tsx scripts/verify-samples.ts` compares with `tests/_fixtures/samples.sha256.json`. Modes: `bytes`, `tbs` (randomised signatures), `semantic` (reports, `'random'` draws). Moving a sample off `bytes` hides a byte change.
- `--update` only for an intended change, declared in the release note; never to silence a surprise. Changing an example's `arguments` changes its sample.
- `npm run corpus:pki` then `npm run validate:pki`: level 0 (engine round trip) always runs, level 1 is OpenSSL 3.x (`PATH` or `OPENSSL_BIN`; LibreSSL refused). A new entry bumps `docs/data/interop.json` and gets a row in `docs/guides/CONFORMANCE.md`; a negative canary that writes bytes is fatal. Never silence an OpenSSL failure: add a `KNOWN_OPENSSL_GAPS` entry with its proof (`scripts/lib/pki-corpus.ts`), or fix the artefact.
- `PKINATIVE_INTEROP_REQUIRED=1` (every CI leg) and `--require-all` turn a skip into a failure; `PKINATIVE_INTEROP_FLOORS_REQUIRED=1` (Windows, macOS) requires OpenSSL 3.5+.
- `docs/assets/surface.json` is generated: `npx tsx scripts/build-surface.ts --write` after a catalogue change (`verify:docs` rule `surface-sync`).

## Windows

- vitest 4.1 does not start under Git Bash on a lower-case drive-letter cwd: run vitest and the gate from PowerShell. "No tests" right after a file write: run it again.
- zlint / pkilint (publish profile): `ZLINT` names the binary, `PKILINT_PYTHON` the Python that imports `pkilint`. `npm install` under npm 10.9 can fail with an arborist `edgesOut` error: `npx npm@11.19.1 install` works, `npm ci` is unaffected.
- Use `path` helpers: the suite passes on win32, darwin and linux.
