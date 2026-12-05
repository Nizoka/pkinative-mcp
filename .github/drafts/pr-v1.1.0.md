# release: v1.1.0 — engine 1.1.0: attribute certificates, request readers, ML-DSA verification

> **Branch:** `release/v1.1.0` → `main`
> **Type:** Minor release (additive, fully backward-compatible with v1.0.0)
> **pkinative pin:** `^1.0.0` → `^1.1.0`
> **Prepared:** 2026-12-05 — release note: `release-notes/v1.1.0.md`

## Summary

pkinative 1.1.0 added four runtime exports, one error code and fourteen diagnostics, verifies ML-DSA signatures and
honours `strict` inside its compositions. A published 1.0.0 already resolves that engine through `^1.0.0` and answers
with the vocabularies of 1.0.0; this release puts the server back in step. For a user of an MCP host: four readers
(a time-stamp request, an OCSP request, an attribute certificate and its signature), post-quantum signatures verified
where the host can, and a `strict` that reaches every verification. For an agent: 38 tools on 121 / 121 runtime exports,
machine-readable detail on every refusal the server raises itself, three corrected prompts, and a catalogue that still
fits its 448 KiB budget. Nothing beyond the engine was built in the wrapper: RFC 5755 §5 validation, OCSP request
signature verification and request / response pairing stay refusals with a remedy until the engine ships them.

The repository adopted the family's CI (Node.js 22 / 24 / 26, Windows, macOS, workflow linting, a blocking dependency
review, OSV-Scanner, a compatibility run of the 1.0.0 suite, coverage-guided fuzzing, a four-job publish workflow), the
`pkinative.dev` contacts, the sponsoring entries, a terminal demo in the README, a published surface contract and an
agent context cut by 57 %. Issues #14 to #29 are closed by this branch, the six Dependabot alerts by the dependency
bumps. ROADMAP items delivered: the whole "v1.1.0" entry.

Counts (`docs/assets/ecosystem.json`): 34 → 38 tools, 7 prompts, 21 wrapper codes, 9 operator variables unchanged;
examples 89 → 95; samples in the baseline 98 → 105; conformance corpus 23 + 5 entries unchanged; fixtures 42 → 52;
tests 2381 → 2796 across 111 → 124 files.

## What changed

### Engine surface (`src/tools/`, shared fragments in `src/*.ts`)
- Four tools: `inspect_timestamp_request`, `inspect_ocsp_request`, `inspect_attribute_certificate`, `verify_attribute_certificate_signature` (`parseTimeStampRequest`, `parseOcspRequest`, `parseAttributeCertificate`, `verifyAttributeCertificateSignature`). The verdict states `scope: 'signature-only'` and `notChecked[]`.
- `strict` passed to the engine in `verify_certificate_chain`, `verify_cms`, `verify_timestamp`, `check_crl_revocation`, `check_ocsp_status`, `open_pkcs12` and the PKCS#12 signer (`raiseStrictRefusal` in `src/pki-errors.ts`); the pre-parse workaround of `verify_cms` is removed. Transport form unchanged: `isError` `PKI_STRICT_DIAGNOSTIC`.
- `PKI_X509_ATTRIBUTE_MALFORMED` and 14 diagnostics mapped with their remedies; the registries re-vendored at the 1.1.0 tags.
- An ML-DSA signer key is `UNSUPPORTED_KEY` with a named reason (`src/signer.ts`, `isSigningKind` in `src/spki.ts`); the post-quantum key kinds are reported.
- `describe_engine.limitGuards`; the per-key descriptions of the shared `limits` input reduced to `Default N.` (`src/limits.ts`). Three doctrine rows.
- `data.engineError` / `errorClass` on the six `PKI_*` codes the server raises itself (#19); `deliveryText()` for hex-mode artefacts (#24).

### Server (`src/server.ts`, transports, prompts, resources)
- Registry of 38 tools, `SERVER_INSTRUCTIONS` (6,161 bytes), the prompts `open_keys_safely` (#27), `verify_before_trust` (#28) and `governance_contract` (#23).
- `TOOL_API_VERSION` and the package version 1.1.0; `PKINATIVE_NODE_FLOOR` is the `engines.node` range, held by a test.
- Audit round 3 (A3-001…A3-007): the HTTP guards run on the headers before any body byte is read, a 512 MiB in-flight budget (503), explicit timeouts, 400 on a malformed target, graceful shutdown, `[::1]`; one HTTP listener shared by `src/cli.ts` and the test fixture; no prototype key after a comma in `fields`; `-32602` on a malformed resource URI; an atomic, least-recently-used cache; parallel `resources/list` sniffing; the stdio server answers what it accepted before it exits at the end of its input.
- From the 1.2.0 list: the `ni:` content address as the inline resource `uri` (one copy of the bytes), `create_timestamp_request dataHex`, `inspect_timestamp_request imprintAlgorithm`, the `INVALID_EXTENSION` encoding remedy, no password in `tools/list`, one secret-needle derivation (every base64 alignment, the expanded ML-DSA key), three examples.

### Tooling (`scripts/`)
- `build-surface.ts` and `lib/mcp-surface.ts` (`docs/assets/surface.json`, rule `surface-sync`); `run-compat.ts` (`npm run compat:previous`); `build-demo-gif.ts` with `lib/chromium.ts` and `lib/assets.ts`; `lib/funding.ts` and `lib/bech32.ts` (rule `funding`); `mcp-dev.mjs` (the launcher of `.mcp.json`, #16).
- `verify-docs`: 31 rules (`assets`, `funding`, `error-code-split`, `surface-sync` added; `catalogue-superset` over every frozen catalogue).
- `example-runner`: `expectValid` (#25). `release-prepare`: the PR draft is scaffolded from `release-notes/PR_TEMPLATE.md`. `build-code-tables`: the label follows the vendored engine version.

### CI / repository (`.github/`, root)
- `ci.yml` (Node.js 22 / 24 / 26, `windows`, `macos`, `workflow lint`, `compat-previous`), `audit.yml` (OSV-Scanner), `dependency-review.yml` (blocking), `fuzz.yml` (non-blocking), `publish.yml` (guard / build / publish / attest, three SBOMs, `SHA256SUMS`), `codeql.yml` and `scorecard.yml` (least privilege); `node-current.yml` removed. Actions pinned to the commits pkinative-cli 1.1.0 pins.
- `.github/rulesets/main.json`: eleven required contexts. `dependabot.yml`: a 7-day cooldown, `pkinative` outside the dev group.
- `REUSE.toml`, `LICENSES/` (MIT; Apache-2.0 for the vendored registry schema), `funding.json`, `.github/FUNDING.yml`, `docs/.well-known/security.txt`; `package.json` (`engines`, `funding`, keywords, description), `server.json`.

### Agent layer
- `CLAUDE.md` 6,526 → 1,939 bytes, `llms.txt` 35,558 → 3,772, `.github/copilot-instructions.md` 11,721 → 2,833, six area rules loaded by path (34,572 → 23,793); 98,154 → 42,359 bytes in all. `.claude/settings.json`: a wider read-only allow-list, tag and publish commands denied.
- `docs/AGENT_CONTRACT.md` and `docs/AI_GUIDE.md` cover the four tools, the new codes and the three refusals.

### Tests, examples and samples
- Suites for the four tools, `tests/engine-1.1.test.ts`, `tests/delivery-text.test.ts`, `tests/tools/{surface,run-compat,fuzz-targets,assets,funding}.test.ts`; the autonomy scenario gains step S17b on the four transports.
- Ten fixtures copied byte for byte from pkinative-cli 1.1.0 (52 files; `PROVENANCE.md`, `SHA256SUMS`); six examples; seven new samples; eleven fuzz targets with their seeds.

### Documentation
- README (demo, sponsoring, contacts, the four tools), `docs/AGENT_CONTRACT.md`, `AI_GUIDE.md`, `KNOWLEDGE_BASE.md`, `API_STABILITY.md`, nine guides, SECURITY.md, SUPPORT.md, CONTRIBUTING.md, THIRD-PARTY-NOTICES.md, ROADMAP.md, CHANGELOG.md, CITATION.cff, `llms.txt`, the release note.

## Verification

What actually ran on the release branch (Windows 11, Node.js 22.23.2, OpenSSL 4.0.0):

| Command | Result |
|---|---|
| `npx tsx scripts/gate.ts --ci --require-all` | 16 steps passed, 0 skipped, 0 failed (typecheck:all, lint, code-tables, build, dist-check, dist-probe, smoke, verify:tool-shape, server-json, test:generate, test:coverage, verify:docs, verify:samples, corpus:pki, validate:pki, interop), with `PKINATIVE_INTEROP_REQUIRED=1` |
| `npm run test:coverage` — tests | 2796 tests across 124 files (16 skipped: the nine documentation-only examples, the CI-only build guards, the two read-buffer boundary cases and the certificate linters of the publish profile) |
| `npm run test:coverage` — coverage | 97.8 % statements on the final run (round 4); every threshold met (94 / 90 / 95 / 94) |
| `npm run build && npm run test:generate && npm run verify:samples` | 109 samples match the baseline (13 byte-exact, 2 tbs, 94 semantic) |
| `npm run corpus:pki && npm run validate:pki` | 23 PASS, 5 REFUSED, 0 FAIL, 0 XPASS, 0 SKIP (57 engine checks, 30 OpenSSL checks) — OpenSSL 4.0.0 |
| `npm run test:interop` | 59 passed — OpenSSL 4.0.0 |
| `npx tsx scripts/tool-shape.ts --check` | tools/list 440,850 bytes, instructions 6,161 bytes, matches the pinned shape |
| `npm run verify:docs` | 31 rules over 39 documents, 0 errors |
| `npm run compat:previous` | the 1.0.0 suite against the current sources: 95 files, 1876 passed, 94 skipped (round 4 included); every exclusion named with its reason in `tests/compat/allow-1.0.0.json` |
| `npm audit --audit-level=high` | found 0 vulnerabilities (after the lockfile bump of `cross-spawn`, development-only through `eslint`) |
| Built server (`node dist/cli.js`) | stdio and Streamable HTTP, MCP 2026-07-28 and the legacy `initialize`: 38 tools, version 1.1.0, the four new tools, `strict`, a hex artefact, `describe_engine`, 401 without the token, 403 on a foreign origin, stdout carrying JSON-RPC frames only |
| The repository launcher (`.mcp.json` → `scripts/mcp-dev.mjs`) | `initialize` and `tools/list` answered: 38 tools, 440,850 bytes |

Not run locally: `lint:certs` (zlint and pkilint are installed by `publish.yml`), zizmor, actionlint, `reuse lint`, the fuzzing image. They run in CI on the pull request.

Independent audit: two independent auditors with a fresh context (A: security, hardening, protocol conformance, backward compatibility, CI; B: engine coverage, doctrine, documentation parity, the acceptance criteria, agent autonomy), ledger under `.audit/1.1.0/` (git-ignored). 22 findings: 0 blocker, 8 major, 10 minor, 4 nit. Verdict after the fix loop: **GO**.

- Majors, all fixed on the branch: an undeclared widening of `verify_cms` diagnostics (now declared in the note, the changelog and `docs/API_STABILITY.md`); the hex-mode text naming the wrong path for a `decode_asn1` re-encoding; two allow-list patterns that could run a program (`sed -n *`, `git grep *`, removed); a 1.0.0 sentence in SECURITY.md that still said ML-DSA is never verified; `validate_certificate_path` refusing an ML-DSA link on a host without the algorithm while the documents promised a verdict (the refusal is the CLI's behaviour and stays; the description, the documents, a remedy and a test now say so); `strict` and the attribute-certificate options held by no test (`tests/strict-passthrough.test.ts`); two key kinds `inspect_private_key` never reports.
- Minors and nits fixed: the `security-events` sentence, the macOS `harden-runner` sentences, the sponsorship line of ROADMAP.md, remedies for a structure handed to the wrong reader, the Node.js version in the cache namespace, a test for `PKI_DIAG_OCSP_NONCE_LENGTH`, the audit skill's figures and recipe, `llms.txt`, the instructions' artefact sentence.
- Left open, on the roadmap: `.claude/hooks/guard.mjs` does not catch every spelling of a push, a tag or a publication (unchanged since 1.0.0; `node -e *` stays allow-listed and is the maintainer's call); the stdio server does not drain in-flight calls when stdin closes (unchanged since 1.0.0); twelve of the fourteen new diagnostics are reached by no fixture (declared one by one in `tests/diagnostics-inventory.test.ts`). The keyword `zero-dependency` is kept as the family convention: it describes the engine.
- Not verifiable on this host: a positive ML-DSA verdict (Node.js 22 here; `ci (26)` and Node.js 24.7+ cover it), the remote-only checks (zizmor, actionlint, `reuse lint`, `dependency-review`, the fuzzing image).

Audit round 4 (2026-12-05): an outside audit (GO, 2 Low, 1 Info), then a Clean Code pass, then an independent verifier with a fresh context who ran three passes (NO-GO, NO-GO, GO) until every claim matched the code.

- Finding 1, confirmed and widened: a private key could enter the SHA-256 that names a cache file (never a key byte in the file). `inspect_private_key`, `inspect_pkcs12`, `compute_fingerprint` and `convert_pem` are no longer cacheable. `src/cache.ts` refuses any inline input that holds private-key material (a PEM bundle with a key block, a key in DER, base64 or hex, in any slot). An input nested deeper than the walk of the gates is never cached (fail closed).
- Finding 2, confirmed: `redact` ran in `parseInput` only. Every error result is now scrubbed of the call's password inputs in its message, its text and `_meta.error.data`, with the code fields untouched. The operator password is never scrubbed: a `[REDACTED]` mark over known text revealed a weak one (found by the verifier).
- Found by the verifier, present since 1.0.0: `encode_asn1` echoed a key wrapped in a SEQUENCE or an OCTET STRING, and `encode_x509_structure` checked nothing. Both now refuse key material anywhere in what they produce (`SECURITY_VIOLATION`).
- Finding 3 (Info, `limits.maxDepth` without an operator ceiling): by design. A stack overflow is `ENGINE_ERROR` with the remedy (A2-044).
- Clean Code tier A, with no change to any response, message or schema:
  - tool modules no longer import each other: 34 import lines before, 0 after, held by `tests/architecture.test.ts`;
  - helpers are shared through domain modules;
  - one bounded walker serves the cache gates;
  - `loadCertificate` replaces 19 load-then-parse pairs;
  - repeated bounds are named constants;
  - an ESLint ratchet caps depth 4, params 5, complexity 27 and 119 lines.
- Tier B is on ROADMAP Next. Kept by design: the JSON Schema / Zod twins, the codes at the boundary, the deliberate silent `catch`, the audit ids in comments.
- `/code-review` (medium) on the round: 6 findings, 5 fixed. The sixth, reading the operator password on each call, is kept, as `resolvePassword` does.
- `compat:previous` declares 10 more 1.0.0 tests:
  - 6 import a moved internal helper (kind `tree`): the package exports `.` only, and `dist/index.d.ts` is unchanged;
  - 4 assert a cacheable flag that moved (kind `behaviour`).
- Left as a nit, on the roadmap: `create_certificate` and `create_csr` still embed the caller's own bytes from `extensions.raw` and the SKI / AKI hex, even when those bytes are a key. Neither tool is cacheable, and no key the server holds is exposed.

## API stability

- `TOOL_API_VERSION`: `1.0.0` → `1.1.0` because four tools, one output member and the engine vocabularies were added (docs/API_STABILITY.md).
- Superset gate: the live catalogue is a superset of the frozen `tests/_fixtures/tool-shape.v1.0.0.json` — no tool, property or enum value removed, no new `required`, no tighter bound. `tests/_fixtures/tool-shape.v1.1.0.json` is frozen on this branch.
- Previous-release suite: the `behaviour` entries of `tests/compat/allow-1.0.0.json` are the `data.engineError` members (#19), `describe_engine.limitGuards` and the shortened `limits` descriptions, the `serverInfo` description, the tool count, `strict` reaching the compositions, and the Node.js version in the cache namespace; each has its line in the release note.
- Accepted deltas: four tools; the `ATTRIBUTE CERTIFICATE` PEM label; the key kinds `ml-dsa-*`, `slh-dsa-*`, `ml-kem-*` in reports; `verify_cms` lists the diagnostics raised inside its composition (more rows for the same input, the same verdict); the one-line result text of an artefact names its delivery.
- `tests/_fixtures/tool-shape.json`: refreshed deliberately with `npx tsx scripts/tool-shape.ts --write` (38 tools).
- Error codes: no new wrapper code (21); `PKI_X509_ATTRIBUTE_MALFORMED` comes from the engine through the attribute-certificate reader; documented in `docs/AGENT_CONTRACT.md` §6.

## Output changes and rebaseline

- Default artefacts of existing tools: byte-identical.
- Bytes inherited from the engine: none changes.
- `tests/_fixtures/samples.sha256.json`: 7 new entries, 4 re-anchored at 1.1.0 with `npx tsx scripts/verify-samples.ts --update` (`create-certificate-issue-leaf` report and certificate, `describe-engine`, `draft-governance-issue`), 94 unchanged — reason in the manifest's `provenance` note.
- Audit round 3: four samples added (`create-timestamp-request-counter-signature` report and request, `verify-timestamp-strict`, `describe-engine-limit-guards`) and `inspect-timestamp-request` re-anchored (`imprintAlgorithm`); the `ni:` resource `uri` moves no sample. 109 samples in all.
- `compat-previous`: ten more 1.0.0 assertions named in `tests/compat/allow-1.0.0.json`, each with its reason (the `ni:` uri, `dataHex` in the frozen shape, the examples without a password, `data.remedy`, the listen call).
- Every item above is declared in the Upgrade section of `release-notes/v1.1.0.md`.

## Security alerts

- Dependabot 1 and 2 (`@vitest/mocker`): closed by `vitest` `^4.1.12`. Dependabot 3 to 6 (`pyasn1`): closed by `pyasn1==0.6.5` in `scripts/data/lint-python-requirements.txt`. All development-only.
- Scorecard 15 (Token-Permissions, `codeql.yml`): fixed, `security-events: write` is job-scoped. 19 (Security-Policy): fixed, contact and link in SECURITY.md. 21 (Fuzzing): addressed by `fuzz.yml`. 22 (Vulnerabilities): fixed by the bumps above and `typescript-eslint` `^8.74.0` (`minimatch`).
- Scorecard 13 (Branch-Protection): maintainer action, step 5 below — the live ruleset targets no branch.
- Scorecard 14 (Token-Permissions, `publish.yml` `contents: write`): intended. Suggested dismissal: "Won't fix — job-scoped to `attest`, release-triggered, behind the `npm-publish` environment; needed to attach the tarball, the SBOMs and `SHA256SUMS` to the release."
- Scorecard 16 (Pinned-Dependencies, `npm install -g npm@…` in `publish.yml`): the step is gone from the rewritten workflow; the alert should close on the next scan.
- Scorecard 17 (Code-Review): inherent to a single maintainer. Suggested dismissal: "Won't fix — one maintainer; every change goes through a pull request with eleven required checks."
- Scorecard 18 (Maintained): the repository is younger than 90 days; clears on its own.
- Scorecard 20 (CII-Best-Practices): optional — register for the OpenSSF Best Practices badge, or dismiss.

## Out of scope (tracked in ROADMAP.md)

- RFC 5755 §5 attribute certificate validation, OCSP request signature verification, request / response pairing, ML-DSA signing, SLH-DSA and DSA verification, key generation, the PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writers: blocked upstream.
- Mutation testing, benchmarks, Deno and Bun legs, a blocking fuzz job.

## Maintainer steps after merge

Agents stop at this draft; everything below is done by the maintainer (`.github/AGENT_RULES.md` rule 8).

1. Push the branch, open the pull request with this body, wait for `ci (22)`, `ci (24)`, `ci (26)`, `windows`, `macos`, `workflow lint`, `compat-previous`, `dependency-review`, `sample-regression`, `interop (ubuntu-24.04)` and `interop (windows-latest)`, merge. `compat-previous` needs the tag `v1.0.0` on the remote.
2. Tag `v1.1.0` on the merge commit and publish the GitHub Release (title `v1.1.0 - Engine 1.1.0: attribute certificates, OCSP and time-stamp request readers, ML-DSA verification, strict inside the compositions`, body = `release-notes/v1.1.0.md`).
3. Approve the `npm-publish` environment: `publish.yml` (`guard` → `build` → `publish` → `attest`) re-runs the publish gate, publishes the tarball it packed through npm Trusted Publishing, then attaches six files to the release: the tarball, the runtime SBOM as SPDX and as CycloneDX, the build-toolchain SBOM, the Sigstore bundle of the attestation and `SHA256SUMS`. The environment must be bound to the job named `publish`. Confirm with `npm view pkinative-mcp version` and by reading the six names on the release.
4. Validate and publish `server.json` to the MCP registry.
5. Re-import `.github/rulesets/main.json`: the live ruleset targets no branch, and the required contexts changed (`os (*)` became `windows` and `macos`; `ci (26)`, `compat-previous`, `workflow lint` and `dependency-review` are new). Turn on the dependency graph and code scanning if they are off.
6. Update the `pkinative-mcp` entry of `docs/assets/ecosystem.json` in the sibling repositories (pkinative, pkinative-cli); the engine's `npm run satellites:sync` reads `docs/assets/surface.json`.
7. Close issues #14 to #29 with the release; act on the Scorecard alerts as listed above; set the repository topics from the `keywords` of `package.json`.
8. Regenerate `docs/assets/demo.gif` only if the catalogue changes again (`npm run demo:gif`, a local Chrome or Edge).

## Checklist

- [x] `npm run gate` passes — the CI profile in one command
- [x] All tests pass (`npm run test`)
- [x] Type check passes (`npm run typecheck:all`)
- [x] Lint passes (`npm run lint`)
- [x] New code has tests (coverage thresholds in `vitest.config.ts` did not regress)
- [x] No `any` types introduced
- [x] No new runtime dependencies added (`pkinative`, `@modelcontextprotocol/server` and `zod` stay the only three)
- [x] No secret in the diff: no private key, no PKCS#12 file, no password outside `tests/fixtures/` (whose keys are public TEST-ONLY material); every new key or password result is checked with `assertResultClean`
- [x] A new or changed tool touches every wiring point: `src/tools/<name>.ts`, its group registry, `tests/<name>.test.ts`, `examples/`, README, `docs/AGENT_CONTRACT.md`, `llms.txt`, `docs/API_STABILITY.md`
- [x] `tests/_fixtures/tool-shape.json` refreshed deliberately, the live catalogue is still a superset of the frozen `tests/_fixtures/tool-shape.v1.0.0.json`, and `TOOL_API_VERSION` was reviewed under `docs/API_STABILITY.md`
- [x] Samples, the conformance corpus and OpenSSL interoperability pass locally with `PKINATIVE_INTEROP_REQUIRED=1`; the rebaselines are declared in the release note
- [x] `npm run agents:rules` regenerated `.claude/rules/` and `npm run verify:docs` passes
- [x] CHANGELOG.md updated
- [ ] For releases: `npx tsx scripts/gate.ts --publish --require-all` — the `lint:certs` step needs zlint and pkilint, which `publish.yml` installs; every other step passed locally under `--ci --require-all`
- [x] Every figure above was produced by a command on this branch, not typed from memory
- [x] `release-notes/v1.1.0.md` and the CHANGELOG entry for 1.1.0 say the same things as this body
- [x] No `Co-Authored-By` trailer and no "generated with" footer anywhere on the branch
