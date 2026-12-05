# Roadmap

This document outlines the planned development direction for **pkinative-mcp**, the
Model Context Protocol server bridging [pkinative](https://github.com/Nizoka/pkinative)
to AI clients (Claude Desktop, Cursor, Continue, Zed, …; ChatGPT only through an HTTPS tunnel the
operator runs and secures, because the HTTP transport binds 127.0.0.1).

Priorities may shift with community feedback and with what the engine ships. Engine-level items
live in [pkinative's ROADMAP](https://github.com/Nizoka/pkinative/blob/main/ROADMAP.md);
this server is a faithful thin wrapper and never parses DER, implements a signature or
fetches anything on its own.

---

## Released

### v1.1.0 — pkinative 1.1.0: request readers, attribute certificates, ML-DSA verification

- [x] **38 tools on pkinative 1.1.0** — four additions, all read-only: `inspect_timestamp_request` (the RFC 3161 TimeStampReq `create_timestamp_request` writes, or one another client made), `inspect_ocsp_request` (the RFC 6960 OCSPRequest, `certIdHex` per certificate asked about, `signature.verified` always `false`), `inspect_attribute_certificate` (the RFC 5755 report: holder, issuer, the six §4.4 attributes decoded, the extensions) and `verify_attribute_certificate_signature` (**one** signature check, `scope: 'signature-only'`, `notChecked[]`). `TOOL_API_VERSION` is `1.1.0`; the catalogue stays a superset of the one frozen at the 1.0.0 tag.
- [x] **Full engine coverage, again** — 121 / 121 runtime exports of the frozen pkinative 1.1.0 API reached by a named tool (`parseTimeStampRequest`, `parseOcspRequest`, `parseAttributeCertificate` and `verifyAttributeCertificateSignature` are the four new ones); the vocabularies follow the engine: 58 `PKI_*` error codes (`PKI_X509_ATTRIBUTE_MALFORMED` is new), 43 `PKI_REASON_*` reasons, 111 `PKI_DIAG_*` diagnostics (fourteen new, nine of them `PKI_DIAG_AC_*`), 22 limits.
- [x] **ML-DSA verification** — ML-DSA-44 / 65 / 87 signatures are verified where the host's Web Crypto has the algorithm (Node.js 24.7 and later); elsewhere `verify_certificate_chain` answers `PKI_REASON_SIGNATURE_NOT_CHECKED` and a tool that checks signatures one at a time (`inspect_certificate` with `checkSelfSignature`, `validate_certificate_path`) refuses with `PKI_CRYPTO_KEY_UNSUPPORTED`, never a false `valid`. Nothing signs with ML-DSA (`UNSUPPORTED_KEY`); SLH-DSA and ML-KEM public keys are named in the reports. Moved here from "Blocked upstream".
- [x] **`strict: true` inside the compositions** — the engine now honours it in `verify_certificate_chain`, `verify_cms`, `verify_timestamp`, `check_crl_revocation`, `check_ocsp_status`, `open_pkcs12` and a PKCS#12 signer; the transport form is unchanged (`isError` `PKI_STRICT_DIAGNOSTIC`, never `valid: false`). `verify_timestamp` with `strict: true` escalates where 1.0.0 did not.
- [x] **`describe_engine.limitGuards`** — what each of the 22 limits bounds, with its CWE, stated once; the per-key descriptions of the shared `limits` input carry the default only, which keeps the catalogue of 38 tools under the unchanged 448 KiB budget.
- [x] **Catalogue superset gate, live** — `tests/catalogue-superset.test.ts` holds `tools/list` to the catalogue frozen at the 1.0.0 tag (`tests/_fixtures/tool-shape.v1.0.0.json`): no removal, no narrowing, no new `required`, no tighter bound. `compat-previous` adds the other half: the 1.0.0 test suite run against the current sources, every assertion it no longer runs named with its reason in `tests/compat/allow-1.0.0.json`.
- [x] **Fixes from the issue tracker** — every `PKI_*` code the wrapper raises itself carries `data.engineError` and `data.errorClass` (#19); the text of a hex artefact result names `structuredContent.hex` (#24); the issued-leaf example validates (#25, with the `expectValid` example member); `core-exports.json` is described as what it is, pkinative-cli's export → command map (#17); prompt texts corrected (#23, #27, #28).
- [x] **CI and release integrity** — the gate on Linux for Node 22 / 24 / 26, on Windows and on macOS; a `workflow lint` job (zizmor, actionlint, REUSE); a blocking `dependency-review`; OSV-Scanner beside `npm audit`; a non-blocking ClusterFuzzLite workflow over eleven read tools, its targets also run by the gate; `publish.yml` split into `guard` → `build` → `publish` → `attest`, with an SPDX SBOM beside the CycloneDX ones. `engines.node` follows the engine: `^22.22.2 || ^24.14.1 || ^25.8.2 || >=26.0.0`.
- [x] **Key material found anywhere (security)** — the content test of the sandbox, the content inputs, `convert_pem` and `decode_asn1` looks at every offset of the bytes in a linear scan (a shape test before any parse, a work budget past which a crafted file is refused), with probe limits no caller can lower; `decode_asn1` and `convert_pem extractIndex` refuse key material anywhere in what they could hand back. Time-stamp requests, responses and tokens are no longer taken for encrypted keys.
- [x] **Cache keyed by the operator ceilings** — the response-cache namespace carries `PKINATIVE_MCP_MAX_INPUT_BYTES`, `_MAX_KDF_ITERATIONS` and `_MAX_PATHS_EXPLORED`: an answer computed under a looser ceiling is never served under a tighter one.
- [x] **Round-2 audit remedies and texts** — a refusal names the reader of the structure handed to the wrong tool (PEM label, time-stamp request, OCSP request, attribute certificate), an ML-DSA check `inspect_certificate` cannot make names `verify_certificate_chain`; `inspect_csr` says NOT CHECKED for a signature the host did not check; the attribute-certificate reason row asserts no cause the engine did not give; the certificate probe of a DER request reports no diagnostic. The `verify_certificate_chain` description scopes `requireRevocation` to the end-entity certificate, as the engine does.
- [x] **Audit round 3: the HTTP transport and the edges** — Host / Origin and the bearer token judged on the headers before any body byte is read, a 512 MiB budget of bodies in flight (503), explicit timeouts, 400 for a malformed request target, a graceful shutdown, `[::1]` beside `127.0.0.1`; no prototype key smuggled after a comma in `fields`; `-32602` for a malformed resource URI; an atomic, least-recently-used cache; `resources/list` sniffed in parallel; the `data:` prefix documented as the tolerance it is.
- [x] **Answers before exit on stdio** — when the input ends, the requests already accepted are answered (within 60 s): `node dist/cli.js < requests.jsonl` gets every answer. Moved here from "Next".
- [x] **Audit round 4: the cache and the error boundary (security)** — the key tools (`inspect_private_key`, `inspect_pkcs12`, `open_pkcs12`) and the any-PEM tools (`compute_fingerprint`, `convert_pem`) are never cacheable, nor any inline input holding private-key material or nested deeper than the gates walk; the encoders refuse key material anywhere in what they produce; every error result is scrubbed of the call's password inputs at the boundary (never of the operator password: that would be an oracle); Clean Code tier A: tool modules no longer import each other (`tests/architecture.test.ts`), one bounded walk for the cache gates, an ESLint ratchet.
- [x] **The 1.2.0 items, shipped in 1.1.0** — one copy of an inline artefact (the resource `uri` is the RFC 6920 `ni:` name of its bytes); `create_timestamp_request dataHex` (a counter time-stamp from the `inspect_cms` hex, no code); `inspect_timestamp_request imprintAlgorithm` (the writer's spelling); `INVALID_EXTENSION` names the encoding that writes the extension; no password in `tools/list` (the examples rely on `PKINATIVE_MCP_PASSWORD`, the needle table covers the catalogue); a sharper secret oracle (every base64 alignment, the expanded ML-DSA key); examples for `strict` inside a composition and for `describe_engine.limitGuards`.

_v1.1.0 is the active release._

### v1.0.0 — First stable release

- [x] **The first 34 of the tools, on the engine's first frozen API** — encodings (`convert_pem`, `resolve_oid`, `compute_fingerprint`, `decode_asn1`, `encode_asn1`), certificates and requests (`inspect_certificate`, `create_certificate`, `encode_x509_structure`, `decode_extension`, `check_certificate_name`, `check_certificate_purpose`, `inspect_csr`, `create_csr`), paths / CRLs / OCSP (`verify_certificate_chain`, `build_certificate_path`, `validate_certificate_path`, `inspect_crl`, `check_crl_revocation`, `create_ocsp_request`, `inspect_ocsp_response`, `check_ocsp_status`), CMS and time-stamps (`sign_cms`, `verify_cms`, `inspect_cms`, `amend_cms`, `create_timestamp_request`, `inspect_timestamp`, `verify_timestamp`), keys (`inspect_private_key`, `inspect_pkcs12`, `open_pkcs12`), meta (`describe_engine`, `explain_code`, `draft_governance_issue`); every tool with typed input / output schemas, annotations, `_meta.apiVersion = '1.0.0'` and ≤ 2 executable `_meta.examples`.
- [x] **Full engine coverage** — every runtime export of the engine's first frozen API (117 then) reached by a named tool (`tests/coverage-matrix.test.ts`, the ledger in `docs/KNOWLEDGE_BASE.md` §8); the surface deliberately not exposed listed with its rationale (`describe_engine.unexposed`); the `PKI_*` error codes (57 then) passed through verbatim with class, detail and remedy; the `PKI_REASON_*` reasons returned in `reasons[]`, never thrown; the `PKI_DIAG_*` diagnostics (97 then) on every result, escalated only under `strict: true`.
- [x] **Verify before trust** — `inspect_*` are facts, `verify_certificate_chain` is the RFC 5280 §6 verdict (path, signatures, validity at a pinned instant, RFC 6125 names, purposes, policies, offline CRL / OCSP revocation); `build_certificate_path` discovers without checking signatures, `validate_certificate_path` judges an ordered path; `verify_cms` and `verify_timestamp` are the one-call verdicts on signatures and time-stamps, with long-term validation (`atTimeStamp`).
- [x] **Offline revocation** — CRL (base + delta) and OCSP evidence as inputs; `create_ocsp_request` builds the request the caller transports; the responder's authorisation, freshness and nonce judged by `check_ocsp_status`.
- [x] **Issue, sign, time-stamp** — `create_csr` → `create_certificate` (self-signed CA or issued leaf, proof of possession and issuer signature verified before the bytes return); `sign_cms` (attached / detached, CAdES attributes) → `inspect_cms` → `create_timestamp_request` → the caller's TSA → `amend_cms add-timestamp` (imprint checked) → `verify_cms`.
- [x] **Keys without a byte leaving** — `inspect_private_key` and `inspect_pkcs12` describe without a password, `open_pkcs12` opens with one; non-extractable Web Crypto import, allow-list views, two password channels (`password` input or `PKINATIVE_MCP_PASSWORD`, never both), a needle-table leak test over every result, stderr, the cache and the stdio transcript.
- [x] **Doctrine surfaced** — no network, no key generation, no key export, no PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writer, SHA-1 opt-in, explicit RSA scheme, PBES2 / PBMAC1 only, DSA parsed never verified (ML-DSA too, until 1.1.0) — each with its remedy in `describe_engine.refusals` and `explain_code`.
- [x] **One sandbox, caps and ceilings** — `PKINATIVE_MCP_OUTPUT_DIR` for every `path` input and every file output (realpath checks, exclusive writes, extension allow-lists, key-bearing files never written nor served); every byte / count cap in `src/caps.ts`; the 22 `PkiLimits` raised per call under the operator ceilings `PKINATIVE_MCP_MAX_INPUT_BYTES` / `_MAX_KDF_ITERATIONS` / `_MAX_PATHS_EXPLORED`.
- [x] **Reproducible on request** — `PKINATIVE_MCP_AT`, pinned instants, explicit serials and nonces (randomness reported as `randomSerial` / `randomNonce`); a sample baseline (98 entries at that release) held by `sample-regression` on every pull request.
- [x] **MCP 2026-07-28 + legacy fallback** — SDK v2, stateless serving, cache hints, projectable output schemas, `verbosity` / `fields` projections, resources (`pkinative://output/{+path}`), 7 prompts, opt-in response cache with a cache gate that never caches a path, a secret, a file output, randomness or an unpinned instant (and a key that is never derived from a secret, `src/cache.ts`), opt-in HTTP bearer token; every legacy revision (2024-10-07 … 2025-11-25) proven on stdio and HTTP; the S0–S18 autonomy scenario over four transport × era pairs.
- [x] **OpenSSL interoperability gate** — a corpus of 23 conformant artefacts and 5 refused canaries written by the built server, validated at level 0 (engine round trip) and level 1 (OpenSSL 3.x, 12 command families), blocking on Linux and Windows and again before every publish; zlint and pkilint on the publish profile.
- [x] **AI governance / HITL** — `draft_governance_issue`, the `governance_contract` + `draft_issue_workflow` prompts, `.github/ai-governance.json`, `.github/AGENT_RULES.md`, `verify:issue`, the fail-closed Claude Code guard hook; no network code path.
- [x] **Docs as code** — README, AGENTS.md / CLAUDE.md, `llms.txt`, `docs/AGENT_CONTRACT.md`, `docs/AI_GUIDE.md`, `docs/API_STABILITY.md`, `docs/KNOWLEDGE_BASE.md`, nine guides; `docs/assets/ecosystem.json` held by `npm run verify:docs`; the catalogue pinned by `tests/_fixtures/tool-shape.json`.
- [x] **Release integrity** — one gate (`scripts/gate.ts`, profiles fast / CI / publish, `--require-all`), the gate on Linux (Node 22 / 24), Windows and macOS, npm Trusted Publishing (OIDC) with provenance, a CycloneDX SBOM and a build attestation, SHA-pinned actions, harden-runner, CodeQL, Scorecard, dependency review, committed rulesets.

---

## Planned

### Blocked upstream

Everything below waits on a pkinative export; implementing it on raw primitives in the wrapper would contradict the faithful-thin-wrapper philosophy and reintroduce PKI logic in `src/`. Each item is a tracked refusal today, with its remedy in `describe_engine.refusals`.

- [ ] **Key generation** — pkinative generates nothing (its ADR 0001): there is no `generate_key` tool and there will be none until the engine ships one. Remedy: bring keys from an HSM, a KMS or `openssl genpkey`.
- [ ] **Writers for PKCS#8, PKCS#12, CRL, OCSP response and time-stamp response** — the engine has no writer for them (its ADR 0003), so the catalogue has no `create_crl`, `create_ocsp_response`, `create_timestamp_response`, `create_pkcs12` or `export_key`. Remedy: issue them with the CA, responder or TSA software (or OpenSSL) and verify them here.
- [ ] **DSA verification** — parsed and reported, never verified or signed (`PKI_REASON_SIGNATURE_NOT_CHECKED` / `UNSUPPORTED_KEY`); the wrapper follows the engine the day it verifies DSA through Web Crypto.
- [ ] **ML-DSA signing, SLH-DSA verification** — the engine verifies ML-DSA where the host can and signs with none of them (its ADR 0026); an ML-DSA signer key is `UNSUPPORTED_KEY`, and an SLH-DSA signature comes back as `PKI_REASON_SIGNATURE_NOT_CHECKED`.
- [ ] **RFC 5755 §5 attribute certificate validation** — the engine reads an attribute certificate and verifies one signature; it composes no validation (its ADR 0028): the issuer's path, the validity period, the holder binding, targeting and revocation are listed in `notChecked[]` by `verify_attribute_certificate_signature`. Remedy: `verify_certificate_chain` on the issuer certificate, and the validity window of `inspect_attribute_certificate` compared with your instant.
- [ ] **OCSP request signature verification** — the engine has no verb for it: `inspect_ocsp_request` reports what a signed request states and `signature.verified` is always `false`. Remedy: authenticate a requestor outside this server.
- [ ] **Request / response pairing** — nothing pairs an OCSP request with the response that answers it, or with a certificate, in one call. Remedy: compare `certIdHex` (`inspect_ocsp_request`, `create_ocsp_request`, `check_ocsp_status`) and the nonce yourself; for a time-stamp, `verify_timestamp` already takes the `request`.
- [ ] **A non-UTF-8 password** — JSON carries UTF-8 strings only; the engine's `password: Uint8Array` form cannot be expressed over MCP and stays unexposed.

### By design (CLI parity notes)

- **No `--config` equivalent** — pkinative-cli reads a configuration file for defaults; an MCP call carries every member of its arguments, and the host passes them, so there is nothing for a config file to supply. The nine operator knobs are the whole environment surface. Will not be added.
- **`resolve_oid encode` answers hex per OID, never an artefact** — the CLI's PEM-wrapped OID is `encode_asn1 { spec: { type: 'oid', value }, encoding: 'pem', label }` here; `decode_asn1 reencode`, `create_ocsp_request` and `create_timestamp_request` take `label` for their PEM artefacts, and `resolve_oid decode` takes `input` (pem / derBase64 / path) as an alternative to `hex`.

### Next

- [ ] **Automated MCP registry publication** — publishing `server.json` to the MCP registry is a manual maintainer step after the npm publication; move it into the publish workflow (the gate already validates `server.json` offline against the vendored schema).
- [ ] **`harden-runner` from audit to block mode** — the `guard` job of `publish.yml` blocks already; switch the other Linux jobs to `egress-policy: block` with an allow-list once the audited egress is known (the Windows and macOS legs run it in audit mode).
- [ ] **A stricter agent guard** — `.claude/hooks/guard.mjs` catches the usual spellings of a push, a tag or a publication, not every one (another binary name, `node -e`, `gh workflow run`); widen it, and keep the allow-list of `.claude/settings.json` free of any pattern that can run a program.
- [ ] **Certificate linters on every CI leg** — zlint and pkilint run on the publish profile today; a pinned install on the `interop` legs would make `lint:certs` a required check.
- [ ] **Transport-layer fuzz** — the fixed cases are pinned (`tests/cli-stdio.test.ts`, `tests/http-hardening.test.ts`, `tests/http-modern.test.ts`); still open: a seeded generator of random frame mutations (the shape of `tests/_fuzz.ts`) over both transports — the seeded suite and the ClusterFuzzLite targets both stop at tool arguments.
- [ ] **Clean Code, tier B (with pdfnative-mcp and zipnative-mcp)** — one handler skeleton over `parseInput` / `createParseContext` / `withDiagnostics` (35 to 40 handlers repeat it); split the functions over 50 lines (`src/cli.ts` `main`, `encodeFromSpec`, `createCertificateTool`, `signCmsTool`, …); phrase helpers for the `text()` formatters (byte-identical texts); typescript-eslint `strictTypeChecked`; lower the ESLint ratchet of `eslint.config.js` toward complexity 10 and 50 lines. Kept by design: the JSON Schema / Zod twins, the codes at the boundary, the silent `catch` of the best-effort cache and of the sandbox, the audit ids in comments (they link the code to its regression test).
- [ ] **The signed producers refuse key material too** — `encode_asn1` and `encode_x509_structure` refuse key material anywhere in what they produce (round 4). `create_certificate` and `create_csr` still embed the caller's own bytes from `extensions.raw` and the SKI / AKI hex. Run the same `refuseSecretContent` over the bytes they sign, for one rule across every producer.
- [ ] **Upstream findings** — file the engine-side observations recorded in the guides through `draft_governance_issue` (human-submitted).

### Deferred (CI)

- [ ] **Mutation testing** — the suite is held by coverage thresholds and the seeded fuzz; no mutation run measures what the assertions would miss.
- [ ] **Benchmarks** — no job measures the latency of a tool call or the cost of `tools/list`; the only size held today is the catalogue budget.
- [ ] **Deno and Bun jobs** — CI runs Node.js only, the runtime `engines.node` names; a job per runtime would say whether the stdio server and the engine's Web Crypto calls behave the same there.

### Long-term

- [ ] **Resource subscriptions** — `resources/subscribe` on the sandbox listing once hosts consume it.
- [ ] **Per-tool HTTP streaming** — MCP 2026-07-28 still has no partial `structuredContent` envelope (results are `resultType: 'complete'` only), so a large CMS message or CRL report stays single-shot; the token-frugal projections are the mitigation.
- [ ] **Larger inline envelopes behind an operator switch** — the inline caps (128 MiB in, 50 MiB out, 64 KiB hex) are host-friendly defaults; an opt-in ceiling could raise them for hosts that can carry more.

---

## How to influence the roadmap

- **Feature requests:** [open an issue](https://github.com/Nizoka/pkinative-mcp/issues/new?template=feature_request.md) — or let an agent draft one with `draft_governance_issue` and submit it yourself.
- **Pull requests:** community contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Engine features:** open them on [Nizoka/pkinative](https://github.com/Nizoka/pkinative/issues); the wrapper follows the engine within a minor.
- **Sponsorship:** it funds the maintenance and buys neither support nor priority — see [SUPPORT.md](SUPPORT.md).
- **Discussion:** weigh in on the [open milestones](https://github.com/Nizoka/pkinative-mcp/milestones).
