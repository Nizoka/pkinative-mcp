# API Stability — pkinative-mcp

> Stability charter for the **tool API** (tool names, input/output schemas, error codes, runtime semantics, the bytes of the artefacts).
> The server binary itself follows standard SemVer for npm releases.

---

## 1. Versioning

Every tool emits `_meta.apiVersion` in the `tools/list` response.

Current value: **`1.1.0`** (stable; `TOOL_API_VERSION` in `src/version.ts`). It was `1.0.0` in the first release and moved once, with the release that added four tools and inherited one engine error code — both minor changes under §3; §5 gives the rationale.

The tool API version is **independent of the npm release version**.
Server releases that ship only documentation, refactoring, or non-breaking ergonomic improvements (richer descriptions, additional `_meta.examples`, new optional output fields) **do not** bump `_meta.apiVersion`.

A bump of `_meta.apiVersion` happens **only** in the cases listed in §3 — and whenever a cached response would become unsafe to serve: the response-cache key is namespaced by `TOOL_API_VERSION`, the package version, the engine version, the Node.js version and the three operator ceilings, so a bump invalidates every entry, a verdict that depends on the host's Web Crypto is never served to another runtime, and an answer computed under a looser ceiling is never served under a tighter one.

> **MCP protocol alignment.** The tool API version above is orthogonal to the MCP
> wire-protocol revision. The server runs on the MCP TypeScript SDK v2
> (`@modelcontextprotocol/server` ^2.0.0) and speaks **MCP 2026-07-28** — stateless
> serving, `server/discover`, `resultType`, `ttlMs` / `cacheScope` cache hints, the `_meta`
> `serverInfo` envelope, `Mcp-Method` / `Mcp-Name` headers over HTTP — with automatic
> fallback to the legacy `initialize` handshake for `2025-11-25`, `2025-06-18`,
> `2025-03-26`, `2024-11-05` and `2024-10-07` clients on both stdio and HTTP
> (`tests/protocol-revisions.test.ts`, `tests/stdio-modern.test.ts`, `tests/http-modern.test.ts`).
> The `tools/call` payload (`content`, `structuredContent`, `isError`) is identical on both
> paths. Tool schemas are JSON Schema **2020-12**, `serverInfo` advertises `title` +
> `description` + `websiteUrl`, and input-validation failures are returned as
> tool-execution errors (`isError: true`) — none of which affect `_meta.apiVersion`.
>
> **Protocol-level error codes, outside the §2 matrix:** `resources/read` on an unknown URI
> answers the JSON-RPC error code **`-32602`** (Invalid params), which the 2026-07-28
> specification mandates for resource-not-found on every protocol revision (the
> `UNKNOWN_RESOURCE` code is carried in the message); `tools/call` naming a tool that does
> not exist is a JSON-RPC **`-32602`** protocol error with the message
> `[UNKNOWN_TOOL] Unknown tool: <name>`, because the specification classifies unknown tools
> as protocol errors and reserves `isError` for execution failures (the in-process
> `callToolDirect` helper keeps returning `isError`). `UNKNOWN_TOOL` is a message marker,
> never a `ToolError` code.
>
> **Output-schema conformance:** `structuredContent` always validates against the tool's
> `outputSchema` — a 2026-07-28 MUST — including `verbosity: 'summary'` and `fields`
> projections and file mode. To make that true the read and verdict tools declare
> **projectable** output schemas (`projectableOutputSchema` in `src/tools/_definition.ts`):
> every property optional, no `required`, `additionalProperties: false` kept, and the
> summary-only scalars (`reasonCodes`, `diagnosticCount`, `serialNumberHex`, `extensionKinds`,
> `signatureValid`, `structuralReasonCodes`, `failingReasonCodes`, `signatureVerdicts`, …)
> declared. Default (`'full'`) output is unchanged; only the schema metadata is relaxed
> (`tests/schema-conformance.test.ts`, SDK Ajv 2020-12 validator, every `_meta.examples[].input`
> validated against its `inputSchema` too).
>
> **Transport facts that are SDK behaviour:** on **stdio**, a request sent before
> `initialize` is dropped without a reply (the specification requires the client to
> initialise first), and JSON-RPC **batch arrays** (2025-03-26) are not accepted on stdio —
> they are accepted over HTTP. Input schemas declare **no `$schema` keyword** by policy:
> MCP ≥ 2025-11-25 defaults to JSON Schema 2020-12, and some hosts forward `inputSchema`
> verbatim to LLM function-calling APIs that reject unknown keywords. Likewise there is no
> `$ref` / `$defs` (`tests/schema-lockstep.test.ts`), which is why every shared fragment —
> the PKI input, the signer, the trust fragment, the parse fragment with its 22 named
> limits, the projection inputs, the diagnostics report — is repeated inline, and
> `tools/list` weighs **440,850 bytes**, under a **448 KiB budget** enforced by
> `scripts/tool-shape.ts --check` (gate step `verify:tool-shape`, §5).

---

## 2. What is covered

| Surface | Scope |
|---------|-------|
| Tool **name** | Stable. Renaming a tool is a major bump. |
| Required **input fields** | Stable. Removing or renaming is a major bump. |
| Required **output fields** | Stable. Removing or renaming is a major bump. |
| Field **types** (string/number/bool/enum) | Stable. Narrowing accepted values is a major bump. |
| **Wrapper error codes** (the 21 `code` values of `src/wrapper-codes.ts`) | Stable. Removing or renaming is a major bump. |
| **Engine codes** (58 `PKI_*` errors, 43 `PKI_REASON_*` reasons, 111 `PKI_DIAG_*` diagnostics) | Passed through verbatim from pkinative's frozen vocabulary (`errors.json`, `reasons.json`, `diagnostics.json` under `src/data/pkinative/`, vendored from the v1.1.0 tag; removal or renaming is semver-major upstream, addition semver-minor). The class table of `src/pki-errors.ts` is typed `satisfies Record<PkiErrorCode, …>`: an engine minor that adds a code fails `tsc` here instead of leaking as `ENGINE_ERROR`. |
| `data.errorClass` (the 10 classes), `data.engineError` and `data.remedy` | Stable classes; `engineError` is the name of the engine class that raises the code, present on every `PKI_*` error result — also, since tool API `1.1.0`, when the wrapper raises the code itself. The remedy wording is not covered. |
| **Artefact bytes** for deterministic inputs | Stable (§5, the determinism promise). Changing them is a major bump. |
| `_meta.examples` | **Not** covered. May change at any time (at most two per tool; every one is executable against its `inputSchema`). |
| `description` strings, `serverInfo.instructions`, prompt texts | **Not** covered. May be reworded at any time — the `tools/list` *wording* is outside the structural charter; tool-result `structuredContent` defaults are inside it. |
| `tools/list` **structure** (types, enums, bounds, defaults, `required`, `additionalProperties`, annotations, example count) | Covered, and enforced by two gates. *Drift:* `scripts/lib/tool-shape.ts` fingerprints the catalogue with every description string stripped; `tests/catalogue-parity.test.ts` and the gate step `npm run verify:tool-shape` compare it with `tests/_fixtures/tool-shape.json` — any structural change is a deliberate `npm run build && npx tsx scripts/tool-shape.ts --write` refresh reviewed under §3 / §5. *Compatibility:* the frozen **published 1.0.0** catalogue, `tests/_fixtures/tool-shape.v1.0.0.json`, is created at the release commit and never regenerated; the live catalogue must stay a superset of it (`tests/catalogue-superset.test.ts`, whose list of accepted deltas is empty) — no tool, input property, enum value or default removed, no `required` added, no `additionalProperties` tightened, no numeric / length bound made stricter (`.github/AGENT_RULES.md`, "What agents must NOT do"). |
| Schema **`default`** values | Documented; changes are minor unless they alter produced bytes silently. |
| Unknown input keys | Rejected with `VALIDATION_ERROR` at every nesting level (Zod `z.strictObject`), exactly as the published `additionalProperties: false` declares. |
| Annotations (`readOnlyHint`, `idempotentHint`, `destructiveHint`, `openWorldHint`) | Hints, part of the fingerprint but not of the §3 matrix; `openWorldHint` is always `false` (no network code path exists). |

---

## 3. Bump rules

### Patch (`1.0.x`)
- New optional output fields added to existing tools (additive only).
- Looser input validation (e.g. accept a previously rejected payload).
- Internal hardening or cache changes that do not alter response shape.
- Documentation, examples, and description refreshes.
- A new `PKI_DIAG_*` diagnostic reported by an engine patch (diagnostics are additions-only upstream and never errors here).

### Minor (`1.x.0`)
- New tool added.
- New optional input field with a backward-compatible default.
- New value added to an existing enum (when older clients can safely ignore it).
- A new wrapper code, or a new `PKI_*` / `PKI_REASON_*` code inherited from an engine minor (additive; the contract's §6 gains a row).

### Major (`x.0.0`)
- Tool removed or renamed.
- Required field added or removed.
- Field type narrowed or semantics changed.
- Wrapper code removed, renamed, or repurposed; an engine code removed upstream.
- Default value change that alters produced byte output for the same input.
- **The bytes `create_certificate`, `create_csr`, `sign_cms`, `amend_cms`, `create_ocsp_request`, `create_timestamp_request`, `encode_asn1` or `encode_x509_structure` write for deterministic inputs changing** — a fixture key, a pinned instant, an explicit serial / nonce (`.github/AGENT_RULES.md` rule 5; the sample baseline of §5 is the evidence).
- A security default weakened (a cap or ceiling raised by default, SHA-1 accepted, a legacy PKCS#12 scheme opened) — never without an explicit human decision, and never silently.

---

## 4. Deprecation policy

When a tool, field or error code is scheduled for removal:

1. Mark it deprecated in `description` and in this document.
2. Keep it functional for **at least one minor release** before removal.
3. Provide a migration note in the next `release-notes/vX.Y.Z.md`.
4. Drop only on the next major bump.

---

## 5. Per-tool stability matrix

All 38 tools are at `_meta.apiVersion = '1.1.0'` and are considered **stable** — the 34 of the first release, and the four that tool API `1.1.0` adds (`inspect_attribute_certificate`, `verify_attribute_certificate_signature`, `inspect_ocsp_request`, `inspect_timestamp_request`):

`convert_pem`, `resolve_oid`, `compute_fingerprint`, `decode_asn1`, `encode_asn1`,
`inspect_certificate`, `create_certificate`, `encode_x509_structure`, `decode_extension`,
`check_certificate_name`, `check_certificate_purpose`, `inspect_csr`, `create_csr`,
`inspect_attribute_certificate`, `verify_attribute_certificate_signature`,
`verify_certificate_chain`, `build_certificate_path`, `validate_certificate_path`,
`inspect_crl`, `check_crl_revocation`, `create_ocsp_request`, `inspect_ocsp_request`,
`inspect_ocsp_response`, `check_ocsp_status`, `sign_cms`, `verify_cms`, `inspect_cms`,
`amend_cms`, `create_timestamp_request`, `inspect_timestamp_request`, `inspect_timestamp`,
`verify_timestamp`, `inspect_private_key`, `inspect_pkcs12`, `open_pkcs12`,
`describe_engine`, `explain_code`, `draft_governance_issue`.

> **v1.0.0 rationale:** the first release, on the engine's first frozen API (294 exported
> names: 117 at runtime, 177 type-only). Every one of those 117 was reached by a named tool,
> and the engine surface deliberately not exposed as a tool input —
> `ExternalSigner.produceSignature` (executable code cannot cross JSON-RPC),
> `PkiParseOptions.onDiagnostic` (always installed), `password: Uint8Array` (JSON carries
> UTF-8 only), the raw `der` / `tbsDer` / `valueDer` echoes, the types — was, and is,
> enumerated with its rationale by `describe_engine.unexposed`. The catalogue mirrored the
> command groups of the CLI's first release, so an agent that knows one surface reads the other.
>
> **v1.1.0 rationale:** the engine minor, pkinative 1.1.0 (329 exports: 121 runtime exports
> and 208 type-only exports), and what follows from it. Every one of the 121 is reached by a
> named tool (`tests/coverage-matrix.test.ts`); `docs/data/core-exports.json` — vendored from
> pkinative-cli 1.1.0, whose `via` member names the CLI command that reaches each export —
> maps the same surface to the CLI's 19 command groups. What moved, and why none of it is a
> breaking change under §3:
>
> | Change | §3 class | Why it is not breaking |
> | --- | --- | --- |
> | Four tools: `inspect_timestamp_request`, `inspect_ocsp_request`, `inspect_attribute_certificate` (read), `verify_attribute_certificate_signature` (verdict) — the tools of the four runtime exports the engine adds | Minor: new tool | Nothing existing is renamed or removed, and the 34 keep their relative order in `tools/list`: each new tool is inserted after its sibling in its group. |
> | One engine error code, `PKI_X509_ATTRIBUTE_MALFORMED` (class `parse`), and fourteen `PKI_DIAG_*` diagnostics (nine of them `PKI_DIAG_AC_*`) | Minor: a code inherited from an engine minor; diagnostics are additions-only | The new error code is raised only where an attribute certificate is read, by the two new attribute-certificate tools. A diagnostic is a row of `diagnostics[]`, an error only under `strict: true`. |
> | `describe_engine.limitGuards` (what each of the 22 limits bounds, with its CWE); the per-key descriptions of the shared `limits` input now state the default only | Patch: a new optional output member; description strings are not covered (§2) | No type, bound, default or `required` of `limits` changed: the fingerprint of §2 strips descriptions. |
> | `_meta.error.data.engineError` and `data.errorClass` on every `PKI_*` code the wrapper raises itself (`PKI_PEM_UNEXPECTED_LABEL`, `PKI_X509_SPKI_INVALID`, `PKI_LIMIT_EXCEEDED`, `PKI_KEY_ENCRYPTION_UNSUPPORTED`, `PKI_CRYPTO_DECRYPTION_FAILED`, `PKI_STRICT_DIAGNOSTIC`) | Patch: new optional output fields | Additive members of `data`; the codes and their classes are unchanged. |
> | The one-line text of an artefact result in `encoding: 'hex'` says where the bytes are (`structuredContent.hex`, or `structuredContent.artefact.hex` for a `decode_asn1` re-encoding) and that no resource block follows | Not covered (the text of a result is wording) | `structuredContent` and the content blocks are unchanged. |
> | `strict: true` is honoured by the engine inside its compositions: `verify_certificate_chain`, `verify_cms`, `verify_timestamp`, `check_crl_revocation`, `check_ocsp_status`, `open_pkcs12`, a PKCS#12 signer | An observable change of an opt-in input, stated here on purpose | The transport form is the documented one — `isError` `PKI_STRICT_DIAGNOSTIC`, never `valid: false` — and the default (`strict` absent) is untouched. What changes: `verify_timestamp { strict: true }` escalated no warning before and now refuses at the first one (an OpenSSL-made token carries `PKI_DIAG_CMS_SET_NOT_SORTED`); `verify_cms` no longer parses the message a first time to emulate the refusal. A caller that passed `strict: true` asked for exactly this refusal. |
> | `verify_cms` lists the diagnostics the engine raises inside its composition (the signer's chain, its revocation evidence, an embedded time-stamp), as the other verdict tools did in 1.0.0 | Diagnostics are additions-only | `diagnostics[]`, `diagnosticCounts` and the summary `diagnosticCount` can be larger for the same input; `valid` and `reasons[]` are unchanged, and a diagnostic is an error only under `strict: true`. |
> | ML-DSA-44 / 65 / 87 signatures are verified where the host Web Crypto has the algorithm (Node.js 24.7 and later; `describe_engine.capabilities.node` reports the running version) | Semantics widened by the engine minor, never weakened | A verdict that carried `PKI_REASON_SIGNATURE_NOT_CHECKED` for an ML-DSA signature can now be `valid: true` or carry `PKI_REASON_SIGNATURE_INVALID` on such a host; elsewhere it is unchanged, and never a false valid. Nothing signs with ML-DSA: such a signer key is the wrapper code `UNSUPPORTED_KEY`. The key kinds reported gain `ml-dsa-44` / `-65` / `-87`, `slh-dsa-*` and `ml-kem-512` / `768` / `1024`, values of a string member that is not an enum. |
> | A malformed SLH-DSA or ML-KEM public key (a wrong length), reported `kind: 'unknown'` in 1.0.0, is refused `isError` `PKI_X509_SPKI_INVALID` — a tightening of the engine minor, passed through verbatim | An input 1.0.0 accepted is now refused: declared here on purpose (release note, Inherited and Upgrade 3) | Such a key cannot be a key of its algorithm, so no conforming certificate or request is affected; the code and its class are the engine's, already in the vocabulary of 1.0.0. |
> | Key material is refused wherever it sits — at any offset of a sandbox file, a `content.path` / `data.path` or a `decode_asn1` input, inside a PEM block under any label, under any per-call `limits` — and a time-stamp request, response or token is no longer taken for an encrypted key | Security fix (a refusal that could be bypassed), declared here on purpose; the time-stamp half is looser validation (§3 patch) | Only inputs that hold private-key material are newly refused, with the existing `SECURITY_VIOLATION`; no default response, verdict or artefact byte of an input without a key changes. Files 1.0.0 refused by mistake (time-stamp objects) are now listed, served and accepted. |
> | The `uri` of an inline artefact's embedded `resource` block is `ni:///sha-256;<base64url>?ct=<mime>` (RFC 6920, the name of the delivered bytes) instead of a `data:` URI repeating them | A content-block identifier, not `structuredContent` (§2) | `blob` / `text`, `mimeType`, `structuredContent` and the artefact bytes are unchanged; a client that decoded the bytes out of the `uri` reads `blob` / `text`, the documented member since 1.0.0 |
> | `create_timestamp_request` takes `dataHex` (exclusive with `data` and `digestHex`); `inspect_timestamp_request` reports `imprintAlgorithm` (report and summary); `INVALID_EXTENSION` carries `data.remedy` when the other encoding writes the extension | Minor: a new optional input; patch: a new optional output member | Every 1.0.0 call is accepted and answered as before; nothing became required |
> | HTTP: Host / Origin / bearer refusals happen before the body is read (the connection is closed); a malformed request target is 400 (was 500); bodies held at once above 512 MiB are 503 + `Retry-After`; `[::1]` is served beside `127.0.0.1`; a `resources/read` URI with a malformed percent-encoding is `-32602` (was `-32603`) | Transport hardening and error classes corrected | The same requests are refused with the same status (401 / 403 / 413); only an error the server mis-classed moves to the client's class |
> | `_meta.examples` carry no password (they rely on `PKINATIVE_MCP_PASSWORD`) | Not covered (§2) | The example count and every schema are unchanged |
> | `engines.node` moves from `>=22` to the engine's own range, `^22.22.2 \|\| ^24.14.1 \|\| ^25.8.2 \|\| >=26.0.0` | A package constraint, outside the tool API | The engine never supported what the range now leaves out (a 22 below 22.22.2, 23, a 24 below 24.14.1, 25.0 – 25.8.1): the first release installed there and answered `describe_engine.capabilities.nodeFloorSatisfied: false`. The package now declares the range of its engine; the member is unchanged. |
>
> The frozen catalogue of the first release, `tests/_fixtures/tool-shape.v1.0.0.json`, is still
> a subset of the live one: every tool, input property, enum value and bound it holds is still
> accepted, nothing became required, no annotation flipped (`tests/catalogue-superset.test.ts`,
> no accepted delta). The second half of the proof is `npm run compat:previous`
> (`scripts/run-compat.ts`, the `compat-previous` CI job): the test suite of the previous tag,
> exactly as tagged, runs against the current sources, and every assertion it no longer holds
> is named with its reason in `tests/compat/allow-1.0.0.json` — each one a test of the
> repository tree, or a pinned count or list that an addition moved; none is a changed default.
>
> **Catalogue budget (448 KiB).** `tools/list` measures 440,850 bytes and
> `serverInfo.instructions` 6,161 bytes (431,641 and 5,469 in the first release, for 34 tools);
> `scripts/tool-shape.ts --check` fails above
> 448 KiB / 8 KiB and when `declared.toolsListBytes` of `docs/assets/ecosystem.json` drifts
> more than 2 % from the measurement. The budget is 448 KiB where
> pdfnative-mcp budgets 320 KiB for its catalogue, because the shared fragments ride on many
> tools and are never `$ref`-ed: the `limits` input with its 22 named limits on 35 tools,
> the PKI input on 76 schemas, the signer on 4 tools, `trustAnchors` on 5, the projection
> inputs on 29, the diagnostics report on 35 output schemas. Their descriptions are kept terse on
> purpose — the long form lives in `describe_engine` (`limitGuards` for the limits: with the
> 22 per-key descriptions reduced to their default, four more tools add 7,938 bytes to the
> catalogue), `serverInfo.instructions`, the
> prompts and [AGENT_CONTRACT.md](AGENT_CONTRACT.md). Raising the budget is a deliberate
> change reviewed here, never a side effect.
>
> **The determinism promise.** With `PKINATIVE_MCP_AT` or a per-call instant pinned, an
> explicit `serialNumber` / `nonce` and a deterministic signer, an artefact is a pure
> function of its inputs: the same `sha256` on every host and every run. What that covers,
> per signature family:
>
> | Producer | Deterministic when | Why not otherwise |
> | --- | --- | --- |
> | `create_certificate`, `create_csr` | Ed25519 or RSA PKCS#1 v1.5 signer, `serialNumber` explicit, `notBefore` pinned | ECDSA and RSA-PSS draw a fresh random per signature (Web Crypto does not implement RFC 6979); `serialNumber: 'random'` is 127 bits from `node:crypto` |
> | `sign_cms` | Ed25519 or RSA PKCS#1 v1.5 signer, `signingTime` pinned or `'none'` | ECDSA / RSA-PSS randomised; a wall-clock `signingTime` |
> | `amend_cms` | always (the input bytes and the attribute / token are the inputs) | — |
> | `create_ocsp_request`, `create_timestamp_request` | `nonce` explicit (or omitted) | `nonce: 'random'` (16 bytes / 63 bits from `node:crypto`) |
> | `encode_asn1`, `encode_x509_structure`, `convert_pem`, `decode_asn1 reencode` | always | — |
>
> The evidence is the sample baseline: `npm run test:generate` drives the built server under
> `TZ=UTC` with every operator variable scrubbed, then `PKINATIVE_MCP_AT=2027-01-01T00:00:00Z`
> and a temporary sandbox holding the 52 TEST-ONLY fixtures (OpenSSL-made but for the three attribute certificate files, which pkinative-cli's fixture script builds), and `npm run verify:samples` holds
> the **109 samples** to `tests/_fixtures/samples.sha256.json` in the mode the generator
> recorded per sample (`scripts/lib/sample-fingerprint.ts`): **12 in `bytes` mode** (SHA-256 of
> the file — Ed25519 / RSA PKCS#1 artefacts, requests, encodings, PEM re-encodings), **2 in
> `tbs` mode** (SHA-256 of the first element of the outer SEQUENCE — the TBSCertificate /
> CertificationRequestInfo of an ECDSA or RSA-PSS artefact, whose signature value cannot
> repeat but whose signed part is a pure function of the inputs) and **91 in `semantic` mode**
> (SHA-256 of the canonical JSON of `structuredContent` without the volatile members
> `evaluatedAt`, `sha256`, `sizeBytes`, `filePath`, and with the host members neutralised —
> the Node version and the platform `describe_engine.capabilities` probes and
> `draft_governance_issue` records, so the baseline made on one machine holds on every CI
> runner — every read / verdict result, and a
> randomised CMS whose SignerInfo cannot be cut out by position). The baseline is a chain:
> each entry records the release whose output it is (`since`), an unchanged entry keeps it,
> and `--update` is used only with a rebaseline declared in the release note. The OpenSSL
> corpus adds the second proof: 13 of its 23 conformant entries claim `deterministic: true`
> and are produced twice by `npm run corpus:pki`; `npm run validate:pki` holds the two
> digests equal.
>
> **Engine lock-step.** The package pins `pkinative ^1.1.0`. An engine patch or minor is
> accepted by `npm ci` only when it keeps the frozen vocabularies (`scripts/build-code-tables.mjs --check`,
> gate step `code-tables`, regenerates `src/data/pkinative/code-tables.ts` from the vendored
> registries; `docs/data/*.json` are byte-identical mirrors, held by the `engine-data-parity`
> rule of `npm run verify:docs` and `tests/coverage-matrix.test.ts`); a code the engine adds
> fails the type check until the class table, the contract's §6 and `explain_code` follow.
> An engine change to the bytes of a deterministic artefact is a rebaseline declared in the
> release note and, per §3, a major bump of this server.

---

## 6. Reporting a breaking change

If you believe a change in a release silently broke a stable contract, please open an issue with:
- the affected tool name,
- the input that worked previously,
- the new response or error,
- the previous release version where it worked.

We treat unintended breaking changes as bugs and fix them in a patch release. A changed
`sha256` of a deterministic artefact is a breaking change even when every reader still
accepts the bytes.
