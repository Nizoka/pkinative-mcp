# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] – 2026-12-05

The engine alignment release: the MCP server for
[pkinative v1.1.0](https://github.com/Nizoka/pkinative/blob/main/release-notes/v1.1.0.md).
**38 tools** (34 + four readers) reach **121 / 121** runtime exports of the engine;
the vendored vocabularies move to 58 `PKI_*` error codes, 43 `PKI_REASON_*` reasons
and 111 `PKI_DIAG_*` diagnostics. No breaking change: every 1.0.0 input is still
accepted, the catalogue frozen at 1.0.0 is a subset of this one, and the
deterministic artefacts are byte-identical. `tools/list` carries four more tools in
440,850 bytes (431,641 for 34 tools in 1.0.0), still under the 448 KiB budget.

### Added

#### New tools
- **feat(tool): inspect_timestamp_request** — the RFC 3161 §2.4.1 report of a TimeStampReq: message imprint, policy, nonce (decimal), `certReq`, extensions (`parseTimeStampRequest`).
- **feat(tool): inspect_ocsp_request** — the RFC 6960 §4.1 report of an OCSPRequest: every CertID with `certIdHex`, the requestor name as stated, `nonceHex`, the extensions and, for a signed request, the algorithm and certificates it carries; `signature.verified` is always `false` (`parseOcspRequest`).
- **feat(tool): inspect_attribute_certificate** — the RFC 5755 report of an attribute certificate: holder, issuer, validity, attributes, extensions; `authInfo` reported by size only (`parseAttributeCertificate`).
- **feat(tool): verify_attribute_certificate_signature** — one signature check against the issuer certificate the caller brings; the verdict states `scope: 'signature-only'` and lists in `notChecked[]` what RFC 5755 §5 asks beyond it (`verifyAttributeCertificateSignature`).

#### Engine 1.1.0 surface
- **feat(engine): post-quantum verification** — ML-DSA-44/65/87 signatures are verified wherever the host Web Crypto has the algorithm (Node.js 24.7 and later); elsewhere `verify_certificate_chain` answers `PKI_REASON_SIGNATURE_NOT_CHECKED` and a one-signature check (`inspect_certificate` with `checkSelfSignature`, a link of `validate_certificate_path`) is refused with `PKI_CRYPTO_KEY_UNSUPPORTED`, never a false `valid`. Key kinds `ml-dsa-44/65/87`, `slh-dsa-*` and `ml-kem-512/768/1024` are reported.
- **feat(engine): `strict` inside the compositions** — `verify_certificate_chain`, `verify_cms`, `verify_timestamp`, `check_crl_revocation`, `check_ocsp_status`, `open_pkcs12` and a PKCS#12 signer now pass `strict` to the engine, which decides; the transport form is the one of 1.0.0 (`isError` `PKI_STRICT_DIAGNOSTIC`).
- **feat(engine): vocabularies** — `PKI_X509_ATTRIBUTE_MALFORMED` (class `parse`) and 14 diagnostics (`PKI_DIAG_SPKI_ALGORITHM_UNRECOGNISED`, `PKI_DIAG_KEY_USAGE_KEY_ALGORITHM_MISMATCH`, three `PKI_DIAG_OCSP_*` on requests, nine `PKI_DIAG_AC_*`), served by `explain_code` and `describe_engine`.
- **feat(tool): describe_engine.limitGuards** — what each of the 22 limits bounds, with its CWE, served once; the per-key descriptions of the shared `limits` input carry the default only.
- **feat(data): `_meta.error.data.engineError` and `errorClass`** on every `PKI_*` code the server raises itself, as on the codes the engine raises ([#19]).

#### Examples, tests, conformance
- **feat(examples):** six examples for the new tools (95 in all); an example may assert its verdict with `expectValid` ([#25]).
- **test(fixtures):** ten TEST-ONLY fixtures copied byte for byte from pkinative-cli 1.1.0 (attribute certificates, a signed OCSP request, ML-DSA / SLH-DSA / ML-KEM certificates, an ML-DSA key plain and encrypted): 52 files.
- **test(fuzz):** eleven coverage-guided targets under `fuzz/` (ClusterFuzzLite + Jazzer.js, non-blocking workflow), each also run over its seeds on every test run.
- **test(compat):** `npm run compat:previous` runs the 1.0.0 test suite against the current sources; every excluded test is named with its reason in `tests/compat/allow-1.0.0.json`.

#### Repository
- **feat(release): `docs/assets/surface.json`** — the machine-readable surface of the release (lists, counts, delta against 1.0.0), written by `npx tsx scripts/build-surface.ts --write` and held by the `surface-sync` rule ([#29]). The catalogue of this release is frozen as `tests/_fixtures/tool-shape.v1.1.0.json`: the superset gate holds every later 1.x release to it.
- **docs(readme): terminal demo** — `docs/assets/demo.gif`, rendered from three real `tools/call` frames against the built server (`npm run demo:gif`).
- **docs(funding):** GitHub Sponsors, Plika and a Bitcoin address in `.github/FUNDING.yml`, `funding.json`, `package.json`, the README and SUPPORT.md, held by the `funding` rule (bech32 checksum included) ([#22]).
- **docs(security):** `docs/.well-known/security.txt`; contacts are `security@pkinative.dev` and `hello@pkinative.dev`.

- **feat(create_timestamp_request): `dataHex`** — the data to stamp as hex (≤ 64 KiB), exclusive with `data` and `digestHex`: the signature value `inspect_cms` gives goes in unchanged, so a counter time-stamp needs no hashing or re-encoding by the agent.
- **feat(inspect_timestamp_request): `imprintAlgorithm`** — the imprint algorithm spelt as `create_timestamp_request` takes it (`'SHA-256'`, beside the engine's `hashAlgorithm: 'sha256'`), in the report and the summary.
- **feat(stdio): answers before exit** — when its input ends, the stdio server answers the requests it already accepted (within 60 s) before it exits: `node dist/cli.js < requests.jsonl` gets every answer (three of six could be lost). SIGINT / SIGTERM give them 5 s.
- **feat(http): IPv6 loopback** — the HTTP transport also listens on `[::1]` where the host has it, so `http://localhost:<port>/mcp` works where `localhost` resolves to `::1` first.
- **examples:** `create-timestamp-request-counter-signature` (`dataHex`), `verify-timestamp-strict` (`strict: true` inside a composition → `PKI_STRICT_DIAGNOSTIC`), `describe-engine-limit-guards` (`fields: ['limitGuards']`).

### Changed

- **artefacts: one copy of the bytes** — the `uri` of the embedded `resource` block is the RFC 6920 name of the delivered bytes, `ni:///sha-256;<base64url>?ct=<mime>`, instead of a `data:` URI that repeated the whole `blob` / `text`: an inline artefact response is about half the size. `blob` / `text` are unchanged; read the bytes there, as before.
- **catalogue: no password in `tools/list`** — the `_meta.examples` of `create_certificate`, `create_csr`, `inspect_pkcs12`, `inspect_private_key`, `open_pkcs12` and `sign_cms` no longer carry the fixture password: they rely on `PKINATIVE_MCP_PASSWORD`, the channel an agent should use, and `tools/list` is held to the secret needle table like every other surface (the gate's `dist-probe` now checks the password too).
- **remedies:** `INVALID_EXTENSION` names the encoding that writes the extension asked for (`create_csr` with `outputPath: 'x.csr'` and the default PEM → `pass encoding:'der'`, `data.remedy`).
- **deps:** `pkinative` `^1.0.0` → `^1.1.0`; the five vendored registries re-vendored at the 1.1.0 tags ([#21]).
- **api:** `TOOL_API_VERSION` `1.0.0` → `1.1.0` (four tools, one output member, the engine vocabularies).
- **engines:** `node` is the engine's range, `^22.22.2 || ^24.14.1 || ^25.8.2 || >=26.0.0` ([#20]).
- **keys:** an unencrypted ML-DSA signer key is refused with `UNSUPPORTED_KEY` and a sentence that says why (it was reported as an RSA key without a scheme); an encrypted one has no `keyType` to give, and `KEY_TYPE_REQUIRED` says so.
- **verify_cms:** the diagnostics the engine raises inside the composition (the signer's chain, its revocation evidence, an embedded time-stamp) are listed, as the other verdict tools already did; `diagnostics[]` and `diagnosticCount` can be larger for the same input, the verdict is unchanged.
- **cache:** the key namespace of the opt-in response cache carries the Node.js version, so a verdict that depends on the host's Web Crypto is never served to another runtime, and the three operator ceilings, so an answer computed under a looser ceiling is never served under a tighter one.
- **ci:** Node 22 / 24 / 26 with single `windows` and `macos` jobs; a `workflow lint` job (zizmor, actionlint, REUSE); `compat-previous`; a blocking `dependency-review`; OSV-Scanner; `publish.yml` split into guard / build / publish / attest with three SBOMs (runtime SPDX and CycloneDX, build toolchain) and `SHA256SUMS`; `harden-runner` on macOS too; every action at the commit the sibling repositories pin. `node-current.yml` is removed. The required contexts are in `.github/rulesets/main.json`.
- **agents:** the always-loaded agent context is cut down (CLAUDE.md, AGENTS.md, `llms.txt`, the Copilot instructions); area rules load by path.
- **refactor: Clean Code, tier A** — the tool modules no longer import each other: the helpers several tools share live in domain modules (`src/certificates.ts`, `src/ocsp.ts`, `src/cms.ts`, `src/pem-labels.ts`, `src/attribute-certificates.ts`, `src/asn1-tags.ts`, `src/walk.ts`), held by `tests/architecture.test.ts`; one bounded walk serves every cache gate; `loadCertificate` replaces 19 load-then-parse pairs; repeated bounds are named constants; an ESLint ratchet (`max-depth` 4, `max-params` 5, `complexity` and `max-lines-per-function` at today's worst) stops any new function from getting worse. No response, message or schema changed (`verify:tool-shape`, `verify:samples`).
- **dev-deps:** `vitest` and `@vitest/coverage-v8` `^4.1.12`, `typescript-eslint` `^8.74.0`, `pyasn1` 0.6.5 in the linter requirements.

### Fixed

- **fix(http): the guards run before the body (A3-001)** — `Host` / `Origin` and the bearer token were judged after the whole body (up to 256 MiB) had been buffered, so an unauthenticated or cross-origin caller made the server allocate it; they are now judged on the headers and the connection is closed. A declared `Content-Length` over the cap is 413 before reading; the bodies held at once share a 512 MiB budget (503 + `Retry-After`); the body is copied once instead of twice; the header (15 s), request (120 s) and keep-alive (5 s) timeouts are explicit. The test fixture runs the production listener instead of a copy of it.
- **fix(projection): no prototype key after a comma (A3-002)** — `fields: ['valid,__proto__']` passed the schema pattern (it judges each entry whole) and was split afterwards; it is `VALIDATION_ERROR`, as every prototype segment is, and the projection follows own keys only.
- **fix: client errors are client errors (A3-003)** — a `resources/read` URI with a malformed percent-encoding is `-32602` (it was an internal error, `-32603`); a malformed HTTP request target is 400 (it was 500).
- **fix(http): graceful shutdown (A3-004)** — SIGINT / SIGTERM let the requests in flight finish within 5 s; `process.exit` ran before `httpServer.close()` had completed.
- **fix(cache): atomic, least recently used (A3-005)** — entries are written to a temporary file and renamed into place; a hit stamps the access time, so the eviction is least recently used as documented (it was first written); the sweep runs when a running total passes the cap and re-measures every 64 writes or 30 s (other processes may share the directory), not on every write; the secret check looks as deep as the cache gate.
- **fix(resources): `resources/list` (A3-006)** — files are sniffed eight at a time and their size comes from the sniffed handle (one sequential read plus a second `stat` per file before).
- **fix(text): `data:` prefix (A3-007)** — a `data:…;base64,` prefix on a base64 input is stripped, as it always was; the error message, `SERVER_INSTRUCTIONS` and the documents said it was refused.
- **fix(text): hex-mode artefacts** — the result text of an artefact delivered as `encoding: 'hex'` says where the bytes are (`structuredContent.hex`, or `structuredContent.artefact.hex` for a `decode_asn1` re-encoding) and no longer announces a resource block; the other encodings are named in the same sentence ([#24]).
- **fix(remedies):** a structure handed to the wrong reader is answered with the tool that reads it — a response or a token given to `inspect_timestamp_request`, a response given to `inspect_ocsp_request`, an attribute certificate given as `issuer`; a link `validate_certificate_path` cannot check on this host names `verify_certificate_chain` and `checkSignatures: false`.
- **fix(text):** `inspect_private_key` no longer lists the kinds `x25519` and `x448`, which the engine never reports for a private key.
- **fix(prompts):** `open_keys_safely` no longer promises the algorithm of an encrypted key nor a certificates-only export ([#27]); `verify_before_trust` names `revocationEvidence`, the member the report carries ([#28]); `governance_contract` says three runtime dependencies ([#23]).
- **fix(examples):** `create-certificate-issue-leaf` issues from the test Ed25519 root and its chain validates ([#25]).
- **fix(docs):** `core-exports.json` is described as what it is, pkinative-cli's export → command map ([#17]); the release dates ([#14]); the ChatGPT statement ([#15]); the `.mcp.json` of the repository starts the server on every clone ([#16]); the error-code figures of the manifest are split into the server's own and the engine's ([#18]); the comment groups of the error table ([#26]).
- **fix(tooling):** `build-code-tables` labels the generated tables with the vendored engine version.
- **fix: time-stamp objects are not keys** — `SEQUENCE { AlgorithmIdentifier, OCTET STRING }` is an encrypted PKCS#8 key only when the algorithm is not a digest (the fifteen digests of the engine's OID registry): a time-stamp request, response or token is listed and served, the `resource_link` of `create_timestamp_request` in file mode is readable, and the file is accepted as `content.path`, `data.path` and by `convert_pem encode` (1.0.0 refused all of them as key material).
- **fix(remedies): the reader of the structure, everywhere** — a PEM text without the expected label names the reader of each label present (`inspect_attribute_certificate reads the ATTRIBUTE CERTIFICATE block; …`), so an attribute certificate given as `issuer` is answered with its reader in PEM as in DER; a time-stamp request given to `inspect_timestamp` names `inspect_timestamp_request`, an OCSP request given to `inspect_ocsp_response` names `inspect_ocsp_request`, an attribute certificate, a request or a CRL given to `inspect_certificate` names its reader; an ML-DSA signature `inspect_certificate` cannot check on this host (`checkSelfSignature`, `issuer`) carries the `data.remedy` `validate_certificate_path` already had.
- **fix(text):** `inspect_csr` renders a proof of possession the host did not check (SHA-1 without `allowSha1`, ML-DSA before Node.js 24.7) as `signature NOT CHECKED (PKI_REASON_SIGNATURE_NOT_CHECKED)`, not `INVALID`; the reason row of `verify_attribute_certificate_signature` no longer asserts a cause the engine did not report (it names the candidates and points at `diagnostics[]`, where a `PKI_DIAG_SIGNATURE_ALGORITHM_MISMATCH` says why).
- **fix(diagnostics):** a DER request given where a certificate, a request or a public key is accepted (`create_certificate subjectPublicKey`, `compute_fingerprint key-id`) no longer reports the diagnostics of the certificate reading tried first (a `PKI_DIAG_SERIAL_NOT_POSITIVE` about a serial the request does not have).
- **fix(docs): `requireRevocation` scope** — the `verify_certificate_chain` description said `requireRevocation: true` demands evidence "for every certificate below the anchor"; the engine demands it for the end-entity certificate and judges an intermediate from the evidence passed, as the property, README and the contract already said. The description and the revocation prompt now say so.
- **fix(prompts):** `verify_before_trust` step 1 names what `inspect_certificate` `verbosity: 'summary'` holds (key kind, extension kinds, a diagnostic count) and how to get the SAN and EKU values and the diagnostics themselves.
- **fix(docs):** `.github/SECURITY-INSIGHTS.yml` states the 1.1.0 supply chain (ClusterFuzzLite fuzzing, three SBOMs and a SHA256SUMS on each release, OSV-Scanner, zizmor and actionlint); the ROADMAP no longer makes sponsorship a priority input (SUPPORT.md); `docs/API_STABILITY.md` lists the malformed SLH-DSA / ML-KEM key refusal; the contract says the `uri` of an embedded artefact block is a `data:` URI repeating its bytes; `examples/verify-certificate-chain-ml-dsa.json` (documentation-only) shows ML-DSA verification on both kinds of host.

### Security

- **fix(deps):** the development-only advisories on `@vitest/mocker`, `minimatch` (through `typescript-eslint`), `cross-spawn` (through `eslint`, a lockfile bump) and `pyasn1` (the certificate linters' requirements) are closed by the bumps above; no runtime dependency was affected.
- **ci(security):** no workflow grants `security-events: write` at its top level: it is scoped to the three jobs that upload SARIF (CodeQL, Scorecard, fuzzing).
- **fix(security): key material is found anywhere in a file** — the content test of `resources/list`, `resources/read`, `content.path`, `data.path`, `convert_pem` and `decode_asn1` looks at every offset, within the read caps (1.0.0: a DER key behind a prefix in the first 64 KiB only; a key followed by other bytes and an encrypted key above the engine's default iteration limit were missed). Linear: a shape test before any parse and a work budget past which a crafted file is refused.
- **fix(security): the caller's `limits` never relax a refusal** — the key-material probes run with fixed limits; per-call `limits` (`maxOidBytes: 1`, `maxPkcs12Bags: 1`) let `decode_asn1`, `encode_asn1` and `convert_pem encode` return a key in 1.0.0.
- **fix(security): no call holding key material reaches the cache, and errors are scrubbed at the boundary** — `inspect_private_key`, `inspect_pkcs12`, `compute_fingerprint` and `convert_pem` are no longer cacheable, and the cache refuses any call whose inline input holds private-key material (a PEM bundle with a key block next to a certificate, a key in DER, base64 or hex, in any slot; the probe that guards the sandbox): such an input entered the SHA-256 that names a cache file. An input nested deeper than the walk of the gates is never cached (fail closed). `encode_asn1` and `encode_x509_structure` refuse key material anywhere in what they produce: since 1.0.0, `encode_asn1` refused only a value that was a key and echoed one wrapped in a SEQUENCE or an OCTET STRING, and `encode_x509_structure` checked nothing (`SECURITY_VIOLATION`, as `decode_asn1` since round 2). Every error result is now scrubbed of the call's password inputs (`password`, `signer.password`) in its message, its text and `_meta.error.data`, its code fields excepted, as `src/secrets.ts` stated; `parseInput` did it alone until now. `PKINATIVE_MCP_PASSWORD` is never scrubbed: no code path puts it in a message, and a `[REDACTED]` mark over known text would reveal it. Audit round 4, findings 1 and 2 and the final verifier; `tests/cache-policy.test.ts` holds the catalogue to "a tool with a `password` input is never cacheable".
- **fix(security): `decode_asn1` and `convert_pem extractIndex` judge the bytes** — `decode_asn1` refuses an input holding key material anywhere (`allowTrailingData`, `sequence`, `nodePath`); `convert_pem decode` never extracts a block whose bytes hold a key, whatever its label.

## [1.0.0] – 2026-10-17

The first stable release — and the first npm publication — of the MCP server for
[pkinative v1.0.0](https://github.com/Nizoka/pkinative), the zero-dependency,
pure-TypeScript PKI engine that signs and verifies through Web Crypto only.
**34 tools** expose the engine's whole runtime surface (117 / 117 runtime exports
reached by a named tool; the 57 `PKI_*` error codes, 43 `PKI_REASON_*` reasons and
97 `PKI_DIAG_*` diagnostics passed through verbatim from the registries vendored at
the engine tag) to any MCP client over stdio or loopback HTTP, speaking
**MCP 2026-07-28** with automatic fallback to every 2024- and 2025-era handshake.
**Three runtime dependencies** (pkinative, the MCP SDK, zod), **no network code
path**, no key byte ever leaving the engine, one sandbox for reads and writes, and
every artefact the server writes read back and verified by **OpenSSL 3** in a
blocking interoperability gate on Linux and Windows and before every publish. It
is the third server of the "native" family, built on the architecture, gate and
governance of pdfnative-mcp 1.7.0 and zipnative-mcp 1.0.0.

### Added

#### Tools — encodings (5)
- **feat(tool): convert_pem** — RFC 7468 decode (every block listed with label, size, offset and SHA-256; `extractIndex` delivers one as der / pem / hex) and encode (DER wrapped into one strict block under `label`); a private-key block is listed, never extracted, never produced (`SECURITY_VIOLATION`, by label and by parsing the DER as PKCS#8 / PKCS#12).
- **feat(tool): resolve_oid** — `name`, `validate` (X.660, reported not thrown), `list` (the engine registry, filtered, paged 200 / 2000), `encode` (content or TLV, RELATIVE-OID), `decode`.
- **feat(tool): compute_fingerprint** — the digest of the exact DER (SHA-1 / 256 / 384 / 512, `webcrypto`), the RFC 5280 key identifier of a certificate / CSR / PUBLIC KEY, SHAKE256 (`outputLength`); `formatted` with separator and case; no input byte returned.
- **feat(tool): decode_asn1** — the X.690 node tree (≤ 20 000 nodes, previews, OID names), `nodePath`, typed `read`, `reencode` as an artefact, `sequence`, `allowTrailingData`, BER; refuses a private key or a PKCS#12.
- **feat(tool): encode_asn1** — a JSON node spec encoded through the engine's own encoders, deterministic, naming the JSON path of a malformed node.

#### Tools — certificates and requests (8)
- **feat(tool): inspect_certificate** — the RFC 5280 report (the 19 extension kinds decoded or raw, fingerprints, diagnostics); `extension`; one signature check against `issuer` or itself, labelled as not trust.
- **feat(tool): create_certificate** — self-signed CA or issued leaf from a closed `spec` (serial integer / hex / `'random'`, validity, basicConstraints, keyUsage, extendedKeyUsage, subjectAltName, issuerAltName, SKI / AKI, raw), `subjectPublicKey` from a certificate / CSR / PUBLIC KEY, the AKI computed from the issuer, the new certificate verified before it is returned (`KEY_MISMATCH`).
- **feat(tool): encode_x509_structure** — fifteen X.509 building blocks from closed specs (`signature-algorithm` reads a signer's algorithm without signing), hex by default.
- **feat(tool): decode_extension** — one extnValue by OID with the RFC 5280 criticality rule as a diagnostic.
- **feat(tool): check_certificate_name** — RFC 6125 host / IP identity (wildcards, an opt-in CN fallback held to the chain's name constraints) or one name match.
- **feat(tool): check_certificate_purpose** — extended key usage along the path (`restrictIssuers`, `requireExplicitPurpose`).
- **feat(tool): inspect_csr** — the RFC 2986 report with the requested extensions decoded, challengePassword presence, and the proof of possession verified by default.
- **feat(tool): create_csr** — a PKCS#10 request from a closed `spec`, the public key derived from the signer, the PKCS#12 certificate or `subjectPublicKey`, the proof of possession verified before the bytes return.

#### Tools — paths, CRLs and OCSP (8)
- **feat(tool): verify_certificate_chain** — the one-call RFC 5280 §6 verdict: path building through `candidates` to the caller's `trustAnchors`, every signature, validation at `at` (validity, constraints, key usage, name constraints, `policy`), `serverName`, `purposes`, offline revocation from `crls` / `ocspResponses` (`requireRevocation`, `ocspNonce`, `requireOcspNonce`); `evaluatedAt` with its source.
- **feat(tool): build_certificate_path** — path discovery without signatures (`found`, `structuralReasons`, `PKI_REASON_SIGNATURE_NOT_CHECKED` always present).
- **feat(tool): validate_certificate_path** — RFC 5280 §6.1 on an ordered path, link signatures verified first, `checkSignatures: false` for the structural verdict with `failingReasons`.
- **feat(tool): inspect_crl** — the RFC 5280 §5 report (entries counted by walking, bounded by `maxRevokedCertificates`), `find` one serial, one signature check.
- **feat(tool): check_crl_revocation** — one certificate against one base CRL with an optional delta, scope, freshness (`staleTolerance`), the signature verified against `issuer`.
- **feat(tool): create_ocsp_request** — RFC 6960 request with a SHA-1 or SHA-256 CertID, an RFC 8954 nonce (`'random'` or hex), `certIdOnly`; `summary.certIdHex` / `nonceHex` to match the answer.
- **feat(tool): inspect_ocsp_response** — the RFC 6960 report (status, responder id, every SingleResponse, extensions, embedded certificates, nonce presence), one signature check.
- **feat(tool): check_ocsp_status** — the CertID recomputed, the signature verified (responder, embedded certificates or issuer), the responder's authorisation (RFC 6960 §4.2.2.2, `responderTrusted`), status, freshness (`staleTolerance`, `futureTolerance`), nonce (`requireNonce`).

#### Tools — CMS and time-stamps (7)
- **feat(tool): sign_cms** — RFC 5652 SignedData, attached or detached, or over a precomputed `contentDigest` (the PDF `/ByteRange` case); one signer from a PKCS#8 key or a PKCS#12; `chain` and `crls` parsed then embedded; contentType, messageDigest, signingTime (pinned, `'now'` or `'none'`), SigningCertificateV2 and CMSAlgorithmProtection; further signed / unsigned attributes as DER; `sid`; verified against the signer certificate before the bytes return.
- **feat(tool): verify_cms** — every signer judged: signed attributes, digest, signature, chain to the caller's anchors at `at`, every counter time-stamp, revocation from the supplied and the embedded evidence; `atTimeStamp` long-term validation; `requireSigningCertificate`, `requireAlgorithmProtection`, `allowTrailingData`; per-signer `intact` next to `valid`.
- **feat(tool): inspect_cms** — the RFC 5652 report with every signer's attributes, the signing time as claimed, the time-stamp count and the signature value to counter-stamp; one key check with `signerCertificate`.
- **feat(tool): amend_cms** — `add-unsigned-attribute` and `add-timestamp` (a token or a whole TSA response, the imprint checked against the signature value before anything is written), every signed octet unchanged.
- **feat(tool): create_timestamp_request** — RFC 3161 request over data or a digest (SHA-256 / 384 / 512), a 63-bit random or pinned nonce, `policy`, `certReq`.
- **feat(tool): inspect_timestamp** — a response, a token or a bare TSTInfo, auto-detected or `as`.
- **feat(tool): verify_timestamp** — a token or a response against the request sent, the data or the digest (at least one), the TSA signature, its chain with a critical timeStamping EKU (`allowNonCriticalTimeStampingEku`), revocation; `genTime`, `earliest`, `latest`.

#### Tools — private keys and PKCS#12 (3)
- **feat(tool): inspect_private_key** — a PKCS#8 key described without its password (kind, curve, algorithm, PBES2 parameters or the refused legacy scheme); `tryImport` into a non-extractable Web Crypto key with the handle described.
- **feat(tool): inspect_pkcs12** — a PKCS#12 described without its password (PBMAC1 or the legacy MAC, every SafeContents and its scheme, the plain bags); with a password, `macVerified` and `opened` as allow-list views — a wrong password on an encrypted SafeContents is `PKI_CRYPTO_DECRYPTION_FAILED`, `macVerified: false` only when nothing is encrypted.
- **feat(tool): open_pkcs12** — MAC verified, SafeContents decrypted, keys unwrapped straight into non-extractable Web Crypto keys and described, certificates parsed, CRLs counted; `integrity` verified / unverified / mismatch with the `PKI_REASON_PKCS12_*` reasons; `exportCertificates` attaches a PEM bundle, never a key.

#### Tools — meta (3)
- **feat(tool): describe_engine** — the offline preflight: versions, Web Crypto capabilities, the 22 default limits, the three operator ceilings, every server cap, sandbox / cache / pinned-instant state, the extension allow-lists, the three code vocabularies plus the wrapper codes, purposes and key-usage names, the doctrine refusals with their remedies, the deliberately unexposed engine surface; `network: 'none'`.
- **feat(tool): explain_code** — every `PKI_*`, `PKI_REASON_*`, `PKI_DIAG_*` and wrapper code explained from the vendored registries (class, standard, CWE, remedy, the MCP input that lifts it); `list` by `kind`.
- **feat(tool): draft_governance_issue** — a local, governance-compliant issue draft plus compliance report for pkinative, pkinative-cli or pkinative-mcp (`targetRepo`); `GOVERNANCE_VIOLATION` on a runtime-dependency proposal, an embedded key or password, a missing reproduction or `duplicateSearchPerformed: false`; optional `.md` output in the sandbox.

#### Shared fragments
- **feat(input):** the PKI input (`pem` XOR `derBase64` XOR `path`, the label checked before any byte is parsed, several blocks where one object is expected refused), bundles of up to 256 items, the content input (`text` XOR `base64` XOR `path`), the hex grammar, the `PARSE` fragment (`encodingRules`, `pemMode`, `strict`, `limits`), the 22 named `PkiLimits` as a per-call input bounded by the operator ceilings, the `SIGNER` fragment (PKCS#8 or PKCS#12, `password`, `keyType`, `hash`, `rsaScheme`, `saltLength`), the `TRUST` fragment (anchors, candidates, evidence, `at`, `requireRevocation`, `purposes`, `policy`), the projection (`verbosity`, `fields` ≤ 16) and the output fragment (`outputMode`, `outputPath`, `encoding` pem / der / hex).
- **feat(views):** wire views of every engine object with the raw DER echoes dropped, instants as epoch milliseconds + ISO, `bigint` as decimal strings, bytes as hex; allow-list key and PKCS#12 views (`src/key-views.ts`).

#### Protocol and transport
- **feat(mcp):** MCP 2026-07-28 on `@modelcontextprotocol/server` ^2.0.0 with automatic legacy `initialize` fallback for every revision the SDK negotiates (2024-10-07, 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25) on stdio and HTTP, proven by `tests/protocol-revisions.test.ts` (legacy) and `tests/stdio-modern.test.ts` / `tests/http-modern.test.ts` (modern); `server/discover`, `resultType`, `SERVER_CACHE_HINTS` (catalogue public 24 h, discover 1 h, resources private); `serverInfo` `title` / `description` / `websiteUrl`; unknown tool / prompt → JSON-RPC `-32602`; deterministic `tools/list` order (the group files); `_meta.apiVersion` + ≤ 2 executable `_meta.examples` per tool; `_meta.error { code, message, data }` on every failure with `data.remedy`.
- **feat(mcp):** projectable output schemas on the read and verdict tools (every property optional, summary scalars declared) so `structuredContent` validates under `verbosity: 'summary'` and `fields`; typed `summary` schemas on every artefact tool; `_meta.unmatchedFields` / `availableFields`.
- **feat(mcp):** native resources — every non-secret file in the sandbox as `pkinative://output/<path>` (`resources/list`, `resources/templates/list` with `{+path}`, `resources/read` ≤ 50 MiB; `.key .p8 .p12 .pfx` never listed nor served) and `resource_link` blocks from the file-producing tools; artefacts delivered once as an embedded `resource` (PEM as text, DER as blob, with their MIME types).
- **feat(mcp):** seven prompts — `governance_contract`, `draft_issue_workflow`, `verify_before_trust`, `issue_certificate`, `sign_and_timestamp`, `offline_revocation`, `open_keys_safely`; `SERVER_INSTRUCTIONS` (a decision tree, the security posture, the pitfalls) under 8 KiB.
- **feat(transport):** stdio with a 256 MiB frame cap; loopback Streamable HTTP (`PKINATIVE_MCP_PORT`) through a dependency-free `node:http` bridge with Host / Origin guard, 405 on GET / DELETE, 413 above 256 MiB, per-response disconnect detection; opt-in bearer token `PKINATIVE_MCP_HTTP_TOKEN` (constant-time, RFC 6750 challenge); graceful shutdown on SIGINT / SIGTERM.
- **feat(cache):** opt-in content-addressed response cache (`PKINATIVE_MCP_CACHE_DIR`, 1 h TTL, 256 MiB LRU, key namespaced by tool API / package / engine version, `_meta.cached: true`) behind a cache gate: never a path input, file output, a password or a signer, `'random'`, `'now'`, an unpinned instant, `describe_engine`, `draft_governance_issue`, nor any password-accepting tool while `PKINATIVE_MCP_PASSWORD` is set (`tests/cache-policy.test.ts`).
- **feat(time):** `PKINATIVE_MCP_AT` pins every omitted `at` / `notBefore` / `signingTime`; instants parsed from their ISO 8601 fields (UTC unless zoned, impossible dates refused); `evaluatedAtSource` / `notBeforeSource` / `signingTimeSource` say where an instant came from.

#### Security posture
- **feat(security):** one filesystem boundary (`PKINATIVE_MCP_OUTPUT_DIR`) for every `path` input, `resources/read` and `outputMode: 'file'` — relative paths only, NUL / absolute / drive / UNC / `..` refused, extension allow-lists for PKI inputs and outputs, realpath re-check of every file read and of every parent written (a planted symlink or junction is `SECURITY_VIOLATION`), `wx` opens (never overwrite), partial files removed; key-bearing extensions never written, never listed, never served; unset = inline PEM / base64 only.
- **feat(security):** two password channels (`password` input XOR `PKINATIVE_MCP_PASSWORD`), never echoed, logged, cached or served; non-extractable Web Crypto import of every signing key; allow-list key views; `convert_pem`, `decode_asn1` and `encode_asn1` refuse private-key material under any label; the needle-table leak test (`tests/secret-leak.test.ts`, `assertResultClean`) over every key-bearing result, stderr, the cache and the stdio transcript; the gate's `dist-probe` refuses a build carrying a fixture key.
- **feat(security):** the `src/caps.ts` envelope (256 MiB frame / body, 128 MiB decoded inline inputs, 128 MiB inline content, 1 GiB content path, 50 MiB inline output, 1 GiB file output, 64 KiB inline hex, 256 bundle items, 1000 OIDs, 4096-byte passwords, 20 000 ASN.1 nodes, 200 diagnostics, the resources and cache bounds — every constant advertised by `describe_engine.caps`); the operator ceilings `PKINATIVE_MCP_MAX_INPUT_BYTES` (64 MiB), `PKINATIVE_MCP_MAX_KDF_ITERATIONS` (10 000 000), `PKINATIVE_MCP_MAX_PATHS_EXPLORED` (1000) — `LIMIT_CEILING_EXCEEDED` names the variable; an invalid value refuses to start; strict Zod at every nesting level; prototype-pollution-safe specs; base64 and PEM boundary diagnostics.
- **feat(errors):** the 21 wrapper codes with a remedy each (`src/wrapper-codes.ts`) and the 57 `PKI_*` codes passed through verbatim by `src/pki-errors.ts` (the only reader of `err.code`, typed against the engine's code union so a new engine code fails `tsc`) with `data.errorClass`, `engineError`, `path`, `offset`, `limit`, `remedy`; a negative verdict is `valid: false` + `reasons[]`, never `isError`; the 97 diagnostics de-duplicated on every result, `strict: true` escalating the first warning to `PKI_STRICT_DIAGNOSTIC`.
- **feat(doctrine):** surfaced by `describe_engine.refusals` with a remedy each — no network, no key generation, no key export, no PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writer, SHA-1 opt-in, explicit RSA scheme, PBES2 / PBMAC1 only, DSA / ML-DSA never verified, diagnostics are not errors, limits under the ceilings, randomness reported.

#### Governance
- **feat(governance):** `.github/ai-governance.json` and `.github/AGENT_RULES.md` (eight rules, the eighth the human-in-the-loop gate), the `governance_contract` / `draft_issue_workflow` prompts, `scripts/verify-issue.mjs` (`npm run verify:issue`) mirroring the tool's validation, `.github/drafts/` as the staging area; the no-network charter stated as a property of the code, not a policy.

#### Conformance gate
- **feat(conformance):** the OpenSSL interoperability corpus (`scripts/lib/pki-corpus.ts`): 23 conformant artefacts written by the built server (CAs and leaves for Ed25519, RSA PKCS#1 v1.5, RSA-PSS and ECDSA P-256, a pathLen-0 intermediate, CSRs, attached and detached CMS, time-stamp and OCSP requests, PEM re-encodings) and 5 refused canaries (SHA-1, a legacy PKCS#12 signer, RSA without a scheme, an inverted validity, a URL member); `npm run corpus:pki` / `npm run validate:pki` at level 0 (engine round trip, independent `node:crypto` reckonings, double-run determinism) and level 1 (OpenSSL 3.x, 12 command families: `x509`, `verify`, `req -verify`, `crl`, `cms -verify`, `asn1parse`, `ocsp -req_text`, `ts -query -text`); a coverage canary against `docs/data/interop.json`; XPASS fatal; `PKINATIVE_INTEROP_REQUIRED=1` and the gate's `--require-all` fail closed; the vitest forms `tests/interop/openssl.test.ts` and `tests/interop/lint.test.ts` (zlint, pkilint, reviewed waivers).

#### Documentation
- **docs:** README, AGENTS.md (the repository rules, ≤ 120 lines), CLAUDE.md, `llms.txt`, `server.json`, `CITATION.cff`, CONTRIBUTING, SECURITY, SUPPORT, ROADMAP, THIRD-PARTY-NOTICES; `docs/AGENT_CONTRACT.md` (the consumer contract: catalogue, decision tree, token economy, output modes, recipes, the error reference), `docs/AI_GUIDE.md`, `docs/API_STABILITY.md`, `docs/KNOWLEDGE_BASE.md` (with the 117-export ledger); guides `AI_GOVERNANCE`, `LOCAL_TESTING`, `SECURITY`, `SIGNING`, `VERIFICATION`, `REVOCATION`, `TIMESTAMPS`, `KEYS`, `CONFORMANCE`; `docs/data/` mirrors of the vendored registries and `interop.json`; `docs/assets/ecosystem.json` held by `npm run verify:docs`; 89 worked examples under `examples/` executed by `tests/examples.test.ts`; release notes and the PR draft.

#### CI and release
- **ci:** ten workflows — `ci` (the gate with `--ci --require-all` on Linux Node 22 / 24, Windows and macOS), `interop` (four OS legs, blocking on `ubuntu-24.04` and `windows-latest`), `sample-regression`, `publish` (tag = version check, the publish gate, npm Trusted Publishing with provenance from the `npm-publish` environment, CycloneDX SBOM + build attestation), `docs`, `codeql`, `scorecard`, `dependency-review`, `audit`, `node-current`; `harden-runner` on every Linux and Windows job, `persist-credentials: false`, `npm ci --ignore-scripts`, least-privilege permissions, every action pinned by commit SHA; `.github/rulesets/main.json` (seven required checks) and `tags.json`; Dependabot; CODEOWNERS; issue templates (bug, feature, interop report, maintenance).
- **feat(gate):** `scripts/gate.ts` — profiles `--fast`, `--ci` (default), `--publish`; `--require-all` turns a skip into a failure; inline steps `code-tables`, `dist-check`, `dist-probe` (no `console.log`, only `src/` under `dist/`, no secret needle), `smoke` (the built server over stdio, stdout purity), `server-json` (offline validation against the vendored registry schema); hermetic (`TZ=UTC`, every `PKINATIVE_MCP_*` scrubbed).
- **test:** 2381 tests across 111 files (coverage thresholds 94 / 90 / 95 / 94); `tests/autonomy.test.ts` — the S0–S18 agent scenario replayed against the built CLI on stdio legacy, stdio modern, HTTP legacy and HTTP modern with a bearer token; `tests/protocol-revisions.test.ts`, `tests/stdio-modern.test.ts`, `tests/http-modern.test.ts`, `tests/http-hardening.test.ts`, `tests/http-shutdown.test.ts`; `tests/coverage-matrix.test.ts` (117 / 117), `tests/schema-lockstep.test.ts`, `tests/schema-conformance.test.ts`, `tests/catalogue-parity.test.ts` with `tests/_fixtures/tool-shape.json`, `tests/cache-policy.test.ts`, `tests/secret-leak.test.ts`, `tests/pki-fuzz.test.ts` (seeded), `tests/prototype-pollution.test.ts`, `tests/examples.test.ts`; the 98-sample baseline (`npm run test:generate`, `npm run verify:samples`: 10 byte-exact, 3 `tbs`, 85 semantic); 42 OpenSSL-made TEST-ONLY fixtures pinned by `SHA256SUMS` (`tests/fixtures/PROVENANCE.md`); `.mcp.json` for driving the built server from Claude Code.
- **fix(interop):** the trust files of `openssl verify` (`-CAfile`, `-untrusted`) are handed over as PEM (`scripts/lib/interop-tools.ts` `withPemTrust`): OpenSSL 3.0 reads them as PEM only and answered a DER CA with "no certificate or crl found" on the ubuntu legs, while 3.2+ autodetects DER and passed on the development host; the artefact under test stays DER.
- **fix(interop):** the known gaps of the judge are declared once — `KNOWN_OPENSSL_GAPS` in `scripts/lib/pki-corpus.ts` (the checks covered, the OpenSSL floor, the reason, the proof), the way pkinative declares its own; mirrored in `docs/data/interop.json` (`knownGaps`) and CONFORMANCE.md §4, held together by `tests/tools/pki-corpus.test.ts` and `verify:docs`. One gap today, `cms-eddsa`: Ed25519 signs the data, not a digest (RFC 8419), and OpenSSL verifies such CMS signatures since 3.5.0 — 3.0.x (ubuntu) answers `eddsa_digest_signverify_init: invalid digest`. An older judge skips the covered check with the reason on the PASS line and the summary counts it; the engine round trip still judges the bytes. `PKINATIVE_INTEROP_FLOORS_REQUIRED=1` (the Windows and macOS legs of `ci.yml` and `interop.yml`, OpenSSL 3.5+) turns such a skip into exit 3, so every check runs on at least one required leg and a runner image falling behind a floor is visible.
- **test(samples):** the host-dependent samples are declared (`HOST_DEPENDENT_SAMPLES`: `describe-engine.json`, `draft-governance-issue.json`, as pdfnative-mcp declares its own) and held both ways by `tests/samples-regression.test.ts`: a listed sample that stops reporting the host, or an unlisted one that starts, fails loudly; each declared one projects the same from another host and still catches a wording change.
- **ci:** the publish-profile linter's Python tree (`scripts/data/lint-python-requirements.txt`: cffi, iso4217, pkilint, publicsuffixlist — a hash-pinned runner tool, never a dependency of the package) is exempted from the licence review by package, never by licence, as pkinative-cli does; CodeQL runs the `security-extended` suite like pkinative and pkinative-cli, over the shipped code only (`.github/codeql/codeql-config.yml` excludes `tests/`, whose TEST-ONLY passwords were followed into `src/cache.ts` and reported as a password hash — see the file).
- **fix(samples):** the semantic fingerprint neutralises the host members (`describe_engine.capabilities.node` / `.platform`, `draft_governance_issue.compliance.environment.node` / `.os` and the `- Node:` / `- OS:` lines of the draft; `scripts/lib/sample-fingerprint.ts` `stripHost`), so the baseline made on one machine holds on every CI runner; `describe-engine.json` and `draft-governance-issue.json` rebaselined under the new projection, their `since` unchanged (1.0.0).
- **fix(test):** `tests/autonomy.test.ts` S6 asserted that no result carries the sandbox path, which `filePath` — the one documented absolute path of a file-mode result — does by contract; the assertion now holds the resource link relative and `filePath` inside the sandbox (it passed on Windows only because JSON escapes backslashes); the CodeQL findings on `scripts/verify-docs.ts`, `tests/docs-consistency.test.ts` (version strings escaped as regex literals) and `tests/governance.test.ts` (no overlapping alternatives) resolved.
- **feat(agents):** committed `.claude/settings.json` (no commit attribution, Read denied on the generated bulk files, the human-in-the-loop commands denied for Bash and PowerShell), the fail-closed `PreToolUse` guard hook, `.claude/rules/` generated from `.github/instructions/` (`npm run agents:rules`), the `release-audit` skill; `scripts/release-prepare.ts` (the mechanical bump, never commits, tags or publishes); opt-in git hooks (`npm run hooks:install`).

### Security

- **No network code path** — no CRL / OCSP / AIA / TSA fetch, no telemetry, no GitHub, no URL from any argument; `describe_engine.network` is `'none'` and every tool advertises `openWorldHint: false`.
- **No key byte leaves** — non-extractable Web Crypto import, allow-list views, no key writer, no key resource, private-key material refused by the generic tools; proven by a needle table computed from the fixtures.
- **Engine doctrine never weakened** — SHA-1 opt-in, explicit RSA scheme, PBES2 / PBMAC1 only, DSA / ML-DSA never verified, limits under the operator ceilings; every artefact verified before it is returned.
- **Every sandbox read goes through one open handle** — `openSandboxFile` / `readInputFile` / `readExactly` (`src/sandbox.ts`): the kind and the size come from `fstat`, the real location is bound to the open file (same device and inode — a path swapped between the open and the check is `SECURITY_VIOLATION`), and the bytes are read from the handle, exactly the size announced (a file that grew or shrank meanwhile is `IO_ERROR`, never a silent truncation or an oversized read). `resources/read`, the listing's key sniff, every `path` input (PKI, content, `convert_pem`) and the response cache (`openSync` + `fstatSync`) read this way; no check-then-use on a path remains (CodeQL `js/file-system-race`, 6 sites). The release scripts read before they decide (`readIfPresent`) and scaffold with an exclusive write (`wx`); the engine-badge pattern is anchored to the whole shields.io URL at a Markdown boundary (`js/regex/missing-regexp-anchor`, 2 sites).
- **A cache key is never derived from a secret** — `src/cache.ts` refuses to compute a key, on read and on write, for an input holding a `password` or a `signer` at any depth, the local invariant behind the cache gate of `isCacheable` (the key is a content address of the call, never a password hash; the CodeQL `js/insufficient-password-hash` finding on it is a false positive, no secret reaches the hash).
- **Supply chain** — three runtime dependencies; OIDC Trusted Publishing with provenance and a CycloneDX SBOM per release; CodeQL, OpenSSF Scorecard, dependency review, `npm audit --audit-level=high`; secrets (`PKINATIVE_MCP_HTTP_TOKEN`, `PKINATIVE_MCP_PASSWORD`) never logged or echoed.

### Inherited from pkinative 1.0.0

The engine's own guarantees, passed through unchanged: the frozen `PKI_*` / `PKI_REASON_*` / `PKI_DIAG_*` vocabularies with their standards and CWE ids; the 22 named `PkiLimits` on every parser loop; RFC 5280 §6 path building and validation with name constraints and policies; RFC 6125 names; RFC 6960 OCSP with responder authorisation; RFC 5652 CMS with ESS and CMSAlgorithmProtection; RFC 3161; RFC 8018 PBES2 and RFC 9579 PBMAC1; strict DER with opt-in BER; Web Crypto for every signature and decryption (no secret-dependent arithmetic in TypeScript); and the engine's refusals — no key generation (ADR 0001), no PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writer (ADR 0003), no default RSA scheme (ADR 0015) — which this server surfaces rather than works around.

### Deferred by design

- **Blocked upstream** (listed in ROADMAP.md, each a tracked refusal with its remedy in `describe_engine.refusals`): key generation, the PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writers, DSA and ML-DSA verification, a non-UTF-8 password.
- **Next**: the catalogue superset gate against the catalogue frozen at this tag, automated MCP registry publication, `harden-runner` block mode, the certificate linters on every CI leg, transport-layer fuzz.
- **Long-term**: resource subscriptions, per-tool HTTP streaming (no partial `structuredContent` in MCP 2026-07-28), larger inline envelopes behind an operator switch.

[Unreleased]: https://github.com/Nizoka/pkinative-mcp/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/Nizoka/pkinative-mcp/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Nizoka/pkinative-mcp/releases/tag/v1.0.0
[#14]: https://github.com/Nizoka/pkinative-mcp/issues/14
[#15]: https://github.com/Nizoka/pkinative-mcp/issues/15
[#16]: https://github.com/Nizoka/pkinative-mcp/issues/16
[#17]: https://github.com/Nizoka/pkinative-mcp/issues/17
[#18]: https://github.com/Nizoka/pkinative-mcp/issues/18
[#19]: https://github.com/Nizoka/pkinative-mcp/issues/19
[#20]: https://github.com/Nizoka/pkinative-mcp/issues/20
[#21]: https://github.com/Nizoka/pkinative-mcp/issues/21
[#22]: https://github.com/Nizoka/pkinative-mcp/issues/22
[#23]: https://github.com/Nizoka/pkinative-mcp/issues/23
[#24]: https://github.com/Nizoka/pkinative-mcp/issues/24
[#25]: https://github.com/Nizoka/pkinative-mcp/issues/25
[#26]: https://github.com/Nizoka/pkinative-mcp/issues/26
[#27]: https://github.com/Nizoka/pkinative-mcp/issues/27
[#28]: https://github.com/Nizoka/pkinative-mcp/issues/28
[#29]: https://github.com/Nizoka/pkinative-mcp/issues/29
