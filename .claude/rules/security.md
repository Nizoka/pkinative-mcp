---
paths:
  - "src/secrets.ts"
  - "src/key-views.ts"
  - "src/signer.ts"
  - "src/sandbox.ts"
  - "src/output.ts"
  - "src/caps.ts"
  - "src/limits.ts"
  - "src/pki-input.ts"
  - "src/content-input.ts"
  - "src/x509-spec.ts"
  - "src/asn1-spec.ts"
  - "src/governance.ts"
  - "src/tools/inspect-private-key.ts"
  - "src/tools/inspect-pkcs12.ts"
  - "src/tools/open-pkcs12.ts"
  - "src/tools/sign-cms.ts"
  - "src/tools/convert-pem.ts"
  - "SECURITY.md"
---
<!-- GENERATED from .github/instructions/security.instructions.md by scripts/build-claude-rules.ts — do not edit -->

# Security

## Secrets

- A password comes from the per-call `password` or the operator's `PKINATIVE_MCP_PASSWORD` (`src/secrets.ts`: one source per call, both at once is `VALIDATION_ERROR`; ≤ 4096 bytes). It is never logged, echoed in an error, cached (`carriesSecret`; the key tools are `cacheable: false`), served as a resource or returned; `redactDeep` scrubs the message, the text and the data of every error result of the password inputs at the boundary (`callToolDirect`, over `secretsIn`; code fields untouched); the operator password is never scrubbed, since a `[REDACTED]` mark over known text would reveal it.
- Key material never leaves pkinative's non-extractable Web Crypto keys. `PrivateKeyInfo.der`, keyBag and secretBag values and `authenticatedSafe` hold plaintext: reports over them are ALLOW-LIST views built field by field in `src/key-views.ts`. The signer (`src/signer.ts`) returns `SIGNING_KEY_VIEW_SCHEMA` facts only.
- `assertResultClean` (`tests/_pki-assert.ts`, needles from `tests/_secrets.ts`) proves it on every key- or password-bearing result, on stderr, in cache files and in the stdio transcript; the gate's `dist-probe` step refuses a build that carries a needle.
- Decryption failures are the engine's `PKI_CRYPTO_DECRYPTION_FAILED`. `convert_pem`, `decode_asn1`, `encode_asn1` and `encode_x509_structure` refuse private-key material anywhere in what they read or produce (`refuseSecretContent`, `SECURITY_VIOLATION`).

## Doctrine (never add)

- No key generation, no key export (no JWK `d`, no private-key PEM, no `.key` / `.p8` / `.p12` / `.pfx` written or served); no PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writer.
- No network code path, EVER: not behind an env var, not for CRL / OCSP / TSA / AIA fetching, not for telemetry. `node:http` only in `src/http.ts` (a loopback LISTENER) and the dynamic import of `src/cli.ts` that starts it; `node:net` only for `isIPv4` / `isIPv6` in `src/names.ts` (`tests/no-network.test.ts`).
- SHA-1 is opt-in per call (`allowSha1`); the RSA scheme is explicit; PBES2 and PBMAC1 are the only password-based forms (PBES1 / RC2 / 3DES / SHA-1-MAC PKCS#12 are refused with the engine's remedy); an ML-DSA key never signs. Weakening a default is a human decision recorded in the PR (.github/AGENT_RULES.md rule 6).

## Filesystem confinement

- ONE boundary: `PKINATIVE_MCP_OUTPUT_DIR` (`src/sandbox.ts`). Every read and write resolves through it; unset means file I/O is disabled and the tools work on inline PEM / base64 only.
- Refused: NUL bytes, absolute / drive / UNC paths, `..` traversal, an output name outside `OUTPUT_EXTENSIONS`, a symlinked or junctioned parent (realpath after `mkdir -p`) or file.
- Every read goes through ONE open handle (`openSandboxFile` / `readInputFile`): kind and size from `fstat`, the real path bound to the open file (same device and inode), the bytes read from the handle (`readExactly`). Never stat-then-read or check-then-use on a path.
- Writes are exclusive (`wx`): the server never overwrites (`OUTPUT_EXISTS`). Key-bearing extensions (`SECRET_EXTENSIONS`) are read by the key tools only and NEVER written.
- Never leak an absolute path or an OS error message in an error or on stderr: relative labels only. The one documented absolute path is `artefact.filePath` of a successful file-mode result.

## Bounds

- Every inline input is capped in `src/caps.ts`; every PKI object by `limits.maxInputBytes`; the 22 engine limits widen for one call only and never above the operator ceilings (`LIMIT_CEILING_EXCEEDED` names the variable). Never add a ceiling a tool argument can raise.
- Specs (`src/x509-spec.ts`, `src/asn1-spec.ts`) are depth-bounded and prototype-safe: no `__proto__` / `constructor` / `prototype` key reaches an object the server builds.
- `draft_governance_issue` (`src/governance.ts`) writes a LOCAL draft only and has no code path to GitHub; `scripts/verify-issue.mjs` applies the same policy (`tests/governance.test.ts`).
