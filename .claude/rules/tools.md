---
paths:
  - "src/tools/**"
  - "src/parse-context.ts"
  - "src/trust.ts"
  - "src/views.ts"
  - "src/wire.ts"
  - "src/pki-errors.ts"
  - "src/wrapper-codes.ts"
  - "src/errors.ts"
  - "src/names.ts"
  - "src/spki.ts"
  - "src/random.ts"
  - "src/engine.ts"
---
<!-- GENERATED from .github/instructions/tools.instructions.md by scripts/build-claude-rules.ts — do not edit -->

# Tools

## Shape of a tool module

- `src/tools/<kebab>.ts` exports `<NAME>_NAME`, `<NAME>_INPUT_SCHEMA` (JSON Schema `as const`, `additionalProperties: false`, no `$ref` / `$defs` / `$schema`), a Zod `z.strictObject` twin that mirrors it exactly (an unknown key at any depth is `VALIDATION_ERROR`), `<NAME>_OUTPUT_SCHEMA`, `<NAME>_SUMMARY_PROPERTIES` for a projectable read tool, and a handler that starts with `parseInput(InputSchema, rawInput)`.
- `<NAME>_TOOL = defineTool({ … })`, listed in the right `src/tools/_group-*.ts` in catalogue order, with `kind` (read / verdict / artefact / engine / explain / governance), `title`, `description` (what it does, when to prefer another tool, the caps, the codes it raises), annotations (`READ_ONLY` / `WRITES` / `PRODUCES`) and at most two executable `_meta.examples`.
- Then the four steps of AGENTS.md §Architecture (test, example, tool-shape fixture, documents); `verify:docs` and `tests/catalogue-parity.test.ts` fail on a missed one.

## Thin, faithful wrapper

- No PKI logic in `src/`: every byte-level operation is an engine call wrapped in `guard` / `guardAsync` (`src/pki-errors.ts`, the ONLY module that reads `err.code`). The engine's `PKI_*` code, message and `data` pass through verbatim.
- Wrapper codes (`src/wrapper-codes.ts`) are the server boundary only: validation, sandbox, caps, secrets, output. A new one needs a row in `docs/AGENT_CONTRACT.md` §6, a remedy and a test.
- Name options as the engine and pkinative-cli do, so an agent that knows one surface reads the other. State the engine's limits in the description; never over-promise.
- Diagnostics are not errors: every engine call takes the options of `createParseContext(input)` (built once per call) and every result spreads `withDiagnostics` (≤ 200). `strict: true` escalates the first warning (`PKI_STRICT_DIAGNOSTIC`); an `info` never refuses.

## Shared fragments (import, never redeclare)

- `PKI_INPUT` (`src/pki-input.ts`): exactly one of `pem` / `derBase64` / `path`; bundles ≤ 256 items. `CONTENT_INPUT` (`src/content-input.ts`): exactly one of `text` / `base64` / `path`. `HEX`: `hexSchema(maxBytes)`.
- `PARSE` (`src/parse-context.ts`): `encodingRules`, `pemMode`, `strict`, `limits`. `LIMITS` (`src/limits.ts`): the 22 `PkiLimits` by name, held under the operator ceilings by `resolveCallLimits`.
- `SIGNER` (`src/signer.ts`); `TRUST` (`src/trust.ts`: anchors, intermediates, CRLs and OCSP responses as inputs, nothing fetched); `PROJECTION` (`verbosity`, `fields`); `OUTPUT` (`outputMode`, `outputPath`); instants through `instantSchema` / `resolveInstant` (`src/time.ts`).
- Every cap is a constant of `src/caps.ts`, quoted in the description and advertised by `describe_engine.caps`.

## Views and results

- Results are built from `src/views.ts` and `src/key-views.ts`; the wire form (`src/wire.ts`: bigint → decimal string, bytes → hex or base64, times → `{ epochMilliseconds, iso }`) is the only JSON shape. Never echo the input DER, a `tbsDer` or a key byte (`stripRaw`; raw extension values only on `includeRaw`).
- Verdict tools return `{ valid, reasons[] }` (`reasonsView` rows; the remedy lives in `explain_code`); a negative verdict is NEVER `isError`. Every verdict depends on `at` (default `PKINATIVE_MCP_AT`, else the wall clock, then not cacheable).
- Artefact tools self-check: the bytes are parsed back and verified against the signer's public key before they leave. Randomness lives in `src/random.ts` (`serialNumber: 'random'`, `nonce: 'random'`) and is reported in the summary.
- Read tools never modify their input; unbounded lists are paged (`offset` / `limit`, `hasMore`). A tool that opens no key accepts no `password`.
- An attribute certificate is read, not judged: `verify_attribute_certificate_signature` checks ONE signature (`scope: 'signature-only'`, `notChecked[]`) and composes no RFC 5755 validation. ML-DSA is verified where the host's Web Crypto has it (else `PKI_REASON_SIGNATURE_NOT_CHECKED` from `verify_certificate_chain`, `PKI_CRYPTO_KEY_UNSUPPORTED` from a one-signature check) and never signed with.
- Every artefact a tool writes must be accepted by OpenSSL 3: a new write-side option gets a corpus entry (`scripts/lib/pki-corpus.ts`), then `npm run corpus:pki && npm run validate:pki`.
