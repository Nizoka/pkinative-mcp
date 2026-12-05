# AGENTS.md

Condensed, editor-agnostic rules for AI coding agents working **on** pkinative-mcp. Claude Code loads [CLAUDE.md](CLAUDE.md), which imports this file.
Area rules live in [.github/instructions/](.github/instructions/) (Copilot, by `applyTo`), compiled to `.claude/rules/` (Claude Code, loaded by path):
ci, mcp-server, release, security, testing, tools. Agents that **use** the server read [docs/AGENT_CONTRACT.md](docs/AGENT_CONTRACT.md) instead.

## Mission and constraints

pkinative-mcp is the official Model Context Protocol server of the [pkinative](https://github.com/Nizoka/pkinative) engine: 38 tools over the PKI lifecycle (encodings,
certificates and requests, attribute certificates, paths / CRLs / OCSP, CMS and time-stamps, keys and PKCS#12, meta), 7 prompts and resources, on stdio and Streamable HTTP.

- **Three runtime dependencies, no more.** `pkinative`, `@modelcontextprotocol/server`, `zod`. Another runtime package is a hard block (`npm run verify:issue`).
- **Faithful thin wrapper.** Every PKI operation lives in the engine; the server never parses DER or implements a signature and never over-promises
  (`describe_engine.refusals`). 121 / 121 runtime exports are reached by a named tool (`tests/coverage-matrix.test.ts`).
- **Validate at the boundary.** Zod `.strict()` at every depth, in step with the JSON Schema (`tests/schema-lockstep.test.ts`); every failure is one documented code.
- **No network, ever.** No `fetch` / `https` / `dns` / socket code; `node:http` only in the loopback listener (`tests/no-network.test.ts`).
  CRLs, OCSP responses and time-stamp tokens are inputs; no argument supplies a URL or an absolute path. File I/O stays under `PKINATIVE_MCP_OUTPUT_DIR` (`src/sandbox.ts`).
- **No secret in any output.** Never log, echo or print a password, a key byte, a scalar or an operator secret — in a result, a log line, a test name or a document.
  Keys are non-extractable Web Crypto handles; every key / PKCS#12 report is an allow-list view (`src/key-views.ts`); `assertResultClean` guards every key-bearing result.
- **Doctrine is not negotiable.** No key generation or export, no PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writer; SHA-1 opt-in; RSA scheme explicit;
  PBES2 / PBMAC1 only; limits never above the operator ceilings; ML-DSA is verified where the host can and never signed with; an attribute certificate is read, not judged.
  Weakening a default is a human decision (AGENT_RULES rule 6).
- **Additive and byte-identical.** Default responses and the bytes written for pinned inputs do not change within a major (`docs/API_STABILITY.md`);
  every `tests/_fixtures/tool-shape.v*.json` is frozen and the live catalogue stays a superset of each.
- **stdout is the protocol.** On stdio, stdout carries JSON-RPC frames only: one `console.log` in `src/` corrupts every session. Log to stderr through the `[pkinative-mcp]` logger.
- **ESM-first TypeScript strict.** Relative imports carry `.js`; no `any`. Operator knobs are read once at boot and declared in `server.json`; an invalid value refuses to start.
- **Reproducible output.** Pin `at`, `notBefore`, `signingTime`, `serialNumber`, `nonce` (or `PKINATIVE_MCP_AT`); the sample set is held to `tests/_fixtures/samples.sha256.json`.
- **Human-in-the-loop** (§Releasing and governance). **English everywhere** (`verify:docs` `prose-language`).

## The gate

`npm run gate` is THE quality gate (`scripts/gate.ts`; the step list is its `STEPS` table). Logs land in `test-output/.gate/<step>.log`; the summary is ≤ 20 lines.

| Profile | Command | Runs |
|---|---|---|
| Fast — before every commit | `npm run gate:fast` | typecheck:all, lint, test, code-tables, server-json, verify:docs |
| CI — the default | `npm run gate` | fast minus `test`, plus build, dist-check, dist-probe, smoke, verify:tool-shape, test:generate, test:coverage, verify:samples, corpus:pki, validate:pki, interop |
| Publish — release branches | `npx tsx scripts/gate.ts --publish --require-all` | everything, incl. lint:certs (zlint / pkilint); `--require-all` fails on a skip |

Flags: `--fast`, `--only <step>`, `--from <step>`, `--json`. One suite: `npx vitest run tests/<name>.test.ts` (dot reporter). Drive the **built** server (`node dist/cli.js`)
before claiming a change works. OpenSSL 3.x on `PATH` (or `OPENSSL_BIN`) is the external judge: `validate:pki` and `interop` SKIP without it and fail under `--require-all`.
On Windows: PowerShell swallows a bare `--` after `npm run`, so call `npx tsx scripts/<name>.ts --fast`; vitest 4.1 does not start under Git Bash on a
lower-case drive-letter cwd, so run vitest and the gate from PowerShell.

## Where is what

| Path | Purpose |
|---|---|
| `src/cli.ts`, `src/http.ts`, `src/auth.ts`, `src/server.ts` | Entry, transports, boot-time knobs; handlers, the cache gate, `SERVER_INSTRUCTIONS`, prompts, resources |
| `src/tools/` | One file per tool (JSON Schema, Zod twin, handler, `defineTool`); `_registry.ts` + `_group-*.ts` hold the catalogue in `tools/list` order |
| `src/*.ts` | Shared: `pki-input`, `parse-context`, `limits`, `signer`, `trust`, `projection`, `output`, `secrets`, `key-views`, `sandbox`, `caps`, `certificates`, `cms`, `ocsp`, `pem-labels`, `attribute-certificates`, `asn1-tags` |
| `src/pki-errors.ts`, `src/wrapper-codes.ts` | Every code with its remedy (`src/tools/describe-engine.ts`: the doctrine and the unexposed exports) |
| `scripts/`, `fuzz/` | gate, samples and baseline, the OpenSSL corpus and validator, tool-shape, build-surface, verify-docs, release-prepare; the fuzz targets |
| `tests/`, `examples/` | vitest suites, `_`-prefixed helpers, `fixtures/pki/` (TEST-ONLY), `_fixtures/` (pinned shapes, baseline), `interop/`, `tools/`; executable examples |
| `docs/` | `AGENT_CONTRACT.md`, `KNOWLEDGE_BASE.md` (export ledger), `API_STABILITY.md`, `guides/`, `data/`, `assets/ecosystem.json`, `assets/surface.json` |

## Architecture

`JSON-RPC frame → src/server.ts → callToolDirect → tool handler (Zod parse → shared fragments → pkinative) → result by kind → content + structuredContent`.
Handlers are thin: parse, load inputs through the sandbox and the caps, call the engine under `guard()` (errors mapped in `src/pki-errors.ts` only),
return a report, a verdict (`valid` + `reasons[]`, never `isError`) or an artefact (delivered once). A failure is `isError` with `[CODE]` and `_meta.error`:
a wrapper code or the engine's `PKI_*` code verbatim (`docs/AGENT_CONTRACT.md` §6).

Adding or changing a tool touches ALL of these (`verify:docs` fails on a missed step):

1. `src/tools/<name>.ts` and its entry in `src/tools/_group-*.ts`; a new result shape also needs a dispatch branch in `src/server.ts`.
2. `tests/<name>.test.ts` (success, each code, file mode, `assertResultClean` when a key or password is involved) and `examples/<name>.json`.
3. `npm run build && npx tsx scripts/tool-shape.ts --write` — only for a deliberate structural change; `TOOL_API_VERSION` moves when a schema or a code changes.
4. README, `SERVER_INSTRUCTIONS`, `docs/AGENT_CONTRACT.md`, `docs/AI_GUIDE.md`, `docs/API_STABILITY.md`, `docs/KNOWLEDGE_BASE.md`, the tool line of `llms.txt`,
   `docs/assets/ecosystem.json`, `CHANGELOG.md`; then `npx tsx scripts/build-surface.ts --write`.

## Never touch, and what is generated

| Path | Rule |
|---|---|
| `tests/fixtures/pki/` + `SHA256SUMS`, shipped `release-notes/v*.md`, every `tests/_fixtures/tool-shape.v*.json` | Read-only: foreign TEST-ONLY material, history, frozen shapes |
| `dist/`, `coverage/`, `test-output/`, `node_modules/`, `package-lock.json` | Never read, never hand-edited |
| `src/data/pkinative/*.json` | Vendored from the engine's release tag: never edited |
| `.claude/rules/*.md`, `src/data/pkinative/code-tables.ts` | `npm run agents:rules` (from `.github/instructions/`); `node scripts/build-code-tables.mjs` |
| `tests/_fixtures/tool-shape.json` | `npx tsx scripts/tool-shape.ts --write` — only with a declared schema change |
| `tests/_fixtures/samples.sha256.json` | `npx tsx scripts/verify-samples.ts --update` after `npm run build && npm run test:generate` — only with a declared rebaseline |
| `docs/assets/surface.json` | `npx tsx scripts/build-surface.ts --write` |

## Counts and versions

38 tools, 7 prompts, 21 wrapper codes, 58 `PKI_*` error codes, 43 `PKI_REASON_*` reasons, 111 `PKI_DIAG_*` diagnostics, 22 engine limits, 9 operator variables,
99 examples, 2789 tests, 109 samples in the baseline, 23 + 5 corpus entries, 52 fixtures (42 made by OpenSSL, 10 copied from pkinative-cli 1.1.0).
`docs/assets/ecosystem.json` is the source of every count and version: a figure moves only with `npm run verify:docs` afterwards, the `pkinative` pin only with a release note.
Coverage thresholds: `vitest.config.ts` (94 / 90 / 95 / 94), never lowered.
Engine pkinative 1.1.0 (`^1.1.0`); Node.js `^22.22.2 || ^24.14.1 || ^25.8.2 || >=26.0.0`.
`tools/list` is 440,850 bytes, under its 448 KiB budget; the server instructions stay under 8 KiB.

## Releasing and governance

Human-in-the-loop, enforced: agents draft and verify; they never push, never open PRs, issues or releases, never publish, never tag, never add a `Co-Authored-By` trailer.
Protocol: [.github/AGENT_RULES.md](.github/AGENT_RULES.md); machine-readable policy: [.github/ai-governance.json](.github/ai-governance.json).
Issue drafts go to `.github/drafts/` (`npm run verify:issue`). Releases follow CONTRIBUTING.md §Release and `scripts/release-prepare.ts`; Conventional Commits.
Every runtime change gets a ROADMAP.md entry, a CHANGELOG line and a line in the next `release-notes/vX.Y.Z.md`; the version moves in lock-step (`tests/metadata.test.ts`).

## Ecosystem

[pkinative](https://github.com/Nizoka/pkinative) (the engine; ROADMAP.md lists what is upstream-blocked), [pkinative-cli](https://github.com/Nizoka/pkinative-cli) (its terminal wrapper);
pdfnative-mcp and zipnative-mcp are the sibling servers this repository mirrors.
See also: [ROADMAP.md](ROADMAP.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md).
