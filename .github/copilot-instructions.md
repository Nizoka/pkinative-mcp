# pkinative-mcp — instructions for coding agents

pkinative-mcp is the official Model Context Protocol server of [pkinative](https://github.com/Nizoka/pkinative), a zero-dependency PKI engine.
It is a thin, strict wrapper: every PKI decision is the engine's; the server validates inputs, calls the engine, and reports.
The shared rules are [AGENTS.md](../AGENTS.md); agents that *use* the server read [docs/AGENT_CONTRACT.md](../docs/AGENT_CONTRACT.md).

## Non-negotiables

1. **Three runtime dependencies.** `pkinative`, `@modelcontextprotocol/server`, `zod` — never a fourth.
2. **The whole surface, and only it.** Every runtime export of the engine is reached by a tool (`docs/data/core-exports.json`); nothing the engine refuses by doctrine
   is added: no key generation or export, no PKCS#8 / PKCS#12 / CRL / OCSP-response / time-stamp-response writer.
3. **No network.** No socket, no fetch, no DNS, no URL from a tool argument. Revocation evidence and time-stamp tokens are inputs.
4. **Secrets.** Never print, log, cache or return a password or key material; key and PKCS#12 reports are allow-list views (`src/key-views.ts`).
5. **Process contract.** On stdio, stdout carries JSON-RPC frames only; logs go to stderr. No `console.*` in `src/`.
6. **Errors and verdicts.** Every engine call runs inside `guard()` / `guardAsync()` (`src/pki-errors.ts`); a failure is an `isError` result with one documented code;
   a negative verdict is `valid: false` + `reasons[]`, never `isError`.
7. **Boundary.** Zod `strictObject` in lock-step with the JSON Schema; file I/O only under `PKINATIVE_MCP_OUTPUT_DIR` through `src/sandbox.ts`, never overwriting.
8. **Additive.** Default responses and the bytes written for pinned inputs do not change within a major; the live catalogue stays a superset
   of every frozen `tests/_fixtures/tool-shape.v*.json`.
9. **Strict TypeScript.** ESM, relative imports with `.js`, no `any`; English everywhere.
10. **Human-in-the-loop.** Agents never push, tag, publish or open PRs/issues/releases, and never add `Co-Authored-By` trailers.

## Where to look

- Catalogue: `src/tools/_registry.ts` and `src/tools/_group-*.ts`; one tool per file under `src/tools/`; prompts and `SERVER_INSTRUCTIONS` in `src/server.ts`.
- Counts and versions: `docs/assets/ecosystem.json` (`npm run verify:docs` holds every document to it).
- Area rules: `.github/instructions/` — ci, mcp-server, release, security, testing, tools (applied by `applyTo`).

## Before you say "done"

`npm run gate:fast` green, then `npm run build` and the change exercised on the built server (`node dist/cli.js`); for a tool change, the test, the example,
the tool-shape fixture and the documents updated together (AGENTS.md §Architecture). Keep replies short: targeted edits, no restated code, no new Markdown file unless asked.
