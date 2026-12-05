---
description: "Use when editing the MCP transports, the request handlers, tool dispatch, projection, resources, the cache gate or the boot-time operator knobs of pkinative-mcp."
applyTo: "src/server.ts,src/cli.ts,src/http.ts,src/auth.ts,src/resources.ts,src/cache.ts,src/projection.ts,src/diagnostics.ts,src/time.ts,src/index.ts"
---
# MCP server

## Transport and lifecycle

- stdio by default; Streamable HTTP when `PKINATIVE_MCP_PORT` is set: loopback bind, Host / Origin guard (`src/http.ts`, 403), and the opt-in bearer token `PKINATIVE_MCP_HTTP_TOKEN` (`src/auth.ts`: ≥ 16 chars, no whitespace, constant-time compare, 401 + `WWW-Authenticate`) as the only authentication.
- SDK `@modelcontextprotocol/server` ^2.0.0: MCP 2026-07-28 with `server/discover`, and the automatic legacy `initialize` fallback. Stay on the low-level `Server` + `setRequestHandler` surface: `McpServer.registerTool` would validate `structuredContent` against the projected output schemas and break `verbosity` / `fields`.
- The nine operator variables are read ONCE at boot (`src/cli.ts`, `src/caps.ts`, `src/time.ts`, `src/secrets.ts`), never per call; an invalid value refuses to start; only the PRESENCE of a secret is logged; all are declared in `server.json` (`tests/metadata.test.ts`).
- Every engine call runs with the diagnostics sink installed (`src/diagnostics.ts`), so the engine's `console.warn` fallback never reaches stdout. Close gracefully on SIGINT / SIGTERM.

## Dispatch and results

- A tool-level error is an `isError` result, `"<tool> failed [CODE]: message"` + `_meta.error`, never a throw across the MCP boundary. The one protocol-level exception: an unknown tool name is JSON-RPC `-32602` `[UNKNOWN_TOOL] Unknown tool: <name>`.
- Results are dispatched by `kind` (`src/tools/_definition.ts`: read, verdict, artefact, engine, explain, governance); a new result shape needs its branch in `src/server.ts`.
- Read tools are projectable: `verbosity: 'summary'` collapses to the tool's summary, `fields` keeps dot-paths (≤ 16, `src/projection.ts`); the advertised `outputSchema` is the full shape with every property optional (`projectableOutputSchema`), so test a new field on the default, `summary` and projected paths.
- Artefacts are delivered ONCE: an embedded `resource` block (base64 DER) inline or a `resource_link` in file mode, never duplicated in `structuredContent`.
- Every tool ships `_meta.apiVersion` (`TOOL_API_VERSION`, `src/version.ts`); it moves when a cached response would become unsafe to serve.
- `SERVER_INSTRUCTIONS` (decision tree and pitfalls) stays under 8 KiB and moves with every tool change. Never echo the HTTP token, a password, a key byte or an absolute sandbox path in a result, an error or stderr.

## Resources

- `resources/list` / `resources/read` (`src/resources.ts`) expose the sandbox only (`pkinative://output/…`), bounded by `MAX_LISTED_RESOURCES` / `MAX_RESOURCE_WALK_DEPTH` / `MAX_RESOURCE_READ_BYTES`, after a realpath check of the file itself. Key material is never listed or served: by extension (`SECRET_EXTENSIONS`) and by content.

## The cache gate

- `isCacheable` (`src/server.ts`) serves the opt-in cache (`PKINATIVE_MCP_CACHE_DIR`, plaintext at rest, `src/cache.ts`). NEVER cacheable: a `path` input, a call carrying a `password` or a `signer`, `outputMode: 'file'`, a `'random'` serial or nonce, a `'now'` or clock-dependent instant (an omitted `at` / `notBefore` / `signingTime` without `PKINATIVE_MCP_AT`), `describe_engine`, `draft_governance_issue`, the key tools `inspect_private_key`, `inspect_pkcs12`, `open_pkcs12` (their input is key material, encrypted or not) and the any-PEM tools `compute_fingerprint`, `convert_pem` (a private key PEM is accepted), and any call whose inline input holds private-key material (a PEM bundle with a key block, a key in DER, base64 or hex: `isSecretMaterial`, checked by `src/cache.ts` before a key is computed), and any input nested deeper than the walk of the gates (`WALK_DEPTH`, fail closed). The key namespace carries the tool API, package, engine and Node.js versions (a host-dependent verdict is never served to another runtime) and the three operator ceilings (an answer computed under a looser ceiling is never served under a tighter one).
- A new tool whose output depends on a secret, the clock, the environment or an operator knob declares `cacheable: false` or lists its `instantInputs`; a miss here is silent and wrong (`tests/cache-policy.test.ts`).
