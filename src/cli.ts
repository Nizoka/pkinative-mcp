#!/usr/bin/env node
/**
 * CLI entry — wires the MCP server to a stdio transport (default) or a
 * Streamable HTTP endpoint when PKINATIVE_MCP_PORT is set.
 *
 * Protocol: MCP 2026-07-28 (stateless, `server/discover`, `subscriptions/listen`)
 * with automatic fallback to the 2025-era `initialize` handshake, so both
 * current and legacy clients (Claude Desktop, Cursor, Continue, …) are served
 * by the same binary.
 *
 * Transport selection:
 *   - stdio (default): suitable for local host integration (Claude Desktop, Cursor, etc.)
 *   - PKINATIVE_MCP_MAX_INPUT_BYTES / PKINATIVE_MCP_MAX_KDF_ITERATIONS /
 *     PKINATIVE_MCP_MAX_PATHS_EXPLORED are the operator ceilings per-call
 *     `limits` cannot exceed (read once; an invalid value refuses to start).
 *   - PKINATIVE_MCP_AT pins the instant every omitted `at` / `notBefore` /
 *     `signingTime` falls back to (read once; an invalid value refuses to start).
 *   - PKINATIVE_MCP_PASSWORD is the operator-side password source (its value
 *     is never logged; only its presence is).
 *   - HTTP: set PKINATIVE_MCP_PORT=<port> to expose the MCP endpoint on that port.
 *           Requests are POST /mcp (2026-07-28 clients send `Mcp-Method` / `Mcp-Name`
 *           headers and the `_meta` envelope; 2025-era clients use `initialize`).
 *           GET/DELETE answer 405 (stateless serving; no SSE resumability).
 *           Bound to the loopback only (127.0.0.1, and [::1] where the host has it); foreign
 *           Host/Origin headers are rejected (403) before any body byte is read.
 *
 * @example Claude Desktop config (stdio)
 * ```json
 * {
 *   "mcpServers": {
 *     "pkinative": {
 *       "command": "npx",
 *       "args": ["-y", "pkinative-mcp"],
 *       "env": { "PKINATIVE_MCP_OUTPUT_DIR": "/Users/me/Documents/mcp-pki" }
 *     }
 *   }
 * }
 * ```
 *
 * @example HTTP mode
 * ```bash
 * PKINATIVE_MCP_PORT=3000 npx pkinative-mcp
 * # Then connect via: http://127.0.0.1:3000/mcp
 * ```
 */
import { isAbsolute } from 'node:path';

import { getCeilings, MAX_INPUT_BYTES_ENV, MAX_KDF_ITERATIONS_ENV, MAX_PATHS_EXPLORED_ENV, STDIO_MAX_FRAME_BYTES } from './caps.js';
import { PASSWORD_ENV } from './secrets.js';
import { createServer, ensureEngineReady, inFlightRequests, whenIdle } from './server.js';
import { AT_ENV, formatInstant, readPinnedInstant } from './time.js';

/** How long the stdio server keeps answering requests in flight after its input ended. */
const STDIO_DRAIN_MS = 60_000;
/** The same bound after SIGINT / SIGTERM. */
const STDIO_SIGNAL_GRACE_MS = 5_000;

function log(line: string): void {
    process.stderr.write(`[pkinative-mcp] ${line}\n`);
}

async function main(): Promise<void> {
    await ensureEngineReady();
    // Operator knobs are read once; an invalid value throws before serving.
    const ceilings = getCeilings();
    for (const [env, value] of [[MAX_INPUT_BYTES_ENV, ceilings.maxInputBytes], [MAX_KDF_ITERATIONS_ENV, ceilings.maxKdfIterations], [MAX_PATHS_EXPLORED_ENV, ceilings.maxPathsExplored]] as const) {
        if (process.env[env] !== undefined && process.env[env] !== '') log(`${env} = ${value}`);
    }
    const pinned = readPinnedInstant();
    if (pinned !== null) log(`${AT_ENV} = ${formatInstant(pinned)}`);
    if ((process.env[PASSWORD_ENV] ?? '') !== '') log(`${PASSWORD_ENV} is set (value never logged)`);

    const factory = (): ReturnType<typeof createServer> => createServer();
    const onerror = (err: Error): void => log(`transport error: ${err.message}`);
    // B2-054: an operator knob is valid or the server does not start — never a silent fallback to stdio.
    const portEnv = process.env['PKINATIVE_MCP_PORT'];
    const portText = portEnv?.trim() ?? '';
    const port = portText !== '' ? Number(portText) : null;
    if (port !== null && (!/^\d+$/.test(portText) || port < 1 || port > 65535)) {
        throw new Error(`PKINATIVE_MCP_PORT must be an integer between 1 and 65535 (got ${JSON.stringify(portEnv)}); unset it for stdio.`);
    }
    // A2-039: the sandbox is an absolute path (README) or the server does not start.
    const outputDir = process.env['PKINATIVE_MCP_OUTPUT_DIR'];
    if (outputDir !== undefined && outputDir.trim() !== '' && !isAbsolute(outputDir.trim())) {
        throw new Error(`PKINATIVE_MCP_OUTPUT_DIR must be an absolute path (got ${JSON.stringify(outputDir)}).`);
    }

    if (port !== null) {
        // --- HTTP / Streamable HTTP transport ---
        const { createMcpHandler } = await import('@modelcontextprotocol/server');
        const { closeHttpServers, createMcpRequestListener, hardenHttpServer, MAX_REQUEST_BODY_BYTES, SHUTDOWN_GRACE_MS } = await import('./http.js');
        const { createServer: createHttpServer } = await import('node:http');
        const { readHttpToken } = await import('./auth.js');
        // Opt-in bearer token (PKINATIVE_MCP_HTTP_TOKEN); a weak value throws before we listen.
        const httpToken = readHttpToken();

        // Both eras: 2026-07-28 requests are served by a fresh per-request instance;
        // 2025-era requests fall back to the stateless streamable-HTTP idiom.
        // A2-045: the SDK's own body bound (4 MiB by default) is raised to the documented 256 MiB envelope.
        const handler = createMcpHandler(factory, { legacy: 'stateless', onerror, maxRequestBodySize: MAX_REQUEST_BODY_BYTES });
        const origin = `http://127.0.0.1:${port}`;
        // One listener for both loopback addresses: guards before the body, bounded bodies (src/http.ts).
        const listener = createMcpRequestListener({ handler, origin, httpToken, onerror });
        const listenOn = (host: string, ipv6Only: boolean): Promise<ReturnType<typeof createHttpServer>> => {
            const server = createHttpServer(listener);
            hardenHttpServer(server);
            return new Promise((resolve, reject) => {
                server.once('error', reject);
                server.listen({ port, host, ipv6Only }, () => {
                    server.off('error', reject);
                    server.on('error', (err) => onerror(err));
                    resolve(server);
                });
            });
        };

        const servers = [await listenOn('127.0.0.1', false)];
        // `localhost` resolves to ::1 first on many hosts: listen there too, best effort (IPv4 stays the contract).
        try {
            servers.push(await listenOn('::1', true));
        } catch (err) {
            const code = (err as NodeJS.ErrnoException).code ?? 'unknown';
            log(code === 'EADDRINUSE'
                ? `[::1]:${port} is held by another process: http://localhost:${port} may reach it — use ${origin}/mcp`
                : `IPv6 loopback unavailable (${code}): serving ${origin}/mcp only`);
        }

        let stopping = false;
        const shutdown = async (signal: string): Promise<void> => {
            if (stopping) {
                log(`received ${signal} again, exiting now`);
                process.exit(1);
            }
            stopping = true;
            log(`received ${signal}, shutting down (requests in flight get ${SHUTDOWN_GRACE_MS / 1000} s)...`);
            try {
                await closeHttpServers(servers);
                await handler.close();
            } finally {
                process.exit(0);
            }
        };
        process.on('SIGINT', () => void shutdown('SIGINT'));
        process.on('SIGTERM', () => void shutdown('SIGTERM'));

        const where = servers.length > 1 ? `${origin}/mcp and http://[::1]:${port}/mcp` : `${origin}/mcp`;
        log(`ready (HTTP transport, MCP 2026-07-28 + legacy) on ${where}${httpToken !== null ? ' — bearer token required' : ' — no authentication (loopback only)'}`);
    } else {
        // --- stdio transport (default) ---
        const { serveStdio, StdioServerTransport } = await import('@modelcontextprotocol/server/stdio');

        // SDK v2 caps a single stdio frame at 10 MiB by default and closes the
        // transport (exiting the server) on overflow. Our tools legitimately
        // accept far larger inputs (multi-MiB PEM bundles and CMS messages), so
        // raise the cap to the server's own envelope (see STDIO_MAX_FRAME_BYTES).
        // The transport reads a pass-through, not stdin itself: when the input ends, the
        // requests already accepted are answered before the transport sees the end
        // (`node dist/cli.js < requests.jsonl` gets every answer), within a bound.
        const { PassThrough } = await import('node:stream');
        const input = new PassThrough();
        process.stdin.pipe(input, { end: false });
        const drain = async (boundMs: number): Promise<void> => {
            const deadline = Date.now() + boundMs;
            // A request still in the pipe is dispatched within a turn of the event loop:
            // let it start before asking whether anything is running.
            do {
                await new Promise<void>((resolve) => setImmediate(resolve));
                await whenIdle(Math.max(0, deadline - Date.now()));
                await new Promise<void>((resolve) => setImmediate(resolve));
            } while (inFlightRequests() > 0 && Date.now() < deadline);
            if (inFlightRequests() > 0) log(`${inFlightRequests()} request(s) still running after ${boundMs / 1000} s: closing without their answers`);
        };
        let inputEnding = false;
        const endInput = (): void => {
            if (inputEnding) return;
            inputEnding = true;
            void drain(STDIO_DRAIN_MS).then(() => input.end());
        };
        process.stdin.once('end', endInput);
        process.stdin.once('close', endInput);
        // pipe() does not forward a source error: log it and end the input as if it had closed.
        process.stdin.on('error', (err) => {
            onerror(err);
            endInput();
        });
        const transport = new StdioServerTransport(input, process.stdout, { maxBufferSize: STDIO_MAX_FRAME_BYTES });

        // The opening exchange pins the protocol era for this process
        // (`server/discover` probe → 2026-07-28, `initialize` → legacy).
        const handle = serveStdio(factory, { legacy: 'serve', onerror, transport });

        let stopping = false;
        const shutdown = async (signal: string): Promise<void> => {
            if (stopping) {
                log(`received ${signal} again, exiting now`);
                process.exit(1);
            }
            stopping = true;
            log(`received ${signal}, shutting down...`);
            try {
                // Stop reading; answer what is running (a short bound: a signal asks for a prompt exit).
                process.stdin.unpipe(input);
                await drain(STDIO_SIGNAL_GRACE_MS);
                await handle.close();
            } finally {
                process.exit(0);
            }
        };
        process.on('SIGINT', () => void shutdown('SIGINT'));
        process.on('SIGTERM', () => void shutdown('SIGTERM'));

        log('ready (stdio transport, MCP 2026-07-28 + legacy)');
    }
}

main().catch((err: unknown) => {
    // Configuration errors (weak token, bad ceiling, bad pin) are reported as one clean line; anything
    // unexpected keeps its stack so the operator can file it. A password value is never part of either.
    const configError = err instanceof Error && /PKINATIVE_MCP_/.test(err.message);
    const message = err instanceof Error ? (configError ? err.message : err.stack ?? err.message) : String(err);
    log(`fatal: ${message}`);
    process.exit(1);
});
