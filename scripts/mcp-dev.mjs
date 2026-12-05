#!/usr/bin/env node
/**
 * pkinative-mcp — the development launcher `.mcp.json` starts
 * ============================================================
 * The server refuses a sandbox that is not an absolute path
 * (`PKINATIVE_MCP_OUTPUT_DIR`, src/cli.ts), and a project `.mcp.json` cannot
 * write one that holds on every clone: Claude Code expands `${VAR}` from its
 * own environment, where `CLAUDE_PROJECT_DIR` is not set (it is set in the
 * environment of the server it starts), so `${CLAUDE_PROJECT_DIR}/…` reached
 * the server unexpanded (issue #16).
 *
 * This launcher resolves the sandbox from its own location instead, then
 * loads the BUILT server in the same process: stdin, stdout and the signals
 * are the server's own. It prints nothing on stdout — on stdio, stdout is the
 * protocol.
 *
 * `PKINATIVE_MCP_OUTPUT_DIR`, when the operator has set it, is kept as given
 * (and validated by the server); otherwise it is `<repo>/test-output/mcp-sandbox`,
 * created if absent.
 *
 * Usage (what `.mcp.json` runs):
 *   node scripts/mcp-dev.mjs
 *
 * Exit: the server's own; 1 when `dist/cli.js` is missing (run `npm run build`).
 */
import { existsSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = resolve(import.meta.dirname, '..');
const cli = join(root, 'dist', 'cli.js');

if (!existsSync(cli)) {
    process.stderr.write('[pkinative-mcp] mcp-dev: dist/cli.js is missing — run `npm run build` first.\n');
    process.exit(1);
}
if ((process.env['PKINATIVE_MCP_OUTPUT_DIR'] ?? '').trim() === '') {
    const sandbox = join(root, 'test-output', 'mcp-sandbox');
    mkdirSync(sandbox, { recursive: true });
    process.env['PKINATIVE_MCP_OUTPUT_DIR'] = sandbox;
}
await import(pathToFileURL(cli).href);
