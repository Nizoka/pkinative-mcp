/**
 * pkinative-mcp — the contract every fuzz target holds
 * ====================================================
 * A read tool takes bytes from anywhere: a certificate an agent was handed, a
 * CMS blob from a mail, a PEM text pasted into a chat. The consumer contract
 * (docs/AGENT_CONTRACT.md) promises that such a call either succeeds or fails
 * with ONE documented code — a wrapper code or a `PKI_*` engine code — and
 * that two of those codes are never the answer to an input: `ENGINE_ERROR`
 * (something that is not a `PkiError` escaped a handler) and `PKI_INTERNAL`
 * (an engine invariant broke). So a success is a result, a documented refusal
 * is a result, and everything else — an uncoded failure, a code outside the
 * vocabulary, one of the two defect codes, a result that does not serialise,
 * a polluted `Object.prototype` — is a finding the fuzzer reports.
 *
 * The targets go through `callToolDirect`, the function the `tools/call`
 * handler of the server runs: the Zod boundary, the caps, the shared input
 * fragments, the engine under `guard()`, the result shaping. They are
 * TypeScript that imports `src/` directly: ClusterFuzzLite bundles each one,
 * with the server and its three runtime dependencies, into
 * `dist/fuzz/<target>.js` (.clusterfuzzlite/build.sh), and
 * tests/tools/fuzz-targets.test.ts runs the same files against `src/` on
 * every test run.
 *
 * No file is read and none is written: `PKINATIVE_MCP_OUTPUT_DIR` and
 * `PKINATIVE_MCP_CACHE_DIR` are unset in the fuzzing image, so the sandbox
 * and the cache are off and every input travels inline.
 *
 * @module fuzz/_contract
 */

import { PKI_ERROR_CODES } from '../src/pki-errors.js';
import { callToolDirect, ensureEngineReady } from '../src/server.js';
import { WRAPPER_CODE_NAMES } from '../src/wrapper-codes.js';

/** A fuzz finding: an invariant of the tool boundary that a refusal cannot excuse. */
export class InvariantError extends Error {
    constructor(message: string) {
        super(`pkinative-mcp fuzz: ${message}`);
        this.name = 'InvariantError';
    }
}

/** Throw an InvariantError when `holds` is false. */
export function invariant(holds: boolean, message: string): void {
    if (!holds) throw new InvariantError(message);
}

/** Every code a call may fail with: the wrapper codes and the engine's `PKI_*` codes. */
export const DOCUMENTED_CODES: ReadonlySet<string> = new Set<string>([...WRAPPER_CODE_NAMES, ...PKI_ERROR_CODES]);

/** Documented, and never the answer to an input: each one names a defect. */
export const DEFECT_CODES: ReadonlySet<string> = new Set<string>(['ENGINE_ERROR', 'PKI_INTERNAL']);

/** The part of a `tools/call` result the contract reads. */
export interface ToolOutcome {
    readonly isError?: boolean | undefined;
    readonly content: ReadonlyArray<{ readonly type: string; readonly text?: string | undefined }>;
    readonly structuredContent?: unknown;
    readonly _meta?: Record<string, unknown> | undefined;
}

/** What one call came to: a success, or a refusal with its code. */
export interface Outcome {
    readonly ok: boolean;
    readonly code: string | null;
}

const ERROR_LINE = / failed \[([A-Z][A-Z0-9_]+)\]: /;

/** The code of a failed call — `_meta.error.code`, else the `[CODE]` of the text — or null when it carries none. */
export function codeOf(result: ToolOutcome): string | null {
    const meta = (result._meta?.['error'] as { code?: unknown } | undefined)?.code;
    if (typeof meta === 'string') return meta;
    const text = result.content.find((c) => c.type === 'text')?.text ?? '';
    return ERROR_LINE.exec(text)?.[1] ?? null;
}

/**
 * Hold one result to the contract.
 *
 * @throws InvariantError when the result is neither a serialisable success
 *   nor a refusal with a documented code that is not a defect code.
 */
export function assertOutcome(tool: string, result: ToolOutcome): Outcome {
    invariant(Array.isArray(result.content) && result.content.length > 0, `${tool} returned no content`);
    if (result.isError !== true) {
        const structured = result.structuredContent;
        invariant(typeof structured === 'object' && structured !== null && !Array.isArray(structured), `${tool} succeeded without a structuredContent object`);
        // The transport serialises every result: a cycle or a BigInt would only surface on the wire.
        invariant(typeof JSON.stringify(result) === 'string', `${tool} returned a result that does not serialise`);
        return { ok: true, code: null };
    }
    const code = codeOf(result);
    invariant(code !== null, `${tool} failed without a code`);
    invariant(DOCUMENTED_CODES.has(code as string), `${tool} failed with ${String(code)}, which is not in the documented vocabulary`);
    invariant(!DEFECT_CODES.has(code as string), `${tool} answered an input with the defect code ${String(code)}`);
    return { ok: false, code };
}

const PROTOTYPE_KEYS: ReadonlySet<string> = new Set(Object.getOwnPropertyNames(Object.prototype));

/** Object.prototype carries no key a parser could have planted. */
export function assertPrototypeClean(): void {
    invariant(Object.getOwnPropertyNames(Object.prototype).every((k) => PROTOTYPE_KEYS.has(k)), 'Object.prototype gained a property');
}

/** One call through the server's own `tools/call` path, held to the contract. */
export async function callTool(tool: string, args: Record<string, unknown>): Promise<Outcome> {
    await ensureEngineReady();
    const outcome = assertOutcome(tool, await callToolDirect(tool, args));
    assertPrototypeClean();
    return outcome;
}

/** The same bytes under every variant of a tool's arguments, in order. */
export async function callEach(tool: string, variants: ReadonlyArray<Record<string, unknown>>): Promise<Outcome[]> {
    const outcomes: Outcome[] = [];
    for (const args of variants) outcomes.push(await callTool(tool, args));
    return outcomes;
}

/** The fuzzer's bytes as the inline DER input fragment of a tool. */
export function der(data: Uint8Array): { derBase64: string } {
    return { derBase64: Buffer.from(data).toString('base64') };
}

/** The fuzzer's bytes as the inline PEM input fragment of a tool: latin1, so every byte is one character. */
export function pem(data: Uint8Array): { pem: string } {
    return { pem: Buffer.from(data).toString('latin1') };
}
