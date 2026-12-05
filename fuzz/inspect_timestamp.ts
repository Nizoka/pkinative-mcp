/**
 * pkinative-mcp — fuzz target: `inspect_timestamp`
 * ===============================================
 * The RFC 3161 reader: a TimeStampResp or a bare time-stamp token, down to
 * the TSTInfo, by default and under strict.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/inspect_timestamp
 */

import { callEach, der, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const input = der(data);
    return callEach('inspect_timestamp', [
        { input },
        { input, strict: true },
    ]);
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export async function fuzz(data: Uint8Array): Promise<void> {
    await run(data);
}

export default fuzz;
