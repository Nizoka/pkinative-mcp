/**
 * pkinative-mcp — fuzz target: `inspect_timestamp_request`
 * ========================================================
 * The time-stamp request reader (RFC 3161 §2.4.1): the message imprint, the
 * policy, the nonce, certReq and the extensions, by default and under strict.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/inspect_timestamp_request
 */

import { callEach, der, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const request = der(data);
    return callEach('inspect_timestamp_request', [
        { request },
        { request, strict: true },
    ]);
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export async function fuzz(data: Uint8Array): Promise<void> {
    await run(data);
}

export default fuzz;
