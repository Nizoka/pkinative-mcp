/**
 * pkinative-mcp — fuzz target: `inspect_ocsp_request`
 * ===================================================
 * The OCSP request reader (RFC 6960 §4.1): every CertID asked about, the
 * requestor name, the nonce, the extensions and the optional signature, by
 * default and under strict.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/inspect_ocsp_request
 */

import { callEach, der, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const request = der(data);
    return callEach('inspect_ocsp_request', [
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
