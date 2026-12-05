/**
 * pkinative-mcp — fuzz target: `inspect_crl`
 * =========================================
 * The CRL reader (RFC 5280 §5): the issuer, the update instants, the entries
 * and their extensions, by default and under strict.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/inspect_crl
 */

import { callEach, der, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const crl = der(data);
    return callEach('inspect_crl', [
        { crl },
        { crl, strict: true },
    ]);
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export async function fuzz(data: Uint8Array): Promise<void> {
    await run(data);
}

export default fuzz;
