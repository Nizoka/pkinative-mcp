/**
 * pkinative-mcp — fuzz target: `inspect_cms`
 * =========================================
 * The CMS SignedData reader (RFC 5652): the digest algorithms, the
 * encapsulated content, the certificates and every SignerInfo with its
 * attributes — under DER, and under BER, the rules legacy producers write.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/inspect_cms
 */

import { callEach, der, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const signedData = der(data);
    return callEach('inspect_cms', [
        { signedData },
        { signedData, encodingRules: 'ber' },
    ]);
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export async function fuzz(data: Uint8Array): Promise<void> {
    await run(data);
}

export default fuzz;
