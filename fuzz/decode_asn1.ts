/**
 * pkinative-mcp — fuzz target: `decode_asn1`
 * =========================================
 * The generic DER / BER reader: every other reader sits on the same tag and
 * length walk, and this is the tool an agent points at bytes it cannot name.
 * Three settings: DER (the default), BER with trailing data allowed, and a
 * run of top-level values back to back.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/decode_asn1
 */

import { callEach, der, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const input = der(data);
    return callEach('decode_asn1', [
        { input },
        { input, encodingRules: 'ber', allowTrailingData: true },
        { input, sequence: true },
    ]);
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export async function fuzz(data: Uint8Array): Promise<void> {
    await run(data);
}

export default fuzz;
