/**
 * pkinative-mcp — fuzz target: `convert_pem`
 * =========================================
 * The PEM reader (RFC 7468): the block scanner that sits in front of every
 * `pem` input of the catalogue. Three settings: strict, lax, and strict with
 * the first block extracted and re-emitted.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/convert_pem
 */

import { callEach, pem, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const input = pem(data);
    return callEach('convert_pem', [
        { mode: 'decode', input },
        { mode: 'decode', input, pemMode: 'lax' },
        { mode: 'decode', input, extractIndex: 0, encoding: 'pem' },
    ]);
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export async function fuzz(data: Uint8Array): Promise<void> {
    await run(data);
}

export default fuzz;
