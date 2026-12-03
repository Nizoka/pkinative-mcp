/**
 * pkinative-mcp — fuzz target: `inspect_certificate`
 * =================================================
 * The RFC 5280 certificate reader, the deepest path of the catalogue: the
 * envelope, the names, the validity and every extension decoder. Three
 * settings: the default, the extensions kept raw (the shorter path a caller
 * takes precisely when the input is hostile), and strict with the
 * self-signature checked.
 *
 * The contract is fuzz/_contract.ts: a success or a documented refusal is a
 * result; an uncoded failure, `ENGINE_ERROR` or `PKI_INTERNAL` is a finding.
 *
 * @module fuzz/inspect_certificate
 */

import { callEach, der, type Outcome } from './_contract.js';

/** The fuzzer's bytes under every argument variant of the tool, in order. */
export function run(data: Uint8Array): Promise<Outcome[]> {
    const certificate = der(data);
    return callEach('inspect_certificate', [
        { certificate },
        { certificate, rawExtensions: true },
        { certificate, strict: true, checkSelfSignature: true },
    ]);
}

/**
 * @param data Bytes chosen by the fuzzer.
 */
export async function fuzz(data: Uint8Array): Promise<void> {
    await run(data);
}

export default fuzz;
