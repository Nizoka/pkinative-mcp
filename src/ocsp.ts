/**
 * The OCSP fragments shared by the OCSP tools and verify_certificate_chain:
 * the CertID hashes and view schema, the request nonce, and the responder
 * certificate lookup of a BasicOCSPResponse.
 */
import { parseCertificate, verifyOcspSignature, type Certificate, type OcspBasicResponse, type OcspHashAlgorithm } from 'pkinative';

import { ToolError } from './errors.js';
import type { ParseContext } from './parse-context.js';
import { guard, guardAsync } from './pki-errors.js';
import { ALGORITHM_VIEW_SCHEMA } from './views.js';
import { fromHex } from './wire.js';

export const OCSP_HASH_ALGORITHMS = ['SHA-1', 'SHA-256'] as const satisfies readonly OcspHashAlgorithm[];

export const OCSP_CERT_ID_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['hashAlgorithm', 'issuerNameHash', 'issuerKeyHash', 'serialNumber'],
    properties: { hashAlgorithm: ALGORITHM_VIEW_SCHEMA, issuerNameHash: { type: 'string', description: 'Hex.' }, issuerKeyHash: { type: 'string', description: 'Hex.' }, serialNumber: { type: 'string', description: 'Hex.' } },
} as const;

/** A nonce given as hex: 1 to 32 bytes (RFC 8954), or VALIDATION_ERROR at `path`. */
export function nonceBytes(hex: string | undefined, path: string): Uint8Array | undefined {
    if (hex === undefined) return undefined;
    const bytes = fromHex(hex);
    if (bytes === undefined || bytes.length < 1 || bytes.length > 32) {
        throw new ToolError('VALIDATION_ERROR', `${path}: expected 1 to 32 bytes of hex.`, { path });
    }
    return bytes;
}

/** Parse the certificates a BasicOCSPResponse embeds, through the sink. */
export function embeddedCertificates(basic: OcspBasicResponse, ctx: ParseContext): Certificate[] {
    return basic.certificates.map((der, i) => guard(`Cannot read the certificate embedded in the response (certs[${i}])`, () => parseCertificate(der, ctx.options)));
}

/** The first candidate whose key verifies the response signature. */
export async function findOcspSigner(basic: OcspBasicResponse, candidates: readonly Certificate[]): Promise<Certificate | undefined> {
    for (const c of candidates) {
        if (await guardAsync('Cannot verify the OCSP signature', () => verifyOcspSignature(basic, c))) return c;
    }
    return undefined;
}
