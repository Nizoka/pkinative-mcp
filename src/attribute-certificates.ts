/**
 * Attribute certificates (RFC 5755) as the tools load and name them: the
 * loader with its not-an-AC remedy, the one-line holder and issuer, and the
 * compact reference. Shared by inspect_attribute_certificate and
 * verify_attribute_certificate_signature.
 */
import { parseAttributeCertificate, type AttributeCertificate, type GeneralName } from 'pkinative';

import type { ParseContext } from './parse-context.js';
import { guard } from './pki-errors.js';
import { LABELS, loadPkiObject, type PkiInputFields } from './pki-input.js';
import { formatInstant } from './time.js';
import { dn, generalNameView } from './views.js';

/** A public-key certificate or a request given here fails on its version: the remedy names the tools that read them. */
export const NOT_AN_ATTRIBUTE_CERTIFICATE_REMEDY = 'if the input is a public-key certificate, read it with inspect_certificate; a PKCS#10 request with inspect_csr';

/** One line naming the holder: the certificate it is bound to, a name, or a digest. */
export function holderLine(ac: AttributeCertificate): string {
    const h = ac.holder;
    const line = (list: readonly GeneralName[]): string => list.map((gn) => {
        const v = generalNameView(gn);
        return String(v['name'] ?? v['value'] ?? v['address'] ?? v['oid'] ?? v['typeId'] ?? v['kind']);
    }).join(', ');
    if (h.baseCertificateId !== undefined) return `certificate ${h.baseCertificateId.serial.hex} of ${line(h.baseCertificateId.issuer)}`;
    if (h.entityName !== undefined) return line(h.entityName);
    return h.objectDigestInfo === undefined ? '(empty)' : `object digest (${h.objectDigestInfo.digestedObjectType})`;
}

/** One line naming the AC issuer. */
export function issuerLine(ac: AttributeCertificate): string {
    const i = ac.issuer;
    if (i.name !== undefined) return dn(i.name);
    if (i.issuerName === undefined) return `(${i.form})`;
    return i.issuerName.map((gn) => {
        const v = generalNameView(gn);
        return String(v['name'] ?? v['value'] ?? v['kind']);
    }).join(', ');
}

/** The compact identity of an attribute certificate (for the signature verdict and summaries). */
export function attributeCertificateRef(ac: AttributeCertificate): { readonly serialNumber: string; readonly holder: string; readonly issuer: string; readonly notBefore: string; readonly notAfter: string } {
    return {
        serialNumber: ac.serialNumber.hex,
        holder: holderLine(ac),
        issuer: issuerLine(ac),
        notBefore: formatInstant(ac.validity.notBefore.epochMilliseconds),
        notAfter: formatInstant(ac.validity.notAfter.epochMilliseconds),
    };
}

export const ATTRIBUTE_CERTIFICATE_REF_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['serialNumber', 'holder', 'issuer', 'notBefore', 'notAfter'],
    properties: { serialNumber: { type: 'string' }, holder: { type: 'string' }, issuer: { type: 'string' }, notBefore: { type: 'string' }, notAfter: { type: 'string' } },
} as const;

/** Load and parse the `attributeCertificate` input (shared with the signature verdict). */
export async function loadAttributeCertificate(input: PkiInputFields, ctx: ParseContext, decodeExtensions = true): Promise<AttributeCertificate> {
    const obj = await loadPkiObject(input, 'attributeCertificate', LABELS.attributeCertificate, ctx);
    return guard('Cannot read the attribute certificate', () => parseAttributeCertificate(obj.der, { ...ctx.options, decodeExtensions }),
        { PKI_X509_VERSION_INVALID: NOT_AN_ATTRIBUTE_CERTIFICATE_REMEDY });
}
