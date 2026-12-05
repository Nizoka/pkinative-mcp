/**
 * Certificates and CRLs as the tools load them (one object or a bundle,
 * parsed through the call's sink), the identity a leaf is matched against,
 * and the path-verdict fragments the chain tools share.
 */
import { parseCertificate, parseCertificateList, type Certificate, type CertificateList, type ServerIdentity } from 'pkinative';

import { parseIp } from './names.js';
import type { ParseContext } from './parse-context.js';
import { guard } from './pki-errors.js';
import { LABELS, loadPkiObject, type PkiInputFields, type PkiObject } from './pki-input.js';

/** The reason the engine attaches to every link whose signature was not verified. */
export const SIGNATURE_NOT_CHECKED = 'PKI_REASON_SIGNATURE_NOT_CHECKED';

/** The summary members every path verdict adds (build, validate, verify). */
export const CHAIN_SUMMARY_PROPERTIES = {
    reasonCodes: { type: 'array', items: { type: 'string' } },
    diagnosticCount: { type: 'integer' },
} as const;

/** Parse every certificate of a bundle of objects. */
export function parseCertificates(objects: readonly PkiObject[], what: string, ctx: ParseContext): Certificate[] {
    return objects.map((o) => guard(`Cannot read the ${what} (${o.source})`, () => parseCertificate(o.der, ctx.options)));
}

/** Load and parse one certificate input through the sink; a failure reads "Cannot read the <label>". */
export async function loadCertificate(input: PkiInputFields, what: string, label: string, ctx: ParseContext): Promise<Certificate> {
    const obj = await loadPkiObject(input, what, LABELS.certificate, ctx);
    return guard(`Cannot read the ${label}`, () => parseCertificate(obj.der, ctx.options));
}

/** Load and parse one CRL input through the sink. */
export async function loadCrl(input: PkiInputFields, what: string, label: string, ctx: ParseContext): Promise<{ obj: PkiObject; crl: CertificateList }> {
    const obj = await loadPkiObject(input, what, LABELS.crl, ctx);
    return { obj, crl: guard(`Cannot read the ${label}`, () => parseCertificateList(obj.der, ctx.options)) };
}

/** The `serverName` input as the schemas parse it: exactly one of host / ip. */
export interface ServerName {
    readonly host?: string | undefined;
    readonly ip?: string | undefined;
}

/** The identity the engine matches a leaf against (RFC 6125), or undefined when no `serverName` was given. */
export function serverIdentity(v: ServerName | undefined, path = 'serverName'): ServerIdentity | undefined {
    if (v === undefined) return undefined;
    if (v.host !== undefined) return { kind: 'dns', value: v.host };
    return { kind: 'ip', value: parseIp(v.ip as string, `${path}.ip`) };
}
