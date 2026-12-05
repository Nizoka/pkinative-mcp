/**
 * The PEM label rules every tool that takes a `label` applies: the RFC 7468
 * grammar this server accepts, the refusal of a private-key label, and the
 * MIME type of the DER form by label. Shared by the encoding, OCSP-request
 * and time-stamp-request tools.
 */
import { SecurityError } from './errors.js';
import { isSecretLabel, LABELS } from './pki-input.js';

/** The RFC 7468 label grammar this server accepts: upper-case words and digits, single spaces between them. */
export const PEM_LABEL_PATTERN = '^[A-Z0-9]+( [A-Z0-9]+)*$';
export const MAX_PEM_LABEL_LENGTH = 64;

const MIME_BY_LABEL: Readonly<Record<string, string>> = {
    ...Object.fromEntries(LABELS.certificate.map((l) => [l, 'application/pkix-cert'])),
    ...Object.fromEntries(LABELS.csr.map((l) => [l, 'application/pkcs10'])),
    ...Object.fromEntries(LABELS.crl.map((l) => [l, 'application/pkix-crl'])),
    ...Object.fromEntries(LABELS.cms.map((l) => [l, 'application/pkcs7-mime'])),
};

/** The MIME type of the DER form of a PEM block, by label. */
export function mimeTypeForLabel(label: string): string {
    return MIME_BY_LABEL[label] ?? 'application/octet-stream';
}

/** Refuse a label that names key material: this server never produces or serves a private key. */
export function assertProducibleLabel(label: string, what: string): void {
    if (isSecretLabel(label)) {
        throw new SecurityError(`${what} '${label}' names private-key material: this server never produces, extracts or serves a private key.`, { label, remedy: 'inspect_private_key' });
    }
}
