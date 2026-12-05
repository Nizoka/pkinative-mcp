/**
 * The CMS and RFC 3161 fragments shared by the CMS and time-stamp tools:
 * loading a SignedData and picking a signer, the CMS artefact output
 * options, the message imprint hashes and digest input, and the wire view
 * of a time-stamp verdict (verify_timestamp, and verify_cms per signer).
 */
import { parseSignedData, type SignedData, type SignerInfo, type TimeStampHashAlgorithm, type VerifyTimeStampTokenReport } from 'pkinative';

import { ToolError } from './errors.js';
import { outputInputProperties } from './output.js';
import type { ParseContext } from './parse-context.js';
import { guard } from './pki-errors.js';
import { LABELS, loadPkiObject, type PkiInputFields } from './pki-input.js';
import { formatInstant } from './time.js';
import { REASONS_OUTPUT_PROPERTY } from './trust.js';
import { CERTIFICATE_REF_SCHEMA, certificateRef, reasonsView } from './views.js';
import { fromHex } from './wire.js';

export const ALLOW_TRAILING_DATA_INPUT_PROPERTY = {
    allowTrailingData: { type: 'boolean', default: false, description: 'Ignore bytes after the ContentInfo (the zero padding of a PDF /Contents). Default false: trailing bytes are PKI_ASN1_TRAILING_DATA.' },
} as const;

/** Load and parse one SignedData input through the call's sink. */
export async function loadSignedData(input: PkiInputFields, what: string, ctx: ParseContext, allowTrailingData = false): Promise<{ der: Uint8Array; source: string; signedData: SignedData }> {
    const obj = await loadPkiObject(input, what, LABELS.cms, ctx);
    const signedData = guard('Cannot read the SignedData', () => parseSignedData(obj.der, { ...ctx.options, allowTrailingData }));
    return { der: obj.der, source: obj.source, signedData };
}

/** The signer at `index`, or NOT_FOUND naming how many there are. */
export function signerAt(sd: SignedData, index: number, path = 'signerIndex'): SignerInfo {
    const signerInfo = sd.signerInfos[index];
    if (signerInfo === undefined) {
        throw new ToolError('NOT_FOUND', `${path} ${index} is out of range: the SignedData has ${sd.signerInfos.length} signer(s).`, { path, signerIndex: index, signerCount: sd.signerInfos.length });
    }
    return signerInfo;
}

/** The CMS artefact output options shared with amend_cms. */
export const CMS_OUTPUT_INPUT_PROPERTIES = outputInputProperties('der', '.p7s .p7m .p7b .cms .der for der; .pem for pem');
export const CMS_PEM_LABEL = 'CMS';
export const CMS_MIME_TYPE = 'application/pkcs7-signature';
export const CMS_DER_EXTENSIONS: readonly string[] = ['.p7s', '.p7m', '.p7b', '.cms', '.der'];

/** The message imprint algorithms, spelt as `hashAlgorithm` takes them (inspect_timestamp_request reports the same spelling). */
export const TIMESTAMP_HASHES = ['SHA-256', 'SHA-384', 'SHA-512'] as const satisfies readonly TimeStampHashAlgorithm[];

/** A message digest given as hex (at least one byte), or VALIDATION_ERROR at `path`. */
export function digestBytes(hex: string | undefined, path: string): Uint8Array | undefined {
    if (hex === undefined) return undefined;
    const bytes = fromHex(hex);
    if (bytes === undefined || bytes.length === 0) throw new ToolError('VALIDATION_ERROR', `${path}: expected hexadecimal bytes.`, { path });
    return bytes;
}

export interface ChainVerdictView {
    readonly valid: boolean;
    readonly path: ReadonlyArray<ReturnType<typeof certificateRef>>;
    readonly reasons: ReadonlyArray<Record<string, string>>;
}

export interface TimeStampVerdictView {
    readonly valid: boolean;
    readonly reasons: ReadonlyArray<Record<string, string>>;
    readonly genTime: string | null;
    readonly earliest: string | null;
    readonly latest: string | null;
    readonly tsa: ReturnType<typeof certificateRef> | null;
    readonly chain: ChainVerdictView | null;
    readonly signatureVerifications: number;
}

/** The wire view of an engine time-stamp verdict (shared with verify_cms's per-signer time-stamps). */
export function timeStampVerdictView(r: VerifyTimeStampTokenReport): TimeStampVerdictView {
    return {
        valid: r.valid,
        reasons: reasonsView(r.reasons),
        genTime: r.genTime === undefined ? null : formatInstant(r.genTime.epochMilliseconds),
        earliest: r.earliest === undefined ? null : formatInstant(r.earliest),
        latest: r.latest === undefined ? null : formatInstant(r.latest),
        tsa: r.tsaCertificate === undefined ? null : certificateRef(r.tsaCertificate),
        chain: r.chain === undefined ? null : { valid: r.chain.valid, path: r.chain.path.map(certificateRef), reasons: reasonsView(r.chain.reasons) },
        signatureVerifications: r.signatureVerifications,
    };
}

export const CHAIN_VERDICT_VIEW_SCHEMA = {
    type: ['object', 'null'],
    additionalProperties: false,
    required: ['valid', 'path', 'reasons'],
    description: 'The chain judged by verify_certificate_chain, or null when there was no certificate to judge.',
    properties: { valid: { type: 'boolean' }, path: { type: 'array', items: CERTIFICATE_REF_SCHEMA }, ...REASONS_OUTPUT_PROPERTY },
} as const;

export const TIMESTAMP_VERDICT_PROPERTIES = {
    valid: { type: 'boolean', description: 'Whether the token is evidence that the expected hash existed at genTime. false is a negative verdict (reasons[]), never an error.' },
    ...REASONS_OUTPUT_PROPERTY,
    genTime: { type: ['string', 'null'], description: 'The time the TSA asserts (ISO 8601) — established only when valid.' },
    earliest: { type: ['string', 'null'], description: 'genTime minus the declared accuracy.' },
    latest: { type: ['string', 'null'], description: 'genTime plus the declared accuracy — the instant an LTV check compares against.' },
    tsa: { ...CERTIFICATE_REF_SCHEMA, type: ['object', 'null'], description: 'The TSA certificate whose key verified the token, or null.' },
    chain: CHAIN_VERDICT_VIEW_SCHEMA,
    signatureVerifications: { type: 'integer' },
} as const;
