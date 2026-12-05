/**
 * Tool: verify_attribute_certificate_signature — did the key of `issuer` sign
 * this RFC 5755 attribute certificate? One signature check, and nothing more:
 * the engine does not compose RFC 5755 §5 validation (pkinative ADR 0028), so
 * the verdict says `scope: 'signature-only'` and lists what it did NOT check.
 * The wrapper adds no check of its own.
 */
import { parseCertificate, verifyAttributeCertificateSignature } from 'pkinative';
import { z } from 'zod';

import { DIAGNOSTICS_OUTPUT_PROPERTIES, type DiagnosticsReport } from '../diagnostics.js';
import { createParseContext, PARSE_INPUT_PROPERTIES } from '../parse-context.js';
import { guard, guardAsync } from '../pki-errors.js';
import { LABELS, loadPkiObject, pkiInputSchema, PkiInputSchema } from '../pki-input.js';
import { PROJECTION_INPUT_PROPERTIES } from '../projection.js';
import { ALLOW_SHA1_INPUT_PROPERTY } from '../signer.js';
import { REASONS_OUTPUT_PROPERTY } from '../trust.js';
import { dn } from '../views.js';
import { defineTool, PROJECTION_NOTE, projectableOutputSchema, READ_ONLY } from './_definition.js';
import { AllowSha1Shape, diagnosticCount, parseInput, ParseShape, ProjectionShape, withDiagnostics } from './_shared.js';
import { ATTRIBUTE_CERTIFICATE_REF_SCHEMA, attributeCertificateRef, loadAttributeCertificate } from './inspect-attribute-certificate.js';

export const VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_NAME = 'verify_attribute_certificate_signature';

/**
 * What RFC 5755 §5 asks beyond the signature, none of which the engine composes
 * in 1.1.0. Stated in every verdict so that `valid: true` is never read as
 * "this attribute certificate is valid".
 */
export const ATTRIBUTE_CERTIFICATE_NOT_CHECKED = [
    "the issuer's certification path to a trust anchor (verify_certificate_chain on issuer)",
    'the validity period at the evaluation instant (validity.notBefore / notAfter of inspect_attribute_certificate)',
    'the binding of the holder to the entity presenting the attribute certificate',
    'the targeting check (targetInformation)',
    'the revocation status of the attribute certificate',
    'that the issuer certificate is not a CA certificate (RFC 5755 §4.5)',
] as const;

export const VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_INPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['attributeCertificate', 'issuer'],
    properties: {
        attributeCertificate: pkiInputSchema('The RFC 5755 attribute certificate (ATTRIBUTE CERTIFICATE PEM or DER)'),
        issuer: pkiInputSchema("The AC issuer's public-key certificate", ' Its key is the one the signature is checked against; nothing establishes here that it is trusted.'),
        requireAlgorithmMatch: { type: 'boolean', default: true, description: 'Require the outer signatureAlgorithm to equal the one inside the signed part (RFC 5755 §4.2.4).' },
        ...ALLOW_SHA1_INPUT_PROPERTY,
        ...PARSE_INPUT_PROPERTIES,
        ...PROJECTION_INPUT_PROPERTIES,
    },
} as const;

const InputSchema = z.strictObject({
    attributeCertificate: PkiInputSchema,
    issuer: PkiInputSchema,
    requireAlgorithmMatch: z.boolean().default(true),
    ...AllowSha1Shape,
    ...ParseShape,
    ...ProjectionShape,
});

export interface VerifyAttributeCertificateSignatureResult extends DiagnosticsReport {
    readonly valid: boolean;
    readonly reasons: ReadonlyArray<Record<string, string>>;
    readonly scope: 'signature-only';
    readonly notChecked: readonly string[];
    readonly issuerSubject: string;
    readonly attributeCertificate: ReturnType<typeof attributeCertificateRef>;
}

export const VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_OUTPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['valid', 'reasons', 'scope', 'notChecked', 'issuerSubject', 'attributeCertificate', 'diagnostics', 'diagnosticCounts'],
    properties: {
        valid: { type: 'boolean', description: "Whether the issuer's key signed the attribute certificate. true says ONLY that — not that the attribute certificate is valid (see scope, notChecked). false is a negative verdict, never an error." },
        ...REASONS_OUTPUT_PROPERTY,
        scope: { type: 'string', enum: ['signature-only'], description: 'What this verdict covers: one signature, nothing of RFC 5755 §5.' },
        notChecked: { type: 'array', items: { type: 'string' }, description: 'What RFC 5755 §5 asks beyond the signature and this tool does NOT check (the engine does not compose it: pkinative ADR 0028).' },
        issuerSubject: { type: 'string', description: 'RFC 4514 subject of the issuer certificate the signature was checked against.' },
        attributeCertificate: ATTRIBUTE_CERTIFICATE_REF_SCHEMA,
        ...DIAGNOSTICS_OUTPUT_PROPERTIES,
    },
} as const;

export const VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_SUMMARY_PROPERTIES = {
    reasonCodes: { type: 'array', items: { type: 'string' } },
    serialNumber: { type: 'string' },
    diagnosticCount: { type: 'integer' },
} as const;

/** `issuer` is the AC issuer's PUBLIC-KEY certificate: an attribute certificate given there is refused with the way out. */
export const ISSUER_NOT_A_CERTIFICATE_REMEDY = 'issuer takes the X.509 public-key certificate of the AC issuer (inspect_certificate reads it), not an attribute certificate';

export async function verifyAttributeCertificateSignatureTool(rawInput: unknown): Promise<VerifyAttributeCertificateSignatureResult> {
    const input = parseInput(InputSchema, rawInput);
    const ctx = createParseContext(input);
    const ac = await loadAttributeCertificate(input.attributeCertificate, ctx);
    const issuerObj = await loadPkiObject(input.issuer, 'issuer', LABELS.certificate, ctx);
    const issuer = guard('Cannot read the issuer certificate', () => parseCertificate(issuerObj.der, ctx.options),
        { PKI_X509_STRUCTURE_INVALID: ISSUER_NOT_A_CERTIFICATE_REMEDY, PKI_X509_VERSION_INVALID: ISSUER_NOT_A_CERTIFICATE_REMEDY });
    const valid = await guardAsync('Cannot verify the attribute certificate signature', () => verifyAttributeCertificateSignature(ac, issuer, { requireAlgorithmMatch: input.requireAlgorithmMatch, allowSha1: input.allowSha1 }));
    return withDiagnostics({
        valid,
        // The engine answers with a boolean here; the row names that answer in the vocabulary every verdict uses.
        reasons: valid ? [] : [{
            code: 'PKI_REASON_SIGNATURE_INVALID',
            // A-006: the engine says no without saying why; the row asserts no cause, diagnostics[] carries the one it found.
            message: `The engine did not accept the attribute certificate signature with the key of issuer (${dn(issuer.subject)}): another key signed it, the signature is damaged, or requireAlgorithmMatch refused a signatureAlgorithm that differs from acinfo.signature — diagnostics[] names a cause the engine found.`,
            standard: 'RFC 5755 §4.2.4',
            path: 'attributeCertificate.signatureValue',
        }],
        scope: 'signature-only' as const,
        notChecked: [...ATTRIBUTE_CERTIFICATE_NOT_CHECKED],
        issuerSubject: dn(issuer.subject),
        attributeCertificate: attributeCertificateRef(ac),
    }, ctx.sink.report());
}

export function verifyAttributeCertificateSignatureSummary(r: VerifyAttributeCertificateSignatureResult): Record<string, unknown> {
    return {
        valid: r.valid,
        reasonCodes: r.reasons.map((x) => x['code']),
        scope: r.scope,
        issuerSubject: r.issuerSubject,
        serialNumber: r.attributeCertificate.serialNumber,
        diagnosticCount: diagnosticCount(r),
    };
}

export const VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL = defineTool<VerifyAttributeCertificateSignatureResult>({
    name: VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_NAME,
    title: 'Verify attribute certificate signature (RFC 5755, signature only)',
    kind: 'verdict',
    description:
        "Did the key of `issuer` (the AC issuer's public-key certificate) sign this RFC 5755 attribute certificate? ONE signature check: the outer signatureAlgorithm must equal the one inside the signed part (`requireAlgorithmMatch`, default true), SHA-1 is refused unless `allowSha1`, and a signature that does not stand up is `valid: false` with PKI_REASON_SIGNATURE_INVALID — a verdict, never an error. `valid: true` says ONLY that this key signed these bytes: it is NOT \"the attribute certificate is valid\". RFC 5755 §5 also asks for the issuer's path to a trust anchor, the validity period, the holder's binding to whoever presents the AC, targeting, revocation and a non-CA issuer — pkinative composes none of it (ADR 0028), this tool adds none, and every verdict says so in `scope: 'signature-only'` and `notChecked[]`. Compose what you need yourself: verify_certificate_chain on `issuer`, the validity window of inspect_attribute_certificate against your instant. No `at` input: the signature does not depend on the clock. Errors (isError): the PKI_* cause when either input does not parse (PKI_X509_VERSION_INVALID for a public-key certificate given as the AC), PKI_CRYPTO_ALGORITHM_REFUSED for SHA-1, PKI_CRYPTO_ALGORITHM_UNSUPPORTED / PKI_CRYPTO_KEY_UNSUPPORTED for an algorithm or key this host cannot verify (ML-DSA needs host support). Token-frugal: verbosity:'summary'.",
    inputSchema: VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_INPUT_SCHEMA,
    rawOutputSchema: VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_OUTPUT_SCHEMA,
    outputSchema: projectableOutputSchema(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_OUTPUT_SCHEMA, VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_SUMMARY_PROPERTIES, `Signature-only verdict.${PROJECTION_NOTE}`),
    annotations: READ_ONLY,
    cacheable: true,
    examples: [
        { title: 'Did the Ed25519 root sign this attribute certificate?', input: { attributeCertificate: { path: 'fixtures/acert.der' }, issuer: { path: 'fixtures/ed25519.crt.pem' }, verbosity: 'summary' } },
    ],
    handler: verifyAttributeCertificateSignatureTool,
    text: (r) => r.valid
        ? `${VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_NAME}: OK — attribute certificate ${r.attributeCertificate.serialNumber} was signed by the key of ${r.issuerSubject}. Signature only: RFC 5755 §5 validation is NOT checked (see notChecked).`
        : `${VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_NAME}: NOT OK — ${r.reasons.map((x) => x['code']).join(', ')} (attribute certificate ${r.attributeCertificate.serialNumber} against ${r.issuerSubject}).`,
    summary: verifyAttributeCertificateSignatureSummary,
});
