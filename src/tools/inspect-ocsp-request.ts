/**
 * Tool: inspect_ocsp_request — the RFC 6960 §4.1 report of one OCSPRequest:
 * every CertID asked about (with its DER as hex, the handle to match against
 * create_ocsp_request or a response), the requestor name, the nonce, the
 * extensions, and — for a signed request — the signature algorithm and the
 * certificates it carries. It reads what is ASKED: the engine has no verb that
 * verifies a request signature, so `signature` is what the request STATES.
 */
import { parseCertificate, parseOcspRequest, type OcspRequest } from 'pkinative';
import { z } from 'zod';

import { DIAGNOSTICS_OUTPUT_PROPERTIES, type DiagnosticsReport } from '../diagnostics.js';
import { createParseContext, PARSE_INPUT_PROPERTIES, type ParseContext } from '../parse-context.js';
import { guard } from '../pki-errors.js';
import { LABELS, loadPkiObject, pkiInputSchema, PkiInputSchema } from '../pki-input.js';
import { PROJECTION_INPUT_PROPERTIES } from '../projection.js';
import { ALGORITHM_VIEW_SCHEMA, algorithmView, CERTIFICATE_REF_SCHEMA, certificateRef, EXTENSION_VIEW_SCHEMA, extensionView } from '../views.js';
import { toHex, type Wire } from '../wire.js';
import { defineTool, PROJECTION_NOTE, projectableOutputSchema, READ_ONLY } from './_definition.js';
import { diagnosticCount, parseInput, ParseShape, ProjectionShape, withDiagnostics } from './_shared.js';
import { GENERAL_NAME_VIEW_SCHEMA, generalNameView } from './inspect-cms.js';
import { OCSP_CERT_ID_SCHEMA } from './inspect-ocsp-response.js';

export const INSPECT_OCSP_REQUEST_NAME = 'inspect_ocsp_request';

/** A response given here fails on its structure: the remedy names the tools that read it. */
const NOT_AN_OCSP_REQUEST = 'this tool reads an OCSPRequest only: an OCSPResponse is read by inspect_ocsp_response and judged by check_ocsp_status';
export const NOT_AN_OCSP_REQUEST_REMEDIES = { PKI_X509_STRUCTURE_INVALID: NOT_AN_OCSP_REQUEST, PKI_ASN1_UNEXPECTED_TAG: NOT_AN_OCSP_REQUEST } as const;

export const INSPECT_OCSP_REQUEST_INPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['request'],
    properties: {
        request: pkiInputSchema('The OCSP request (DER, as a client sends it, or any PEM block)'),
        ...PARSE_INPUT_PROPERTIES,
        ...PROJECTION_INPUT_PROPERTIES,
    },
} as const;

const InputSchema = z.strictObject({
    request: PkiInputSchema,
    ...ParseShape,
    ...ProjectionShape,
});

export interface OcspRequestEntryView {
    readonly certId: { readonly hashAlgorithm: ReturnType<typeof algorithmView>; readonly issuerNameHash: string; readonly issuerKeyHash: string; readonly serialNumber: string };
    readonly certIdHex: string;
    readonly extensions: ReadonlyArray<Record<string, Wire>>;
}

export interface InspectOcspRequestResult extends DiagnosticsReport {
    readonly version: number;
    readonly requestorName: Record<string, Wire> | null;
    readonly requests: readonly OcspRequestEntryView[];
    readonly requestCount: number;
    readonly extensions: ReadonlyArray<Record<string, Wire>>;
    readonly nonceHex: string | null;
    readonly signed: boolean;
    readonly signature: { readonly signatureAlgorithm: ReturnType<typeof algorithmView>; readonly certificates: ReadonlyArray<ReturnType<typeof certificateRef>>; readonly verified: false } | null;
    readonly sizeBytes: number;
}

export const INSPECT_OCSP_REQUEST_OUTPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['version', 'requestorName', 'requests', 'requestCount', 'extensions', 'nonceHex', 'signed', 'signature', 'sizeBytes', 'diagnostics', 'diagnosticCounts'],
    properties: {
        version: { type: 'integer' },
        requestorName: { ...GENERAL_NAME_VIEW_SCHEMA, type: ['object', 'null'], description: 'The requestor as STATED (a signed request must name one) — a hint, never an identity.' },
        requests: {
            type: 'array',
            description: 'One entry per certificate asked about, in request order.',
            items: {
                type: 'object',
                additionalProperties: false,
                required: ['certId', 'certIdHex', 'extensions'],
                properties: {
                    certId: OCSP_CERT_ID_SCHEMA,
                    certIdHex: { type: 'string', description: 'The DER CertID (hex) exactly as encoded — equal to create_ocsp_request summary.certIdHex / check_ocsp_status certIdHex for the same certificate, issuer and hash.' },
                    extensions: { type: 'array', items: EXTENSION_VIEW_SCHEMA },
                },
            },
        },
        requestCount: { type: 'integer' },
        extensions: { type: 'array', items: EXTENSION_VIEW_SCHEMA, description: 'The requestExtensions (the nonce among them).' },
        nonceHex: { type: ['string', 'null'], description: 'The nonce octets (hex), or null. RFC 9654 allows 1 to 128 octets; one outside is returned as is and reported (PKI_DIAG_OCSP_NONCE_LENGTH).' },
        signed: { type: 'boolean', description: 'Whether the request carries an optionalSignature.' },
        signature: {
            type: ['object', 'null'],
            additionalProperties: false,
            description: 'What a signed request STATES: its algorithm and the certificates it carries. verified is always false — the engine verifies no request signature, so nothing here authenticates the requestor.',
            properties: {
                signatureAlgorithm: ALGORITHM_VIEW_SCHEMA,
                certificates: { type: 'array', items: CERTIFICATE_REF_SCHEMA },
                verified: { type: 'boolean', enum: [false] },
            },
        },
        sizeBytes: { type: 'integer' },
        ...DIAGNOSTICS_OUTPUT_PROPERTIES,
    },
} as const;

export const INSPECT_OCSP_REQUEST_SUMMARY_PROPERTIES = {
    serials: { type: 'array', items: { type: 'string' } },
    certIdHexes: { type: 'array', items: { type: 'string' } },
    diagnosticCount: { type: 'integer' },
} as const;

function requestView(r: OcspRequest, ctx: ParseContext): Omit<InspectOcspRequestResult, keyof DiagnosticsReport> {
    return {
        version: r.version,
        requestorName: r.requestorName === undefined ? null : generalNameView(r.requestorName),
        requests: r.requests.map((entry) => ({
            certId: {
                hashAlgorithm: algorithmView(entry.certId.hashAlgorithm),
                issuerNameHash: toHex(entry.certId.issuerNameHash),
                issuerKeyHash: toHex(entry.certId.issuerKeyHash),
                serialNumber: entry.certId.serialNumber.hex,
            },
            certIdHex: toHex(entry.certIdDer),
            extensions: entry.extensions.map((e) => extensionView(e)),
        })),
        requestCount: r.requests.length,
        extensions: r.extensions.map((e) => extensionView(e)),
        nonceHex: r.nonce === undefined ? null : toHex(r.nonce),
        signed: r.signature !== undefined,
        signature: r.signature === undefined ? null : {
            signatureAlgorithm: algorithmView(r.signature.signatureAlgorithm),
            certificates: r.signature.certificates.map((der, i) => certificateRef(guard(`Cannot read the embedded certificate certificates[${i}]`, () => parseCertificate(der, ctx.options)))),
            verified: false,
        },
        sizeBytes: r.der.length,
    };
}

export async function inspectOcspRequest(rawInput: unknown): Promise<InspectOcspRequestResult> {
    const input = parseInput(InputSchema, rawInput);
    const ctx = createParseContext(input);
    const obj = await loadPkiObject(input.request, 'request', LABELS.any, ctx);
    const request = guard('Cannot read the OCSP request', () => parseOcspRequest(obj.der, ctx.options), NOT_AN_OCSP_REQUEST_REMEDIES);
    return withDiagnostics(requestView(request, ctx), ctx.sink.report());
}

export function inspectOcspRequestSummary(r: InspectOcspRequestResult): Record<string, unknown> {
    return {
        requestCount: r.requestCount,
        serials: r.requests.map((x) => x.certId.serialNumber),
        certIdHexes: r.requests.map((x) => x.certIdHex),
        nonceHex: r.nonceHex,
        signed: r.signed,
        diagnosticCount: diagnosticCount(r),
    };
}

export const INSPECT_OCSP_REQUEST_TOOL = defineTool<InspectOcspRequestResult>({
    name: INSPECT_OCSP_REQUEST_NAME,
    title: 'Inspect OCSP request (RFC 6960 OCSPRequest)',
    kind: 'read',
    description:
        "Read-only RFC 6960 §4.1 report of an OCSPRequest — the request create_ocsp_request writes, or one another client made: every CertID asked about (hash algorithm, issuerNameHash, issuerKeyHash, serial) with `certIdHex`, its DER exactly as encoded (the handle to compare with create_ocsp_request summary.certIdHex or check_ocsp_status certIdHex — which certificate a request is about, without re-deriving the hashes), the requestor name as STATED, the request extensions, `nonceHex` (RFC 9654: 1 to 128 octets; one outside is returned and reported as PKI_DIAG_OCSP_NONCE_LENGTH, never refused — this reader is not the responder) and, for a signed request, the signature algorithm and the certificates it carries. It reads what is ASKED: `signature.verified` is always false, because pkinative verifies no request signature — a signed request authenticates nobody here. Refuses with PKI_X509_STRUCTURE_INVALID when the bytes are not an OCSPRequest (a response is inspect_ocsp_response's input), PKI_ASN1_TRAILING_DATA for octets after it; strict:true escalates the first engine warning. Token-frugal: verbosity:'summary' (serials, certIdHexes, nonceHex, signed).",
    inputSchema: INSPECT_OCSP_REQUEST_INPUT_SCHEMA,
    rawOutputSchema: INSPECT_OCSP_REQUEST_OUTPUT_SCHEMA,
    outputSchema: projectableOutputSchema(INSPECT_OCSP_REQUEST_OUTPUT_SCHEMA, INSPECT_OCSP_REQUEST_SUMMARY_PROPERTIES, `Structured OCSP request report.${PROJECTION_NOTE}`),
    annotations: READ_ONLY,
    cacheable: true,
    examples: [
        { title: 'Which certificate an OCSP request asks about', input: { request: { path: 'fixtures/leaf.ocsp-req.der' }, verbosity: 'summary' } },
        { title: 'What a signed request states', input: { request: { path: 'fixtures/leaf.ocsp-req-signed.der' }, fields: ['requestorName', 'signature', 'requests.certIdHex'] } },
    ],
    handler: inspectOcspRequest,
    text: (r) => `${INSPECT_OCSP_REQUEST_NAME}: OCSPRequest for ${r.requestCount} certificate(s) (${r.requests.map((x) => x.certId.serialNumber).join(', ')}), ${r.nonceHex === null ? 'no nonce' : `nonce ${r.nonceHex.length / 2} octet(s)`}, ${r.signed ? 'signed (signature NOT verified)' : 'unsigned'}; ${r.diagnostics.length} diagnostic(s).`,
    summary: inspectOcspRequestSummary,
});
