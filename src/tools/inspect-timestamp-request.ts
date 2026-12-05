/**
 * Tool: inspect_timestamp_request — the RFC 3161 §2.4.1 report of a
 * TimeStampReq: the message imprint it asks a TSA to stamp, the policy, the
 * nonce, certReq and the extensions. It reads what is ASKED: whether a token
 * answers this request is verify_timestamp's question (pass the same bytes as
 * its `request`). The engine reads a TimeStampReq as DER whatever the caller
 * asks, so the tool takes no `encodingRules`.
 */
import { parseTimeStampRequest, type TimeStampRequest } from 'pkinative';
import { z } from 'zod';

import { DIAGNOSTICS_OUTPUT_PROPERTIES, type DiagnosticsReport } from '../diagnostics.js';
import { createParseContext, PARSE_INPUT_PROPERTIES } from '../parse-context.js';
import { guard } from '../pki-errors.js';
import { LABELS, loadPkiObject, pkiInputSchema, PkiInputSchema } from '../pki-input.js';
import { PROJECTION_INPUT_PROPERTIES } from '../projection.js';
import { ALGORITHM_VIEW_SCHEMA, algorithmView, EXTENSION_VIEW_SCHEMA, extensionView } from '../views.js';
import { toHex, type Wire } from '../wire.js';
import { defineTool, PROJECTION_NOTE, projectableOutputSchema, READ_ONLY } from './_definition.js';
import { diagnosticCount, parseInput, ParseShape, ProjectionShape, withDiagnostics } from './_shared.js';
import { TIMESTAMP_HASHES } from './create-timestamp-request.js';
import { oidView } from './inspect-cms.js';

/** The `hashAlgorithm` value create_timestamp_request takes for this imprint (the engine names it 'sha256'), or null. */
function imprintAlgorithmOf(name: string | null): (typeof TIMESTAMP_HASHES)[number] | null {
    if (name === null) return null;
    const plain = name.toLowerCase().replace(/-/g, '');
    return TIMESTAMP_HASHES.find((h) => h.toLowerCase().replace(/-/g, '') === plain) ?? null;
}

const IMPRINT_ALGORITHM_SCHEMA = { type: ['string', 'null'], enum: [...TIMESTAMP_HASHES, null], description: "The imprint algorithm as create_timestamp_request's hashAlgorithm spells it ('SHA-256'…); null when that tool takes none for it." } as const;

export const INSPECT_TIMESTAMP_REQUEST_NAME = 'inspect_timestamp_request';

/** A response or a token given here fails on its structure: the remedy names the tools that read them. */
const NOT_A_TIMESTAMP_REQUEST = 'this tool reads a TimeStampReq only: a TimeStampResp or a token is read by inspect_timestamp and judged by verify_timestamp';
export const NOT_A_TIMESTAMP_REQUEST_REMEDIES = { PKI_CMS_STRUCTURE_INVALID: NOT_A_TIMESTAMP_REQUEST, PKI_ASN1_UNEXPECTED_TAG: NOT_A_TIMESTAMP_REQUEST } as const;

export const INSPECT_TIMESTAMP_REQUEST_INPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['request'],
    properties: {
        request: pkiInputSchema('The time-stamp request: a TimeStampReq (.tsq, DER, or any PEM block)'),
        pemMode: PARSE_INPUT_PROPERTIES.pemMode,
        strict: PARSE_INPUT_PROPERTIES.strict,
        limits: PARSE_INPUT_PROPERTIES.limits,
        ...PROJECTION_INPUT_PROPERTIES,
    },
} as const;

const InputSchema = z.strictObject({
    request: PkiInputSchema,
    pemMode: ParseShape.pemMode,
    strict: ParseShape.strict,
    limits: ParseShape.limits,
    ...ProjectionShape,
});

export interface InspectTimestampRequestResult extends DiagnosticsReport {
    readonly version: number;
    readonly messageImprint: { readonly hashAlgorithm: ReturnType<typeof algorithmView>; readonly hashedMessage: string };
    readonly imprintAlgorithm: (typeof TIMESTAMP_HASHES)[number] | null;
    readonly policy: { readonly oid: string; readonly name: string | null } | null;
    readonly nonce: string | null;
    readonly certReq: boolean;
    readonly extensions: ReadonlyArray<Record<string, Wire>>;
    readonly sizeBytes: number;
}

export const INSPECT_TIMESTAMP_REQUEST_OUTPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['version', 'messageImprint', 'policy', 'nonce', 'certReq', 'extensions', 'sizeBytes', 'diagnostics', 'diagnosticCounts'],
    properties: {
        version: { type: 'integer' },
        messageImprint: {
            type: 'object',
            additionalProperties: false,
            required: ['hashAlgorithm', 'hashedMessage'],
            description: 'The digest the TSA is asked to stamp — compare hashedMessage with compute_fingerprint of the content.',
            properties: { hashAlgorithm: ALGORITHM_VIEW_SCHEMA, hashedMessage: { type: 'string', description: 'Hex.' } },
        },
        imprintAlgorithm: IMPRINT_ALGORITHM_SCHEMA,
        policy: { type: ['object', 'null'], additionalProperties: false, properties: { oid: { type: 'string' }, name: { type: ['string', 'null'] } }, description: 'The TSA policy asked for, or null (the TSA chooses).' },
        nonce: { type: ['string', 'null'], description: 'Decimal, the form create_timestamp_request reports — null when the request carries none (a replayed answer cannot then be told apart).' },
        certReq: { type: 'boolean', description: 'Whether the TSA is asked to embed its certificate in the token.' },
        extensions: { type: 'array', items: EXTENSION_VIEW_SCHEMA },
        sizeBytes: { type: 'integer' },
        ...DIAGNOSTICS_OUTPUT_PROPERTIES,
    },
} as const;

export const INSPECT_TIMESTAMP_REQUEST_SUMMARY_PROPERTIES = {
    hashAlgorithm: { type: ['string', 'null'] },
    imprintAlgorithm: IMPRINT_ALGORITHM_SCHEMA,
    imprintHex: { type: 'string' },
    diagnosticCount: { type: 'integer' },
} as const;

function requestView(r: TimeStampRequest): Omit<InspectTimestampRequestResult, keyof DiagnosticsReport> {
    const algorithm = algorithmView(r.messageImprint.hashAlgorithm);
    return {
        version: r.version,
        messageImprint: { hashAlgorithm: algorithm, hashedMessage: toHex(r.messageImprint.hashedMessage) },
        imprintAlgorithm: imprintAlgorithmOf(algorithm.name),
        policy: r.policy === undefined ? null : oidView(r.policy),
        nonce: r.nonce === undefined ? null : r.nonce.toString(10),
        certReq: r.certReq,
        extensions: r.extensions.map((e) => extensionView(e)),
        sizeBytes: r.der.length,
    };
}

export async function inspectTimestampRequest(rawInput: unknown): Promise<InspectTimestampRequestResult> {
    const input = parseInput(InputSchema, rawInput);
    const ctx = createParseContext(input);
    const obj = await loadPkiObject(input.request, 'request', LABELS.any, ctx);
    const request = guard('Cannot read the time-stamp request', () => parseTimeStampRequest(obj.der, ctx.options), NOT_A_TIMESTAMP_REQUEST_REMEDIES);
    return withDiagnostics(requestView(request), ctx.sink.report());
}

export function inspectTimestampRequestSummary(r: InspectTimestampRequestResult): Record<string, unknown> {
    return {
        hashAlgorithm: r.messageImprint.hashAlgorithm.name,
        imprintAlgorithm: r.imprintAlgorithm,
        imprintHex: r.messageImprint.hashedMessage,
        policy: r.policy?.oid ?? null,
        nonce: r.nonce,
        certReq: r.certReq,
        diagnosticCount: diagnosticCount(r),
    };
}

export const INSPECT_TIMESTAMP_REQUEST_TOOL = defineTool<InspectTimestampRequestResult>({
    name: INSPECT_TIMESTAMP_REQUEST_NAME,
    title: 'Inspect time-stamp request (RFC 3161 TimeStampReq)',
    kind: 'read',
    description:
        "Read-only RFC 3161 §2.4.1 report of a TimeStampReq (.tsq) — the request create_timestamp_request writes, or one another client made: version, the message imprint asked to be stamped (algorithm + hex digest; imprintAlgorithm spells it as create_timestamp_request takes it, 'SHA-256'), the TSA policy (null = the TSA chooses), the nonce (decimal; null = none, so a replayed answer cannot be told apart), certReq and the extensions. It reads what is ASKED and judges nothing: an extension it does not recognise is kept, not refused, and whether a token answers this request is verify_timestamp's verdict (pass the same bytes as its `request`). A TimeStampReq is always read as DER (no encodingRules). Refuses with PKI_CMS_STRUCTURE_INVALID when the bytes are not a TimeStampReq (a response or a token is inspect_timestamp's input), PKI_CMS_VERSION_UNSUPPORTED for a version other than 1; strict:true escalates the first engine warning. Token-frugal: verbosity:'summary' (algorithm, imprintAlgorithm, imprint, policy, nonce, certReq).",
    inputSchema: INSPECT_TIMESTAMP_REQUEST_INPUT_SCHEMA,
    rawOutputSchema: INSPECT_TIMESTAMP_REQUEST_OUTPUT_SCHEMA,
    outputSchema: projectableOutputSchema(INSPECT_TIMESTAMP_REQUEST_OUTPUT_SCHEMA, INSPECT_TIMESTAMP_REQUEST_SUMMARY_PROPERTIES, `Structured time-stamp request report.${PROJECTION_NOTE}`),
    annotations: READ_ONLY,
    cacheable: true,
    examples: [
        { title: 'What a request asks a TSA to stamp', input: { request: { path: 'fixtures/content.tsq' }, verbosity: 'summary' } },
    ],
    handler: inspectTimestampRequest,
    text: (r) => `${INSPECT_TIMESTAMP_REQUEST_NAME}: TimeStampReq over ${r.messageImprint.hashAlgorithm.name ?? r.messageImprint.hashAlgorithm.oid} ${r.messageImprint.hashedMessage.slice(0, 16)}…, policy ${r.policy?.oid ?? '(TSA default)'}, ${r.nonce === null ? 'no nonce' : `nonce ${r.nonce}`}, certReq ${String(r.certReq)}; ${r.diagnostics.length} diagnostic(s).`,
    summary: inspectTimestampRequestSummary,
});
