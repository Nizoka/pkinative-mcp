/**
 * Tool: inspect_attribute_certificate — the RFC 5755 report of one attribute
 * certificate (AC): serial, holder, issuer, validity, the attributes (the six
 * of §4.4 decoded, any other kept as `unknown`) and the extensions. The engine
 * reads an AC and judges nothing about it (pkinative ADR 0028): the signature
 * is verify_attribute_certificate_signature's question, and RFC 5755 §5
 * validation is not implemented upstream.
 *
 * Exports the views the signature verdict reuses: `attributeCertificateRef`.
 */
import {
    parseAttributeCertificate,
    type AttributeCertificate,
    type AttributeCertificateAttribute,
    type AttributeCertificateHolder,
    type AttributeCertificateIssuer,
    type Extension,
    type GeneralName,
    type IetfAttrSyntax,
    type IssuerSerial,
    type ObjectDigestInfo,
    type ServiceAuthInfo,
} from 'pkinative';
import { z } from 'zod';

import { DIAGNOSTICS_OUTPUT_PROPERTIES, type DiagnosticsReport } from '../diagnostics.js';
import { createParseContext, PARSE_INPUT_PROPERTIES, type ParseContext } from '../parse-context.js';
import { guard } from '../pki-errors.js';
import { LABELS, loadPkiObject, pkiInputSchema, PkiInputSchema, type PkiInputFields } from '../pki-input.js';
import { PROJECTION_INPUT_PROPERTIES } from '../projection.js';
import { formatInstant } from '../time.js';
import { ALGORITHM_VIEW_SCHEMA, algorithmView, dn, EXTENSION_VIEW_SCHEMA, extensionView, TIME_VIEW_SCHEMA, timeView } from '../views.js';
import { toHex, type Wire } from '../wire.js';
import { defineTool, PROJECTION_NOTE, projectableOutputSchema, READ_ONLY } from './_definition.js';
import { diagnosticCount, parseInput, ParseShape, ProjectionShape, withDiagnostics } from './_shared.js';
import { GENERAL_NAME_VIEW_SCHEMA, generalNameView, oidView } from './inspect-cms.js';

export const INSPECT_ATTRIBUTE_CERTIFICATE_NAME = 'inspect_attribute_certificate';

/** A public-key certificate or a request given here fails on its version: the remedy names the tools that read them. */
export const NOT_AN_ATTRIBUTE_CERTIFICATE_REMEDY = 'if the input is a public-key certificate, read it with inspect_certificate; a PKCS#10 request with inspect_csr';

export const INSPECT_ATTRIBUTE_CERTIFICATE_INPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['attributeCertificate'],
    properties: {
        attributeCertificate: pkiInputSchema('The RFC 5755 attribute certificate (ATTRIBUTE CERTIFICATE PEM or DER)'),
        rawExtensions: { type: 'boolean', default: false, description: 'Keep every extension undecoded (kind raw, valueDer as hex) — the way past PKI_X509_EXTENSION_MALFORMED.' },
        ...PARSE_INPUT_PROPERTIES,
        ...PROJECTION_INPUT_PROPERTIES,
    },
} as const;

const InputSchema = z.strictObject({
    attributeCertificate: PkiInputSchema,
    rawExtensions: z.boolean().default(false),
    ...ParseShape,
    ...ProjectionShape,
});

const names = (list: readonly GeneralName[] | undefined): ReadonlyArray<Record<string, Wire>> | null => (list === undefined ? null : list.map(generalNameView));

function issuerSerialView(v: IssuerSerial | undefined): Record<string, Wire> | null {
    return v === undefined ? null : { issuer: v.issuer.map(generalNameView), serialNumber: v.serial.hex, issuerUid: v.issuerUid !== undefined };
}

function objectDigestView(v: ObjectDigestInfo | undefined): Record<string, Wire> | null {
    return v === undefined ? null : {
        digestedObjectType: v.digestedObjectType,
        otherObjectTypeId: v.otherObjectTypeId ?? null,
        digestAlgorithm: algorithmView(v.digestAlgorithm),
        objectDigest: toHex(v.objectDigest.bytes),
    };
}

function holderView(h: AttributeCertificateHolder): Record<string, Wire> {
    return { baseCertificateId: issuerSerialView(h.baseCertificateId), entityName: names(h.entityName), objectDigestInfo: objectDigestView(h.objectDigestInfo) };
}

function issuerView(i: AttributeCertificateIssuer): Record<string, Wire> {
    return {
        form: i.form,
        name: i.name === undefined ? null : dn(i.name),
        issuerName: names(i.issuerName),
        baseCertificateId: issuerSerialView(i.baseCertificateId),
        objectDigestInfo: objectDigestView(i.objectDigestInfo),
    };
}

/** authInfo is authentication data (RFC 5755 §4.4.1, a password in the RFC's own example): its size is reported, its octets never are. */
function serviceAuthInfoView(s: ServiceAuthInfo): Record<string, Wire> {
    return { service: generalNameView(s.service), ident: generalNameView(s.ident), authInfoBytes: s.authInfo === undefined ? null : s.authInfo.length };
}

function ietfAttrSyntaxView(s: IetfAttrSyntax): Record<string, Wire> {
    return { policyAuthority: names(s.policyAuthority), values: s.values.map((v) => ({ kind: v.kind, value: v.kind === 'octets' ? toHex(v.value) : v.value })) };
}

function attributeView(a: AttributeCertificateAttribute): Record<string, Wire> {
    const base: Record<string, Wire> = { kind: a.kind, ...oidView(a.oid), valueCount: a.values.length };
    switch (a.kind) {
        case 'authenticationInfo':
            return { ...base, infos: a.infos.map(serviceAuthInfoView) };
        case 'accessIdentity':
            return { ...base, identities: a.identities.map(serviceAuthInfoView) };
        case 'chargingIdentity':
        case 'group':
            return { ...base, syntaxes: a.syntaxes.map(ietfAttrSyntaxView) };
        case 'role':
            return { ...base, roles: a.roles.map((r) => ({ roleAuthority: names(r.roleAuthority), roleName: generalNameView(r.roleName) })) };
        case 'clearance':
            return {
                ...base,
                clearances: a.clearances.map((c) => ({
                    policyId: c.policyId,
                    classList: [...c.classList],
                    securityCategories: c.securityCategories === undefined ? null : c.securityCategories.map((s) => ({ type: s.type, valueBytes: s.value.length })),
                })),
            };
        default:
            return base;
    }
}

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

export interface InspectAttributeCertificateResult extends DiagnosticsReport {
    readonly version: number;
    readonly serialNumber: { readonly hex: string; readonly decimal: string };
    readonly holder: Record<string, Wire>;
    readonly holderString: string;
    readonly issuer: Record<string, Wire>;
    readonly issuerString: string;
    readonly signatureAlgorithm: ReturnType<typeof algorithmView>;
    readonly validity: { readonly notBefore: ReturnType<typeof timeView>; readonly notAfter: ReturnType<typeof timeView> };
    readonly attributes: ReadonlyArray<Record<string, Wire>>;
    readonly extensions: ReadonlyArray<Record<string, Wire>>;
    readonly issuerUniqueId: boolean;
    readonly sizeBytes: number;
}

const ISSUER_SERIAL_SCHEMA = {
    type: ['object', 'null'],
    additionalProperties: false,
    properties: {
        issuer: { type: 'array', items: GENERAL_NAME_VIEW_SCHEMA },
        serialNumber: { type: 'string', description: 'Hex.' },
        issuerUid: { type: 'boolean', description: 'Whether an issuerUID is present.' },
    },
} as const;

const OBJECT_DIGEST_SCHEMA = {
    type: ['object', 'null'],
    additionalProperties: false,
    properties: {
        digestedObjectType: { type: 'string', enum: ['publicKey', 'publicKeyCert', 'otherObjectTypes'] },
        otherObjectTypeId: { type: ['string', 'null'] },
        digestAlgorithm: ALGORITHM_VIEW_SCHEMA,
        objectDigest: { type: 'string', description: 'Hex.' },
    },
} as const;

const GENERAL_NAMES_SCHEMA = { type: ['array', 'null'], items: GENERAL_NAME_VIEW_SCHEMA } as const;

export const INSPECT_ATTRIBUTE_CERTIFICATE_OUTPUT_SCHEMA = {
    type: 'object',
    additionalProperties: false,
    required: ['version', 'serialNumber', 'holder', 'holderString', 'issuer', 'issuerString', 'signatureAlgorithm', 'validity', 'attributes', 'extensions', 'issuerUniqueId', 'sizeBytes', 'diagnostics', 'diagnosticCounts'],
    properties: {
        version: { type: 'integer', enum: [2], description: 'Always 2 (v2, RFC 5755); a v1 attribute certificate is refused.' },
        serialNumber: { type: 'object', additionalProperties: false, required: ['hex', 'decimal'], properties: { hex: { type: 'string' }, decimal: { type: 'string' } } },
        holder: {
            type: 'object',
            additionalProperties: false,
            required: ['baseCertificateId', 'entityName', 'objectDigestInfo'],
            description: 'Who the attributes are bound to (RFC 5755 §4.2.2): a public-key certificate by issuer + serial, a name, or an object digest. As STATED — nothing here checks that binding.',
            properties: { baseCertificateId: ISSUER_SERIAL_SCHEMA, entityName: GENERAL_NAMES_SCHEMA, objectDigestInfo: OBJECT_DIGEST_SCHEMA },
        },
        holderString: { type: 'string', description: 'The holder in one line.' },
        issuer: {
            type: 'object',
            additionalProperties: false,
            required: ['form', 'name', 'issuerName', 'baseCertificateId', 'objectDigestInfo'],
            description: 'The AC issuer (RFC 5755 §4.2.3). The profile asks for v2Form with one directoryName (`name`); anything else is reported as a diagnostic.',
            properties: {
                form: { type: 'string', enum: ['v1Form', 'v2Form'] },
                name: { type: ['string', 'null'], description: 'RFC 4514 rendering of the single directoryName, or null.' },
                issuerName: GENERAL_NAMES_SCHEMA,
                baseCertificateId: ISSUER_SERIAL_SCHEMA,
                objectDigestInfo: OBJECT_DIGEST_SCHEMA,
            },
        },
        issuerString: { type: 'string', description: 'The issuer in one line.' },
        signatureAlgorithm: ALGORITHM_VIEW_SCHEMA,
        validity: { type: 'object', additionalProperties: false, required: ['notBefore', 'notAfter'], properties: { notBefore: TIME_VIEW_SCHEMA, notAfter: TIME_VIEW_SCHEMA } },
        attributes: {
            type: 'array',
            description: 'The attributes, in order. The six of RFC 5755 §4.4 are decoded (authenticationInfo, accessIdentity, chargingIdentity, group, role, clearance); any other is kind unknown with its value count (decode_asn1 on the certificate shows the bytes).',
            items: {
                type: 'object',
                additionalProperties: true,
                required: ['kind', 'oid', 'name', 'valueCount'],
                properties: {
                    kind: { type: 'string', enum: ['authenticationInfo', 'accessIdentity', 'chargingIdentity', 'group', 'role', 'clearance', 'unknown'] },
                    oid: { type: 'string' },
                    name: { type: ['string', 'null'] },
                    valueCount: { type: 'integer' },
                    infos: { type: 'array', items: { type: 'object', additionalProperties: true }, description: 'authenticationInfo: service, ident and authInfoBytes — the size of the authentication data, whose octets are never returned.' },
                    identities: { type: 'array', items: { type: 'object', additionalProperties: true }, description: 'accessIdentity: service and ident.' },
                    syntaxes: { type: 'array', items: { type: 'object', additionalProperties: true }, description: 'chargingIdentity / group: policyAuthority and the values (octets as hex, an OID, or a string).' },
                    roles: { type: 'array', items: { type: 'object', additionalProperties: true }, description: 'role: roleAuthority and roleName.' },
                    clearances: { type: 'array', items: { type: 'object', additionalProperties: true }, description: 'clearance: policyId, classList and the security categories (type + value size).' },
                },
            },
        },
        extensions: { type: 'array', items: EXTENSION_VIEW_SCHEMA, description: "The extensions, read as a certificate's are, plus the three only an AC carries: auditIdentity, targetInformation, noRevAvail." },
        issuerUniqueId: { type: 'boolean', description: 'Whether an issuerUniqueID is present.' },
        sizeBytes: { type: 'integer' },
        ...DIAGNOSTICS_OUTPUT_PROPERTIES,
    },
} as const;

export const INSPECT_ATTRIBUTE_CERTIFICATE_SUMMARY_PROPERTIES = {
    serialNumberHex: { type: 'string' },
    notBefore: { type: 'string' },
    notAfter: { type: 'string' },
    attributeOids: { type: 'array', items: { type: 'string' } },
    extensionOids: { type: 'array', items: { type: 'string' } },
    diagnosticCount: { type: 'integer' },
} as const;

export async function inspectAttributeCertificate(rawInput: unknown): Promise<InspectAttributeCertificateResult> {
    const input = parseInput(InputSchema, rawInput);
    const ctx = createParseContext(input);
    const ac = await loadAttributeCertificate(input.attributeCertificate, ctx, !input.rawExtensions);
    return withDiagnostics({
        version: ac.version,
        serialNumber: { hex: ac.serialNumber.hex, decimal: ac.serialNumber.value.toString(10) },
        holder: holderView(ac.holder),
        holderString: holderLine(ac),
        issuer: issuerView(ac.issuer),
        issuerString: issuerLine(ac),
        signatureAlgorithm: algorithmView(ac.signatureAlgorithm),
        validity: { notBefore: timeView(ac.validity.notBefore), notAfter: timeView(ac.validity.notAfter) },
        attributes: ac.attributes.map(attributeView),
        // The three AC-only kinds are plain decoded members; the shared view strips their raw DER like any other extension's.
        extensions: ac.extensions.map((e) => extensionView(e as Extension, input.rawExtensions)),
        issuerUniqueId: ac.issuerUniqueId !== undefined,
        sizeBytes: ac.der.length,
    }, ctx.sink.report());
}

export function inspectAttributeCertificateSummary(r: InspectAttributeCertificateResult): Record<string, unknown> {
    return {
        serialNumberHex: r.serialNumber.hex,
        holderString: r.holderString,
        issuerString: r.issuerString,
        notBefore: r.validity.notBefore.iso,
        notAfter: r.validity.notAfter.iso,
        attributeOids: r.attributes.map((a) => a['oid']),
        extensionOids: r.extensions.map((e) => e['oid']),
        diagnosticCount: diagnosticCount(r),
    };
}

export const INSPECT_ATTRIBUTE_CERTIFICATE_TOOL = defineTool<InspectAttributeCertificateResult>({
    name: INSPECT_ATTRIBUTE_CERTIFICATE_NAME,
    title: 'Inspect attribute certificate (RFC 5755)',
    kind: 'read',
    description:
        "Read-only RFC 5755 report of one attribute certificate (AC — it binds attributes such as a role, a group or a clearance to a holder, and carries no public key): serial, the holder as STATED (the public-key certificate it names by issuer + serial, a name, or an object digest), the AC issuer (v2Form with one directoryName is the profile), validity, the signature algorithm, the attributes — the six of §4.4 decoded (authenticationInfo, accessIdentity, chargingIdentity, group, role, clearance), any other kept as kind unknown — and the extensions, auditIdentity / targetInformation / noRevAvail included. Authentication data (authInfo) is reported by size only, never echoed. The engine READS an attribute certificate and judges nothing: verify_attribute_certificate_signature checks the issuer's signature, and RFC 5755 §5 validation (holder binding, issuer path, targeting, revocation) is not implemented upstream — describe_engine.refusals says so. Profile deviations come back as PKI_DIAG_AC_* diagnostics (strict:true escalates the first warning). Refuses with PKI_X509_VERSION_INVALID for anything that is not a v2 AC (a public-key certificate is inspect_certificate's input, a request inspect_csr's), PKI_X509_ATTRIBUTE_MALFORMED when a §4.4 attribute does not match its syntax, PKI_X509_EXTENSION_MALFORMED (rawExtensions:true is the way past). Token-frugal: verbosity:'summary' (serial, holder, issuer, validity, attribute and extension OIDs).",
    inputSchema: INSPECT_ATTRIBUTE_CERTIFICATE_INPUT_SCHEMA,
    rawOutputSchema: INSPECT_ATTRIBUTE_CERTIFICATE_OUTPUT_SCHEMA,
    outputSchema: projectableOutputSchema(INSPECT_ATTRIBUTE_CERTIFICATE_OUTPUT_SCHEMA, INSPECT_ATTRIBUTE_CERTIFICATE_SUMMARY_PROPERTIES, `Structured attribute certificate report.${PROJECTION_NOTE}`),
    annotations: READ_ONLY,
    cacheable: true,
    examples: [
        { title: 'Who holds which attributes, and who says so', input: { attributeCertificate: { path: 'fixtures/acert.der' }, verbosity: 'summary' } },
        { title: 'The role an attribute certificate grants', input: { attributeCertificate: { path: 'fixtures/acert.pem' }, fields: ['holderString', 'attributes'] } },
    ],
    handler: inspectAttributeCertificate,
    text: (r) => `${INSPECT_ATTRIBUTE_CERTIFICATE_NAME}: attribute certificate ${r.serialNumber.hex} — holder ${r.holderString}, issuer ${r.issuerString}, ${r.validity.notBefore.iso} → ${r.validity.notAfter.iso}, ${r.attributes.length} attribute(s) (${r.attributes.map((a) => String(a['name'] ?? a['oid'])).join(', ')}), ${r.extensions.length} extension(s); ${r.diagnostics.length} diagnostic(s). Read, not judged.`,
    summary: inspectAttributeCertificateSummary,
});
