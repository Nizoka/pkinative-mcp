/**
 * Tests for `inspect_attribute_certificate` — the RFC 5755 view (holder,
 * issuer, attributes, extensions), the PKI_DIAG_AC_* profile diagnostics and
 * their strict escalation, projection, path inputs, every error code.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import path from 'node:path';

import { callToolDirect } from '../src/server.js';
import { inspectAttributeCertificate, inspectAttributeCertificateSummary, INSPECT_ATTRIBUTE_CERTIFICATE_TOOL } from '../src/tools/inspect-attribute-certificate.js';
import { codeOf, errorCodeOf } from './_pki-assert.js';
import { fixture, fixtureBytes, fixtureInput } from './_pki-fixtures.js';
import { cleanupSandbox, makeSandbox } from './_sandbox.js';

const HOLDER = 'certificate 1001 of CN=Test Intermediate CA,O=pkinative-cli test,C=FR';
const ISSUER = 'CN=Test Ed25519 Root,O=pkinative-cli test,C=FR';
const der = (bytes: Uint8Array): { derBase64: string } => ({ derBase64: Buffer.from(bytes).toString('base64') });

describe('inspect_attribute_certificate', () => {
    let sandbox: string | null = null;

    beforeAll(() => {
        delete process.env['PKINATIVE_MCP_OUTPUT_DIR'];
        delete process.env['PKINATIVE_MCP_CACHE_DIR'];
    });

    afterEach(async () => {
        await cleanupSandbox(sandbox);
        sandbox = null;
    });

    describe('view', () => {
        it('reads the v2 attribute certificate: holder, issuer, validity, the role, noRevAvail', async () => {
            const r = await inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert.der') });
            expect(r).toMatchObject({
                version: 2,
                serialNumber: { hex: '4001', decimal: '16385' },
                holderString: HOLDER,
                issuerString: ISSUER,
                signatureAlgorithm: { oid: '1.3.101.112', name: 'Ed25519', hasParameters: false },
                validity: { notBefore: { iso: '2026-01-01T00:00:00.000Z', type: 'GeneralizedTime' }, notAfter: { iso: '2046-01-01T00:00:00.000Z' } },
                issuerUniqueId: false,
                sizeBytes: fixtureBytes('acert.der').length,
                diagnostics: [],
            });
            expect(r.holder).toEqual({ baseCertificateId: { issuer: [{ kind: 'directoryName', name: 'CN=Test Intermediate CA,O=pkinative-cli test,C=FR' }], serialNumber: '1001', issuerUid: false }, entityName: null, objectDigestInfo: null });
            expect(r.issuer).toEqual({ form: 'v2Form', name: ISSUER, issuerName: [{ kind: 'directoryName', name: ISSUER }], baseCertificateId: null, objectDigestInfo: null });
            expect(r.attributes).toEqual([{ kind: 'role', oid: '2.5.4.72', name: 'role', valueCount: 1, roles: [{ roleAuthority: null, roleName: { kind: 'uniformResourceIdentifier', value: 'urn:example:role:auditor' } }] }]);
            expect(r.extensions).toEqual([{ kind: 'noRevAvail', oid: '2.5.29.56', name: 'noRevAvail', critical: false }]);
        });

        it('reads the PEM form (ATTRIBUTE CERTIFICATE label) to the same view', async () => {
            const fromPem = await inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert.pem') });
            const fromDer = await inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert.der') });
            expect(fromPem).toEqual(fromDer);
        });

        it('rawExtensions keeps the extensions undecoded', async () => {
            const r = await inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert.der'), rawExtensions: true });
            expect(r.extensions).toEqual([{ kind: 'raw', oid: '2.5.29.56', name: 'noRevAvail', critical: false, valueDer: '0500' }]);
        });

        it('never echoes the DER, the signed part or the signature', async () => {
            const text = JSON.stringify(await callToolDirect('inspect_attribute_certificate', { attributeCertificate: fixtureInput('acert.der') }));
            expect(text).not.toContain(Buffer.from(fixtureBytes('acert.der')).toString('hex').slice(0, 64));
            expect(text).not.toMatch(/"(?:der|tbsDer|signatureValue|values)"/);
        });
    });

    describe('profile diagnostics', () => {
        it('reports a duplicated attribute type as PKI_DIAG_AC_ATTRIBUTE_DUPLICATE (RFC 5755 §4.2.7) and still reads the certificate', async () => {
            const r = await inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert-profile.der') });
            expect(r.serialNumber.hex).toBe('4002');
            expect(r.attributes.map((a) => a['oid'])).toEqual(['2.5.4.72', '2.5.4.72']);
            expect(r.diagnostics).toEqual([expect.objectContaining({ code: 'PKI_DIAG_AC_ATTRIBUTE_DUPLICATE', severity: 'warning', standard: 'RFC 5755 §4.2.7', path: 'acinfo.attributes[1]' })]);
            expect(r.diagnosticCounts).toEqual({ PKI_DIAG_AC_ATTRIBUTE_DUPLICATE: 1 });
        });

        it('strict:true escalates that warning, and passes the conforming certificate', async () => {
            const result = await callToolDirect('inspect_attribute_certificate', { attributeCertificate: fixtureInput('acert-profile.der'), strict: true });
            expect(errorCodeOf(result)).toBe('PKI_STRICT_DIAGNOSTIC');
            expect(result._meta?.['error']).toMatchObject({ message: expect.stringContaining('PKI_DIAG_AC_ATTRIBUTE_DUPLICATE'), data: { errorClass: 'check', remedy: expect.stringContaining('strict:false') } });
            expect(await codeOf(inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert.der'), strict: true }))).toBe('OK');
        });
    });

    describe('projection', () => {
        it('summary keeps the identity and the OIDs', async () => {
            expect(inspectAttributeCertificateSummary(await inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert.der') }))).toEqual({
                serialNumberHex: '4001',
                holderString: HOLDER,
                issuerString: ISSUER,
                notBefore: '2026-01-01T00:00:00.000Z',
                notAfter: '2046-01-01T00:00:00.000Z',
                attributeOids: ['2.5.4.72'],
                extensionOids: ['2.5.29.56'],
                diagnosticCount: 0,
            });
        });

        it('fields project over the wire', async () => {
            const result = await callToolDirect('inspect_attribute_certificate', { attributeCertificate: fixtureInput('acert.pem'), fields: ['holderString', 'attributes.kind'] });
            expect(result.isError).toBeUndefined();
            expect(result.structuredContent).toEqual({ holderString: HOLDER, attributes: [{ kind: 'role' }] });
            expect(result.content[0]).toEqual({ type: 'text', text: expect.stringMatching(/^inspect_attribute_certificate: attribute certificate 4001 — holder certificate 1001 .* Read, not judged\.$/) });
        });
    });

    describe('path inputs (sandbox)', () => {
        it('reads an attribute certificate from the sandbox and refuses escapes', async () => {
            sandbox = await makeSandbox();
            await fs.copyFile(fixture('acert.der'), path.join(sandbox, 'acert.der'));
            expect((await inspectAttributeCertificate({ attributeCertificate: { path: 'acert.der' } })).serialNumber.hex).toBe('4001');
            expect(await codeOf(inspectAttributeCertificate({ attributeCertificate: { path: '../acert.der' } }))).toBe('SECURITY_VIOLATION');
            expect(await codeOf(inspectAttributeCertificate({ attributeCertificate: { path: 'acert.exe' } }))).toBe('INVALID_EXTENSION');
        });
    });

    describe('refusals', () => {
        it.each([
            ['no input', {}],
            ['two input forms', { attributeCertificate: { derBase64: 'AAAA', path: 'x.der' } }],
            ['unknown key', { attributeCertificate: fixtureInput('acert.der'), bogus: 1 }],
            ['an issuer input (the signature is the other tool)', { attributeCertificate: fixtureInput('acert.der'), issuer: fixtureInput('ed25519.crt.pem') }],
        ])('VALIDATION_ERROR: %s', async (_label, input) => {
            expect(await codeOf(inspectAttributeCertificate(input))).toBe('VALIDATION_ERROR');
        });

        it('a public-key certificate or a request is refused on its version, with the tools that read them', async () => {
            for (const name of ['leaf.crt.der', 'leaf.csr.der']) {
                const result = await callToolDirect('inspect_attribute_certificate', { attributeCertificate: fixtureInput(name) });
                expect(errorCodeOf(result), name).toBe('PKI_X509_VERSION_INVALID');
                expect(result._meta?.['error'], name).toMatchObject({ data: { remedy: expect.stringMatching(/inspect_certificate.*inspect_csr/) } });
            }
        });

        it('a PEM block of another label is refused before any parse', async () => {
            expect(await codeOf(inspectAttributeCertificate({ attributeCertificate: fixtureInput('leaf.crt.pem') }))).toBe('PKI_PEM_UNEXPECTED_LABEL');
        });

        it('names the cause when the bytes are not an attribute certificate', async () => {
            expect(await codeOf(inspectAttributeCertificate({ attributeCertificate: der(Uint8Array.from([0x05, 0x00])) }))).toBe('PKI_X509_STRUCTURE_INVALID');
            expect(await codeOf(inspectAttributeCertificate({ attributeCertificate: der(fixtureBytes('acert.der').subarray(0, 100)) }))).toMatch(/^PKI_ASN1_/);
        });

        it('PKI_X509_ATTRIBUTE_MALFORMED: a role attribute whose value is not a RoleSyntax', async () => {
            // The role value is SET { SEQUENCE { [1] { [6] "urn:example:role:auditor" } } }: turning the inner
            // SEQUENCE (0x30) into an INTEGER tag keeps the lengths and breaks the §4.4.5 syntax.
            const bytes = Uint8Array.from(fixtureBytes('acert.der'));
            const urn = Buffer.from(bytes).indexOf('urn:example:role:auditor');
            // … 31 LL 30 LL a1 LL 86 LL "urn…": the SEQUENCE tag sits 6 octets before the text.
            expect(bytes[urn - 6]).toBe(0x30);
            bytes[urn - 6] = 0x02;
            const result = await callToolDirect('inspect_attribute_certificate', { attributeCertificate: der(bytes) });
            expect(errorCodeOf(result)).toBe('PKI_X509_ATTRIBUTE_MALFORMED');
            expect(result._meta?.['error']).toMatchObject({ data: { errorClass: 'parse', engineError: 'PkiCertificateError' } });
        });

        it('holds the input to the wrapper cap and the attributes to limits.maxAttributes', async () => {
            expect(await codeOf(inspectAttributeCertificate({ attributeCertificate: fixtureInput('acert.der'), limits: { maxInputBytes: 64 } }))).toBe('INPUT_TOO_LARGE');
            const result = await callToolDirect('inspect_attribute_certificate', { attributeCertificate: fixtureInput('acert-profile.der'), limits: { maxAttributes: 1 } });
            expect(errorCodeOf(result)).toBe('PKI_LIMIT_EXCEEDED');
            expect(result._meta?.['error']).toMatchObject({ data: { limit: 'maxAttributes', configured: 1, observed: 2 } });
        });

        it('a private key is refused and never echoed', async () => {
            const result = await callToolDirect('inspect_attribute_certificate', { attributeCertificate: fixtureInput('leaf.key.pem') });
            expect(errorCodeOf(result)).not.toBeNull();
            expect(JSON.stringify(result)).not.toContain('PRIVATE KEY-----\\n');
        });
    });

    describe('definition', () => {
        it('is read-only, cacheable, with two examples', () => {
            expect(INSPECT_ATTRIBUTE_CERTIFICATE_TOOL.kind).toBe('read');
            expect(INSPECT_ATTRIBUTE_CERTIFICATE_TOOL.annotations.readOnlyHint).toBe(true);
            expect(INSPECT_ATTRIBUTE_CERTIFICATE_TOOL.cacheable).toBe(true);
            expect(INSPECT_ATTRIBUTE_CERTIFICATE_TOOL.examples?.length).toBe(2);
        });
    });
});
