/**
 * Tests for `inspect_ocsp_request` — the RFC 6960 OCSPRequest view, the
 * CertID handle shared with create_ocsp_request, the signed request (stated,
 * never verified), the nonce diagnostics, projection, path inputs, every
 * error code.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import path from 'node:path';

import { callToolDirect } from '../src/server.js';
import { inspectOcspRequest, inspectOcspRequestSummary, INSPECT_OCSP_REQUEST_TOOL } from '../src/tools/inspect-ocsp-request.js';
import { artefactBytes, codeOf, errorCodeOf } from './_pki-assert.js';
import { fixture, fixtureBytes, fixtureInput } from './_pki-fixtures.js';
import { cleanupSandbox, makeSandbox } from './_sandbox.js';

const LEAF_CERT_ID = {
    hashAlgorithm: { oid: '2.16.840.1.101.3.4.2.1', name: 'sha256', hasParameters: true },
    issuerNameHash: '6445323505d6fdd731e1330cfe6724f37cef7f6086d287b50353561b96e64e19',
    issuerKeyHash: '1c0b32ab5ee79c8e1de725b94e5ef34ce779d13fef4d97c290fe5931cc4c47c4',
    serialNumber: '1001',
};
/** The DER of that CertID: SEQUENCE { sha256 AlgorithmIdentifier, issuerNameHash, issuerKeyHash, serialNumber 0x1001 }. */
const LEAF_CERT_ID_HEX = `3057300d06096086480165030402010500${`0420${LEAF_CERT_ID.issuerNameHash}`}${`0420${LEAF_CERT_ID.issuerKeyHash}`}02021001`;
const der = (bytes: Uint8Array): { derBase64: string } => ({ derBase64: Buffer.from(bytes).toString('base64') });

describe('inspect_ocsp_request', () => {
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
        it('reads the OpenSSL-made request: one CertID, the nonce, unsigned', async () => {
            const r = await inspectOcspRequest({ request: fixtureInput('leaf.ocsp-req.der') });
            expect(r).toMatchObject({ version: 1, requestorName: null, requestCount: 1, nonceHex: '1538349c433373ed058c291909df5b3e', signed: false, signature: null, sizeBytes: 136, diagnostics: [] });
            expect(r.requests).toEqual([{ certId: LEAF_CERT_ID, certIdHex: expect.stringMatching(/^3057300d06096086480165030402010500/), extensions: [] }]);
            expect(r.extensions).toEqual([{ kind: 'unknown', oid: '1.3.6.1.5.5.7.48.1.2', name: 'ocspNonce', critical: false }]);
        });

        it('reads a signed request: the requestor, the algorithm and the certificates it carries — stated, never verified', async () => {
            const r = await inspectOcspRequest({ request: fixtureInput('leaf.ocsp-req-signed.der') });
            expect(r.signed).toBe(true);
            expect(r.requestorName).toEqual({ kind: 'directoryName', name: expect.stringContaining('CN=example.test') });
            expect(r.signature).toEqual({
                signatureAlgorithm: { oid: '1.2.840.10045.4.3.2', name: 'ecdsa-with-SHA256', hasParameters: false },
                certificates: [expect.objectContaining({ serialNumber: '1001', subject: expect.stringContaining('CN=example.test') })],
                verified: false,
            });
            expect(r.nonceHex).toBeNull();
            expect(r.requests[0]?.certId).toEqual(LEAF_CERT_ID);
        });

        it('certIdHex is the handle create_ocsp_request reports for the same certificate, issuer and hash', async () => {
            const made = await callToolDirect('create_ocsp_request', { certificate: fixtureInput('leaf.crt.pem'), issuer: fixtureInput('inter.crt.pem'), hashAlgorithm: 'SHA-256', nonce: '0a0b0c0d' });
            expect(made.isError).toBeUndefined();
            const r = await inspectOcspRequest({ request: der(artefactBytes(made)) });
            const summary = (made.structuredContent as { summary: { certIdHex: string } }).summary;
            expect(r.requests[0]?.certIdHex).toBe(summary.certIdHex);
            expect(r.nonceHex).toBe('0a0b0c0d');
            const fromFixture = await inspectOcspRequest({ request: fixtureInput('leaf.ocsp-req.der') });
            expect(fromFixture.requests[0]?.certIdHex).toBe(summary.certIdHex);
        });

        it('strict:true passes both fixtures (no warning)', async () => {
            expect(await codeOf(inspectOcspRequest({ request: fixtureInput('leaf.ocsp-req.der'), strict: true }))).toBe('OK');
            expect(await codeOf(inspectOcspRequest({ request: fixtureInput('leaf.ocsp-req-signed.der'), strict: true }))).toBe('OK');
        });
    });

    describe('projection', () => {
        it('summary keeps the handles', async () => {
            const r = await inspectOcspRequest({ request: fixtureInput('leaf.ocsp-req-signed.der') });
            expect(inspectOcspRequestSummary(r)).toEqual({ requestCount: 1, serials: ['1001'], certIdHexes: [r.requests[0]?.certIdHex], nonceHex: null, signed: true, diagnosticCount: 0 });
        });

        it('fields project over the wire', async () => {
            const result = await callToolDirect('inspect_ocsp_request', { request: fixtureInput('leaf.ocsp-req.der'), fields: ['requests.certId.serialNumber', 'signed'] });
            expect(result.isError).toBeUndefined();
            expect(result.structuredContent).toEqual({ requests: [{ certId: { serialNumber: '1001' } }], signed: false });
            expect(result.content[0]).toEqual({ type: 'text', text: expect.stringContaining('inspect_ocsp_request: OCSPRequest for 1 certificate(s) (1001), nonce 16 octet(s), unsigned') });
        });
    });

    describe('path inputs (sandbox)', () => {
        it('reads a request from the sandbox and refuses escapes', async () => {
            sandbox = await makeSandbox();
            await fs.copyFile(fixture('leaf.ocsp-req.der'), path.join(sandbox, 'req.der'));
            expect((await inspectOcspRequest({ request: { path: 'req.der' } })).requestCount).toBe(1);
            expect(await codeOf(inspectOcspRequest({ request: { path: '../req.der' } }))).toBe('SECURITY_VIOLATION');
            expect(await codeOf(inspectOcspRequest({ request: { path: 'req.exe' } }))).toBe('INVALID_EXTENSION');
        });
    });

    describe('diagnostics on a hand-built request', () => {
        // OpenSSL writes a nonce of an allowed length and no critical extension: these requests are built here.
        const len = (n: number): Buffer => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
        const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
            const body = Buffer.concat(parts);
            return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
        };
        const NONCE_OID = Buffer.from('06092b0601050507300102', 'hex');
        const withNonce = (nonce: Buffer, critical = false): { derBase64: string } => {
            const certId = Buffer.from(LEAF_CERT_ID_HEX, 'hex');
            const extension = tlv(0x30, NONCE_OID, ...(critical ? [Buffer.from([0x01, 0x01, 0xff])] : []), tlv(0x04, tlv(0x04, nonce)));
            return der(tlv(0x30, tlv(0x30, tlv(0x30, tlv(0x30, certId)), tlv(0xa2, tlv(0x30, extension)))));
        };

        it.each([
            ['an empty nonce', Buffer.alloc(0)],
            ['a 129-octet nonce', Buffer.alloc(129, 7)],
        ])('%s is reported as PKI_DIAG_OCSP_NONCE_LENGTH and returned as it is; strict refuses it', async (_label, nonce) => {
            const report = await inspectOcspRequest({ request: withNonce(nonce) });
            expect(report.nonceHex).toBe(nonce.toString('hex'));
            expect(report.diagnostics.map((d) => [d.code, d.severity])).toEqual([['PKI_DIAG_OCSP_NONCE_LENGTH', 'warning']]);
            expect(errorCodeOf(await callToolDirect('inspect_ocsp_request', { request: withNonce(nonce), strict: true }))).toBe('PKI_STRICT_DIAGNOSTIC');
        });

        it('a nonce of an allowed length raises nothing', async () => {
            const report = await inspectOcspRequest({ request: withNonce(Buffer.alloc(32, 7)) });
            expect(report.nonceHex).toBe('07'.repeat(32));
            expect(report.diagnostics).toEqual([]);
        });

        it('a response handed to the request reader is refused with the tool that reads it', async () => {
            const result = await callToolDirect('inspect_ocsp_request', { request: fixtureInput('leaf.ocsp.der') });
            expect(errorCodeOf(result)).toBe('PKI_X509_STRUCTURE_INVALID');
            expect(((result._meta as Record<string, unknown>)['error'] as { data: { remedy: string } }).data.remedy).toContain('inspect_ocsp_response');
        });
    });

    describe('refusals', () => {
        it.each([
            ['no request', {}],
            ['two input forms', { request: { derBase64: 'AAAA', path: 'x.der' } }],
            ['unknown key', { request: fixtureInput('leaf.ocsp-req.der'), bogus: 1 }],
            ['a responder input (this tool verifies nothing)', { request: fixtureInput('leaf.ocsp-req-signed.der'), responder: fixtureInput('leaf.crt.pem') }],
        ])('VALIDATION_ERROR: %s', async (_label, input) => {
            expect(await codeOf(inspectOcspRequest(input))).toBe('VALIDATION_ERROR');
        });

        it('names the cause when the bytes are not an OCSPRequest', async () => {
            expect(await codeOf(inspectOcspRequest({ request: fixtureInput('leaf.ocsp.der') }))).toBe('PKI_X509_STRUCTURE_INVALID');
            expect(await codeOf(inspectOcspRequest({ request: der(Uint8Array.from([0x05, 0x00])) }))).toBe('PKI_X509_STRUCTURE_INVALID');
            expect(await codeOf(inspectOcspRequest({ request: der(fixtureBytes('leaf.ocsp-req.der').subarray(0, 60)) }))).toMatch(/^PKI_ASN1_/);
        });

        it('refuses octets after the request, with the remedy', async () => {
            const result = await callToolDirect('inspect_ocsp_request', { request: der(Buffer.concat([fixtureBytes('leaf.ocsp-req.der'), Buffer.from([0])])) });
            expect(errorCodeOf(result)).toBe('PKI_ASN1_TRAILING_DATA');
            expect(result._meta?.['error']).toMatchObject({ data: { offset: 136, remedy: expect.stringContaining('exactly one object') } });
        });

        it('holds the input to the per-call bound (limits.maxInputBytes)', async () => {
            const result = await callToolDirect('inspect_ocsp_request', { request: fixtureInput('leaf.ocsp-req.der'), limits: { maxInputBytes: 64 } });
            expect(errorCodeOf(result)).toBe('INPUT_TOO_LARGE');
        });

        it('a private key is refused and never echoed', async () => {
            const result = await callToolDirect('inspect_ocsp_request', { request: fixtureInput('leaf.key.pem') });
            expect(errorCodeOf(result)).toMatch(/^PKI_/);
            expect(JSON.stringify(result)).not.toContain('PRIVATE KEY-----\\n');
        });
    });

    describe('definition', () => {
        it('is read-only, cacheable, with two examples', () => {
            expect(INSPECT_OCSP_REQUEST_TOOL.kind).toBe('read');
            expect(INSPECT_OCSP_REQUEST_TOOL.annotations.readOnlyHint).toBe(true);
            expect(INSPECT_OCSP_REQUEST_TOOL.cacheable).toBe(true);
            expect(INSPECT_OCSP_REQUEST_TOOL.examples?.length).toBe(2);
        });
    });
});
