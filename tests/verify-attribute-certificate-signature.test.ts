/**
 * Tests for `verify_attribute_certificate_signature` — the signature-only
 * verdict over an RFC 5755 attribute certificate: both outcomes, what the
 * verdict says it did NOT check, the tampered certificate, projection, path
 * inputs, every error code.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import path from 'node:path';

import { callToolDirect } from '../src/server.js';
import {
    ATTRIBUTE_CERTIFICATE_NOT_CHECKED,
    verifyAttributeCertificateSignatureSummary,
    verifyAttributeCertificateSignatureTool,
    VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL,
} from '../src/tools/verify-attribute-certificate-signature.js';
import { codeOf, errorCodeOf } from './_pki-assert.js';
import { fixture, fixtureBytes, fixtureInput } from './_pki-fixtures.js';
import { cleanupSandbox, makeSandbox } from './_sandbox.js';

const AC = fixtureInput('acert.der');
const ISSUER = fixtureInput('ed25519.crt.pem');
const der = (bytes: Uint8Array): { derBase64: string } => ({ derBase64: Buffer.from(bytes).toString('base64') });

describe('verify_attribute_certificate_signature', () => {
    let sandbox: string | null = null;

    beforeAll(() => {
        delete process.env['PKINATIVE_MCP_OUTPUT_DIR'];
        delete process.env['PKINATIVE_MCP_CACHE_DIR'];
    });

    afterEach(async () => {
        await cleanupSandbox(sandbox);
        sandbox = null;
    });

    describe('verdict', () => {
        it('valid: the Ed25519 root signed the attribute certificate — signature only, and it says so', async () => {
            const r = await verifyAttributeCertificateSignatureTool({ attributeCertificate: AC, issuer: ISSUER });
            expect(r).toEqual({
                valid: true,
                reasons: [],
                scope: 'signature-only',
                notChecked: [...ATTRIBUTE_CERTIFICATE_NOT_CHECKED],
                issuerSubject: 'CN=Test Ed25519 Root,O=pkinative-cli test,C=FR',
                attributeCertificate: {
                    serialNumber: '4001',
                    holder: 'certificate 1001 of CN=Test Intermediate CA,O=pkinative-cli test,C=FR',
                    issuer: 'CN=Test Ed25519 Root,O=pkinative-cli test,C=FR',
                    notBefore: '2026-01-01T00:00:00.000Z',
                    notAfter: '2046-01-01T00:00:00.000Z',
                },
                diagnostics: [],
                diagnosticCounts: {},
            });
            expect(r.notChecked.length).toBe(6);
        });

        it('invalid: another key did not sign it — a negative verdict, never an error', async () => {
            for (const name of ['root.crt.pem', 'rsa.crt.pem', 'leaf.crt.pem']) {
                const result = await callToolDirect('verify_attribute_certificate_signature', { attributeCertificate: AC, issuer: fixtureInput(name) });
                expect(result.isError, name).toBeUndefined();
                expect(result.structuredContent, name).toMatchObject({ valid: false, scope: 'signature-only', reasons: [{ code: 'PKI_REASON_SIGNATURE_INVALID', standard: 'RFC 5755 §4.2.4', path: 'attributeCertificate.signatureValue' }] });
                expect(result.content[0], name).toEqual({ type: 'text', text: expect.stringContaining('NOT OK — PKI_REASON_SIGNATURE_INVALID') });
            }
        });

        it('invalid: one flipped octet in the signed part', async () => {
            const bytes = Uint8Array.from(fixtureBytes('acert.der'));
            const urn = Buffer.from(bytes).indexOf('urn:example:role:auditor');
            bytes[urn + 17] = 'A'.charCodeAt(0); // auditor → Auditor: still a well-formed role
            const r = await verifyAttributeCertificateSignatureTool({ attributeCertificate: der(bytes), issuer: ISSUER });
            expect(r.valid).toBe(false);
            expect(r.reasons.map((x) => x['code'])).toEqual(['PKI_REASON_SIGNATURE_INVALID']);
        });

        it('the profile deviation does not change the signature verdict, and is reported', async () => {
            const r = await verifyAttributeCertificateSignatureTool({ attributeCertificate: fixtureInput('acert-profile.der'), issuer: ISSUER });
            expect(r.valid).toBe(true);
            expect(r.diagnostics.map((d) => d.code)).toEqual(['PKI_DIAG_AC_ATTRIBUTE_DUPLICATE']);
            expect(await codeOf(verifyAttributeCertificateSignatureTool({ attributeCertificate: fixtureInput('acert-profile.der'), issuer: ISSUER, strict: true }))).toBe('PKI_STRICT_DIAGNOSTIC');
        });

        it('says the same under every instant: the verdict takes no `at`', async () => {
            expect(await codeOf(verifyAttributeCertificateSignatureTool({ attributeCertificate: AC, issuer: ISSUER, at: '2027-01-01T00:00:00Z' }))).toBe('VALIDATION_ERROR');
        });
    });

    describe('projection', () => {
        it('summary keeps the verdict and its scope', async () => {
            const r = await verifyAttributeCertificateSignatureTool({ attributeCertificate: AC, issuer: ISSUER });
            expect(verifyAttributeCertificateSignatureSummary(r)).toEqual({ valid: true, reasonCodes: [], scope: 'signature-only', issuerSubject: 'CN=Test Ed25519 Root,O=pkinative-cli test,C=FR', serialNumber: '4001', diagnosticCount: 0 });
        });

        it('the wire text states the scope on a positive verdict', async () => {
            const result = await callToolDirect('verify_attribute_certificate_signature', { attributeCertificate: AC, issuer: ISSUER, verbosity: 'summary' });
            expect(result.isError).toBeUndefined();
            expect(result.structuredContent).toMatchObject({ valid: true, scope: 'signature-only' });
            expect(result.content[0]).toEqual({ type: 'text', text: expect.stringMatching(/OK — attribute certificate 4001 .* Signature only: RFC 5755 §5 validation is NOT checked/) });
        });
    });

    describe('path inputs (sandbox)', () => {
        it('reads both inputs from the sandbox and refuses escapes', async () => {
            sandbox = await makeSandbox();
            await fs.copyFile(fixture('acert.der'), path.join(sandbox, 'acert.der'));
            await fs.copyFile(fixture('ed25519.crt.pem'), path.join(sandbox, 'issuer.pem'));
            expect((await verifyAttributeCertificateSignatureTool({ attributeCertificate: { path: 'acert.der' }, issuer: { path: 'issuer.pem' } })).valid).toBe(true);
            expect(await codeOf(verifyAttributeCertificateSignatureTool({ attributeCertificate: { path: '../acert.der' }, issuer: ISSUER }))).toBe('SECURITY_VIOLATION');
        });
    });

    describe('refusals', () => {
        it.each([
            ['no issuer', { attributeCertificate: AC }],
            ['no attribute certificate', { issuer: ISSUER }],
            ['unknown key', { attributeCertificate: AC, issuer: ISSUER, bogus: 1 }],
            ['trust anchors (no path is built here)', { attributeCertificate: AC, issuer: ISSUER, trustAnchors: [ISSUER] }],
        ])('VALIDATION_ERROR: %s', async (_label, input) => {
            expect(await codeOf(verifyAttributeCertificateSignatureTool(input))).toBe('VALIDATION_ERROR');
        });

        it('a public-key certificate given as the attribute certificate is refused with the remedy', async () => {
            const result = await callToolDirect('verify_attribute_certificate_signature', { attributeCertificate: fixtureInput('leaf.crt.der'), issuer: ISSUER });
            expect(errorCodeOf(result)).toBe('PKI_X509_VERSION_INVALID');
            expect(result._meta?.['error']).toMatchObject({ data: { remedy: expect.stringContaining('inspect_certificate') } });
        });

        it('B-003: an attribute certificate given as issuer, DER or PEM, is answered with the tool that reads it', async () => {
            const der = await callToolDirect('verify_attribute_certificate_signature', { attributeCertificate: AC, issuer: fixtureInput('acert.der') });
            expect(der._meta?.['error']).toMatchObject({ data: { remedy: expect.stringContaining('inspect_certificate') } });
            const pem = await callToolDirect('verify_attribute_certificate_signature', { attributeCertificate: AC, issuer: fixtureInput('acert.pem') });
            expect(errorCodeOf(pem)).toBe('PKI_PEM_UNEXPECTED_LABEL');
            expect(pem._meta?.['error']).toMatchObject({ data: { remedy: expect.stringContaining('inspect_attribute_certificate reads the ATTRIBUTE CERTIFICATE block') } });
        });

        it('an issuer that is not a certificate is refused with the PKI_* cause', async () => {
            expect(await codeOf(verifyAttributeCertificateSignatureTool({ attributeCertificate: AC, issuer: fixtureInput('leaf.csr.pem') }))).toBe('PKI_PEM_UNEXPECTED_LABEL');
            expect(await codeOf(verifyAttributeCertificateSignatureTool({ attributeCertificate: AC, issuer: der(fixtureBytes('acert.der')) }))).toMatch(/^PKI_X509_/);
        });

        it('requireAlgorithmMatch:true refuses a signature algorithm that differs from the signed one', async () => {
            // The outer AlgorithmIdentifier { 1.3.101.112 } follows the signed part; Ed25519 → Ed448 (…113) there only.
            const bytes = Uint8Array.from(fixtureBytes('acert.der'));
            const outer = Buffer.from(bytes).lastIndexOf(Buffer.from('06032b6570', 'hex'));
            expect(outer).toBeGreaterThan(0);
            bytes[outer + 4] = 0x71;
            const tampered = der(bytes);
            const strictMatch = await verifyAttributeCertificateSignatureTool({ attributeCertificate: tampered, issuer: ISSUER });
            expect(strictMatch.valid).toBe(false);
            const lax = await verifyAttributeCertificateSignatureTool({ attributeCertificate: tampered, issuer: ISSUER, requireAlgorithmMatch: false });
            expect(lax.valid).toBe(false);
        });

        it('A-006: the reason row asserts no cause the engine did not report — it names the candidates and points at diagnostics[]', async () => {
            const bytes = Uint8Array.from(fixtureBytes('acert.der'));
            bytes[Buffer.from(bytes).lastIndexOf(Buffer.from('06032b6570', 'hex')) + 4] = 0x71;
            const mismatch = await verifyAttributeCertificateSignatureTool({ attributeCertificate: der(bytes), issuer: ISSUER });
            const wrongKey = await verifyAttributeCertificateSignatureTool({ attributeCertificate: AC, issuer: fixtureInput('root.crt.pem') });
            for (const [label, r] of [['algorithm mismatch', mismatch], ['wrong key', wrongKey]] as const) {
                expect(r.valid, label).toBe(false);
                const message = String(r.reasons[0]?.['message']);
                expect(message, label).not.toContain('does not verify against');
                expect(message, label).toContain('did not accept');
                expect(message, label).toContain('requireAlgorithmMatch');
                expect(message, label).toContain('diagnostics[]');
            }
        });
    });

    describe('definition', () => {
        it('is a read-only, cacheable verdict with no instant input', () => {
            expect(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL.kind).toBe('verdict');
            expect(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL.annotations.readOnlyHint).toBe(true);
            expect(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL.cacheable).toBe(true);
            expect(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL.instantInputs).toBeUndefined();
            expect(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL.examples?.length).toBe(1);
        });

        it('the description never promises validation', () => {
            expect(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL.description).toContain("scope: 'signature-only'");
            expect(VERIFY_ATTRIBUTE_CERTIFICATE_SIGNATURE_TOOL.description).toContain('ADR 0028');
        });
    });
});
