/**
 * The engine 1.1.0 surface as the server carries it, beyond the four new
 * tools (each has its own suite): the post-quantum key kinds, ML-DSA
 * verification where the host has it, the refusal to sign with an ML-DSA key,
 * and `strict` reaching the verify and check compositions (engine ADR 0025)
 * in the form the tools document — an error result, never a silent pass.
 */
import { beforeAll, describe, expect, it } from 'vitest';

import { callToolDirect } from '../src/server.js';
import { PKI_ERROR_CLASS, raiseStrictRefusal } from '../src/pki-errors.js';
import { isSigningKind } from '../src/spki.js';
import { ToolError } from '../src/errors.js';
import { assertResultClean, errorCodeOf } from './_pki-assert.js';
import { AT, fixtureInput, fixtureText, PASSWORD } from './_pki-fixtures.js';

type Structured = Record<string, unknown> & { valid?: boolean; reasons?: Array<Record<string, string>> };
const structured = (r: { structuredContent?: unknown }): Structured => r.structuredContent as Structured;
const errorOf = (r: { _meta?: Record<string, unknown> }): { message: string; data: Record<string, unknown> } => r._meta?.['error'] as { message: string; data: Record<string, unknown> };

describe('engine 1.1.0 surface', () => {
    beforeAll(() => {
        delete process.env['PKINATIVE_MCP_OUTPUT_DIR'];
        delete process.env['PKINATIVE_MCP_CACHE_DIR'];
        delete process.env['PKINATIVE_MCP_PASSWORD'];
    });

    describe('post-quantum key kinds', () => {
        it.each([
            ['mldsa44.crt.der', 'ml-dsa-44', '2.16.840.1.101.3.4.3.17'],
            ['slhdsa.crt.der', 'slh-dsa-sha2-128s', '2.16.840.1.101.3.4.3.20'],
            ['mlkem768.crt.der', 'ml-kem-768', '2.16.840.1.101.3.4.4.2'],
        ])('inspect_certificate names the key of %s as %s', async (file, kind, oid) => {
            const result = await callToolDirect('inspect_certificate', { certificate: fixtureInput(file), fields: ['subjectPublicKeyInfo'] });
            expect(result.isError).toBeUndefined();
            expect(structured(result)['subjectPublicKeyInfo']).toMatchObject({ kind, algorithm: { oid, name: kind } });
        });

        it('a malformed SLH-DSA key is refused (1.0.0 kept it as kind unknown): PKI_X509_SPKI_INVALID', async () => {
            const bytes = Buffer.from((fixtureInput('slhdsa.crt.der') as { derBase64: string }).derBase64, 'base64');
            // subjectPublicKey is BIT STRING (33): 03 21 00 <32 octets>. One octet shorter is not an SLH-DSA-SHA2-128s key.
            const at = bytes.indexOf(Buffer.from('0609608648016503040314', 'hex'));
            expect(at).toBeGreaterThan(0);
            const bitString = bytes.indexOf(Buffer.from('032100', 'hex'), at);
            expect(bitString).toBeGreaterThan(at);
            const forged = Buffer.concat([bytes.subarray(0, bitString), Buffer.from('032000', 'hex'), bytes.subarray(bitString + 3, bitString + 34), bytes.subarray(bitString + 35)]);
            const result = await callToolDirect('inspect_certificate', { certificate: { derBase64: forged.toString('base64') } });
            expect(errorCodeOf(result)).toMatch(/^PKI_(?:X509_SPKI_INVALID|ASN1_)/);
        });
    });

    describe('ML-DSA verification is the host\'s to offer', () => {
        it('a self-signature check verifies, or names the host — never a silent pass', async () => {
            const result = await callToolDirect('inspect_certificate', { certificate: fixtureInput('mldsa44.crt.der'), checkSelfSignature: true, fields: ['signature'] });
            if (result.isError === true) {
                expect(errorCodeOf(result)).toBe('PKI_CRYPTO_KEY_UNSUPPORTED');
                expect(errorOf(result)).toMatchObject({ message: expect.stringContaining('ML-DSA-44'), data: { errorClass: 'unsupported', engineError: 'PkiCryptoError', algorithm: '2.16.840.1.101.3.4.3.17' } });
            } else {
                expect(structured(result)['signature']).toEqual({ checked: 'self', valid: true });
            }
        });

        it('B-002: a one-signature check this host cannot make names the way to a verdict (data.remedy), as validate_certificate_path does', async () => {
            for (const args of [
                { certificate: fixtureInput('mldsa44.crt.der'), checkSelfSignature: true },
                { certificate: fixtureInput('mlkem768.crt.der'), issuer: fixtureInput('mldsa44.crt.der') },
            ]) {
                const result = await callToolDirect('inspect_certificate', args);
                if (result.isError !== true) continue;
                expect(errorCodeOf(result)).toBe('PKI_CRYPTO_KEY_UNSUPPORTED');
                expect(errorOf(result)).toMatchObject({ data: { remedy: expect.stringContaining('verify_certificate_chain') } });
                expect(errorOf(result)).toMatchObject({ data: { remedy: expect.stringContaining('PKI_REASON_SIGNATURE_NOT_CHECKED') } });
            }
        });

        it('a chain under an ML-DSA anchor is valid, or SIGNATURE_NOT_CHECKED with PKI_CRYPTO_KEY_UNSUPPORTED', async () => {
            const result = await callToolDirect('verify_certificate_chain', { leaf: fixtureInput('mlkem768.crt.der'), trustAnchors: [fixtureInput('mldsa44.crt.der')], at: AT });
            expect(result.isError).toBeUndefined();
            const s = structured(result);
            if (s.valid === true) {
                expect(s.reasons).toEqual([]);
            } else {
                expect(s.reasons).toEqual([expect.objectContaining({ code: 'PKI_REASON_SIGNATURE_NOT_CHECKED', errorCode: 'PKI_CRYPTO_KEY_UNSUPPORTED' })]);
            }
        });
    });

    describe('a signature this host cannot check, one link at a time', () => {
        it('validate_certificate_path under an ML-DSA anchor is valid, or refused with the way to a verdict — never a silent pass', async () => {
            const result = await callToolDirect('validate_certificate_path', { path: [fixtureInput('mlkem768.crt.der')], trustAnchors: [fixtureInput('mldsa44.crt.der')], at: AT });
            if (result.isError === true) {
                expect(errorCodeOf(result)).toBe('PKI_CRYPTO_KEY_UNSUPPORTED');
                expect(errorOf(result).data).toMatchObject({ errorClass: 'unsupported', remedy: expect.stringContaining('verify_certificate_chain') });
                // The structural verdict stays available on this host.
                const structural = await callToolDirect('validate_certificate_path', { path: [fixtureInput('mlkem768.crt.der')], trustAnchors: [fixtureInput('mldsa44.crt.der')], at: AT, checkSignatures: false });
                expect(structural.isError).toBeUndefined();
                expect(structured(structural)).toMatchObject({ valid: false, signaturesChecked: false });
            } else {
                expect(structured(result).valid).toBe(true);
            }
        });
    });

    describe('a structure handed to the wrong reader names the tool that reads it', () => {
        it.each([
            ['inspect_timestamp_request', { request: fixtureInput('content.tsr') }, 'PKI_CMS_STRUCTURE_INVALID', 'inspect_timestamp'],
            ['inspect_timestamp_request', { request: fixtureInput('content.tst') }, 'PKI_CMS_STRUCTURE_INVALID', 'verify_timestamp'],
            ['verify_attribute_certificate_signature', { attributeCertificate: fixtureInput('acert.pem'), issuer: fixtureInput('acert.der') }, 'PKI_X509_STRUCTURE_INVALID', 'inspect_certificate'],
            ['inspect_attribute_certificate', { attributeCertificate: fixtureInput('leaf.crt.der') }, 'PKI_X509_VERSION_INVALID', 'inspect_certificate'],
        ])('%s: %#', async (tool, args, code, names) => {
            const result = await callToolDirect(tool, args);
            expect(errorCodeOf(result)).toBe(code);
            expect(errorOf(result).data['remedy']).toContain(names);
        });
    });

    describe('an ML-DSA key is read, never signed with', () => {
        it('isSigningKind holds the five kinds the engine signs with', () => {
            expect(['ec', 'ed25519', 'ed448', 'rsa', 'rsa-pss'].every(isSigningKind)).toBe(true);
            expect(['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'unknown', 'x25519'].some(isSigningKind)).toBe(false);
        });

        it('inspect_private_key names the kind without a key byte', async () => {
            const result = await callToolDirect('inspect_private_key', { key: fixtureInput('mldsa44.key.pem') });
            expect(result.isError).toBeUndefined();
            expect(structured(result)).toMatchObject({ format: 'pkcs8', kind: 'ml-dsa-44', algorithm: '2.16.840.1.101.3.4.3.17', encrypted: false });
            assertResultClean(result);
        });

        it.each([
            ['inspect_private_key tryImport', 'inspect_private_key', { key: fixtureInput('mldsa44.key.pem'), tryImport: true }],
            ['sign_cms', 'sign_cms', { content: { text: 'x' }, signer: { key: fixtureInput('mldsa44.key.pem') }, certificate: fixtureInput('mldsa44.crt.pem') }],
        ])('%s refuses with UNSUPPORTED_KEY naming ML-DSA (not RSA_SCHEME_REQUIRED)', async (_label, tool, args) => {
            const result = await callToolDirect(tool, args);
            expect(errorCodeOf(result)).toBe('UNSUPPORTED_KEY');
            expect(errorOf(result)).toMatchObject({
                message: expect.stringContaining('An ML-DSA-44 private key cannot sign: pkinative verifies ML-DSA signatures but does not create them.'),
                data: { errorClass: 'unsupported', algorithm: '2.16.840.1.101.3.4.3.17', detail: 'PKI_CRYPTO_KEY_UNSUPPORTED' },
            });
            assertResultClean(result);
        });

        it('an encrypted ML-DSA key has no key type to name: the refusal says so, and nothing leaks', async () => {
            const described = await callToolDirect('inspect_private_key', { key: fixtureInput('mldsa44.key.enc.pem') });
            expect(described.isError).toBeUndefined();
            expect(structured(described)).toMatchObject({ encrypted: true });
            assertResultClean(described);
            const sign = await callToolDirect('sign_cms', { content: { text: 'x' }, signer: { key: fixtureInput('mldsa44.key.enc.pem'), password: PASSWORD }, certificate: fixtureInput('mldsa44.crt.pem') });
            expect(errorCodeOf(sign)).toBe('KEY_TYPE_REQUIRED');
            expect(errorOf(sign).message).toContain('an ML-DSA key has no type: it cannot sign');
            assertResultClean(sign);
        });
    });

    describe('strict reaches the verify and check compositions', () => {
        const content = { text: fixtureText('content.txt') };
        const tsa = { trustAnchors: [fixtureInput('root.crt.pem')], candidates: [fixtureInput('inter.crt.pem'), fixtureInput('tsa.crt.pem')], at: AT };

        it('verify_timestamp: the token\'s SET warning is a diagnostic without strict, a PKI_STRICT_DIAGNOSTIC error with it', async () => {
            const lenient = await callToolDirect('verify_timestamp', { token: fixtureInput('content.tst'), data: content, ...tsa });
            expect(structured(lenient)).toMatchObject({ valid: true, diagnosticCounts: { PKI_DIAG_CMS_SET_NOT_SORTED: 1 } });
            const strict = await callToolDirect('verify_timestamp', { token: fixtureInput('content.tst'), data: content, ...tsa, strict: true });
            expect(errorCodeOf(strict)).toBe('PKI_STRICT_DIAGNOSTIC');
            expect(errorOf(strict)).toMatchObject({ message: expect.stringContaining('PKI_DIAG_CMS_SET_NOT_SORTED'), data: { errorClass: 'check', engineError: 'PkiError', remedy: expect.stringContaining('strict:false') } });
        });

        it('verify_cms: the same refusal comes from the engine (no pre-parse), and the lenient verdict lists the diagnostic once', async () => {
            const strict = await callToolDirect('verify_cms', { signedData: fixtureInput('content.tst'), trustAnchors: [fixtureInput('root.crt.pem')], at: AT, strict: true });
            expect(errorCodeOf(strict)).toBe('PKI_STRICT_DIAGNOSTIC');
            expect(errorOf(strict).data).toMatchObject({ errorClass: 'check', remedy: expect.stringContaining('strict:false') });
            const lenient = await callToolDirect('verify_cms', { signedData: fixtureInput('content.tst'), trustAnchors: [fixtureInput('root.crt.pem')], candidates: [fixtureInput('tsa.crt.pem')], at: AT });
            expect(structured(lenient)).toMatchObject({ valid: true, diagnosticCounts: { PKI_DIAG_CMS_SET_NOT_SORTED: 1 } });
        });

        it.each([
            ['verify_certificate_chain', { leaf: fixtureInput('revoked.crt.pem'), candidates: [fixtureInput('inter.crt.pem')], trustAnchors: [fixtureInput('root.crt.pem')], at: AT }],
            ['check_crl_revocation', { certificate: fixtureInput('revoked.crt.pem'), crl: fixtureInput('inter.crl.pem'), issuer: fixtureInput('inter.crt.pem'), at: AT }],
        ])('%s: a warning on an input is refused under strict, listed without it', async (tool, args) => {
            const lenient = await callToolDirect(tool, args);
            expect(lenient.isError).toBeUndefined();
            expect(structured(lenient)['diagnosticCounts']).toMatchObject({ PKI_DIAG_COMMON_NAME_NOT_IN_SAN: 1 });
            expect(errorCodeOf(await callToolDirect(tool, { ...args, strict: true }))).toBe('PKI_STRICT_DIAGNOSTIC');
        });

        it.each([
            ['verify_certificate_chain', { leaf: fixtureInput('leaf.crt.pem'), candidates: [fixtureInput('inter.crt.pem')], trustAnchors: [fixtureInput('root.crt.pem')], at: AT }],
            ['check_ocsp_status', { response: fixtureInput('leaf.ocsp.der'), certificate: fixtureInput('leaf.crt.pem'), issuer: fixtureInput('inter.crt.pem'), responder: fixtureInput('ocsp.crt.pem'), at: AT }],
            ['open_pkcs12', { pkcs12: fixtureInput('leaf.p12'), password: PASSWORD }],
        ])('%s: strict changes nothing for an input without a warning', async (tool, args) => {
            const lenient = structured(await callToolDirect(tool, args));
            const strict = await callToolDirect(tool, { ...args, strict: true });
            expect(strict.isError).toBeUndefined();
            expect(structured(strict).valid).toBe(lenient.valid);
            expect(structured(strict).valid).toBe(true);
        });

        it('open_pkcs12: strict does not turn a negative verdict into an error (a reason is not a warning)', async () => {
            const result = await callToolDirect('open_pkcs12', { pkcs12: fixtureInput('nomac.p12'), password: PASSWORD, strict: true });
            expect(result.isError).toBeUndefined();
            expect(structured(result)).toMatchObject({ valid: false, reasons: [expect.objectContaining({ code: 'PKI_REASON_PKCS12_INTEGRITY_UNVERIFIED' })] });
        });
    });

    describe('raiseStrictRefusal (the transport form of an engine strict reason)', () => {
        const reason = { code: 'PKI_REASON_INPUT_MALFORMED', message: 'the input could not be read (PKI_STRICT_DIAGNOSTIC): [PKI_DIAG_X] y', standard: 'RFC', path: 'pkcs12' };

        it('does nothing without a strict reason', () => {
            expect(() => raiseStrictRefusal([], 'ctx')).not.toThrow();
            expect(() => raiseStrictRefusal([reason, { ...reason, errorCode: 'PKI_ASN1_TRUNCATED' }], 'ctx')).not.toThrow();
        });

        it('re-raises the reason the engine marked as a strict refusal, with the code, class, path and remedy of a parse-time escalation', () => {
            let thrown: unknown;
            try {
                raiseStrictRefusal([reason, { ...reason, errorCode: 'PKI_STRICT_DIAGNOSTIC', path: 'pkcs12.bags[0]' }], 'Cannot open the PKCS#12 file');
            } catch (e) {
                thrown = e;
            }
            expect(thrown).toBeInstanceOf(ToolError);
            const err = thrown as ToolError;
            expect(err.code).toBe('PKI_STRICT_DIAGNOSTIC');
            expect(err.message).toBe(`Cannot open the PKCS#12 file: ${reason.message}`);
            expect(err.data).toEqual({ errorClass: PKI_ERROR_CLASS.PKI_STRICT_DIAGNOSTIC, engineError: 'PkiError', path: 'pkcs12.bags[0]', remedy: expect.stringContaining('strict:false') });
        });
    });
});
