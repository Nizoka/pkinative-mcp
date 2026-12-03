/**
 * `strict` reaches the engine's compositions, and a refusal they report is
 * raised in the transport form of a parse-time escalation.
 *
 * No committed fixture raises a warning INSIDE `checkRevocation`,
 * `checkOcspStatus`, `openPkcs12` or the evidence walk of
 * `verifyCertificateChain`, so the hand-off is held at the seam: the engine is
 * spied on (the real functions still run), and each test fails the day a tool
 * stops passing `strict` or stops reading the refusal out of the report.
 * The end-to-end refusals on real inputs are in tests/engine-1.1.test.ts.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import type * as Engine from 'pkinative';

const spies = vi.hoisted(() => ({
    verifyCertificateChain: undefined as unknown as ReturnType<typeof vi.fn>,
    checkRevocation: undefined as unknown as ReturnType<typeof vi.fn>,
    checkOcspStatus: undefined as unknown as ReturnType<typeof vi.fn>,
    openPkcs12: undefined as unknown as ReturnType<typeof vi.fn>,
    verifyAttributeCertificateSignature: undefined as unknown as ReturnType<typeof vi.fn>,
}));

vi.mock('pkinative', async (importOriginal) => {
    const actual = await importOriginal<typeof Engine>();
    spies.verifyCertificateChain = vi.fn(actual.verifyCertificateChain);
    spies.checkRevocation = vi.fn(actual.checkRevocation);
    spies.checkOcspStatus = vi.fn(actual.checkOcspStatus);
    spies.openPkcs12 = vi.fn(actual.openPkcs12);
    spies.verifyAttributeCertificateSignature = vi.fn(actual.verifyAttributeCertificateSignature);
    return {
        ...actual,
        verifyCertificateChain: spies.verifyCertificateChain,
        checkRevocation: spies.checkRevocation,
        checkOcspStatus: spies.checkOcspStatus,
        openPkcs12: spies.openPkcs12,
        verifyAttributeCertificateSignature: spies.verifyAttributeCertificateSignature,
    };
});

import { callToolDirect } from '../src/server.js';
import { assertResultClean, errorCodeOf } from './_pki-assert.js';
import { AT, fixtureInput, PASSWORD } from './_pki-fixtures.js';

type Spy = keyof typeof spies;
type Options = { strict?: unknown };

/** The options object of the spy's last call: the only argument of a composition, the second one of `openPkcs12`. */
function lastOptions(name: Spy): Options {
    const call = spies[name].mock.calls.at(-1);
    expect(call, `${name} was called`).toBeDefined();
    return (name === 'openPkcs12' ? call![1] : call![0]) as Options;
}

const errorOf = (r: { _meta?: Record<string, unknown> }): { message: string; data: Record<string, unknown> } => r._meta?.['error'] as { message: string; data: Record<string, unknown> };

const CHAIN = { leaf: fixtureInput('leaf.crt.pem'), candidates: [fixtureInput('inter.crt.pem')], trustAnchors: [fixtureInput('root.crt.pem')], at: AT };
const CHAIN_WITH_EVIDENCE = { ...CHAIN, crls: [fixtureInput('inter.crl.pem')], requireRevocation: true };
const CRL = { certificate: fixtureInput('leaf.crt.pem'), crl: fixtureInput('inter.crl.pem'), issuer: fixtureInput('inter.crt.pem'), at: AT };
const OCSP = { response: fixtureInput('leaf.ocsp.der'), certificate: fixtureInput('leaf.crt.pem'), issuer: fixtureInput('inter.crt.pem'), responder: fixtureInput('ocsp.crt.pem'), at: AT };
const P12 = { pkcs12: fixtureInput('ed25519.p12'), password: PASSWORD };
const SIGN_P12 = { content: { text: 'x' }, signingTime: AT, signer: { p12: fixtureInput('ed25519.p12'), password: PASSWORD } };

const SITES: ReadonlyArray<readonly [tool: string, spy: Spy, args: Record<string, unknown>]> = [
    ['verify_certificate_chain', 'verifyCertificateChain', CHAIN],
    ['verify_certificate_chain', 'verifyCertificateChain', CHAIN_WITH_EVIDENCE],
    ['check_crl_revocation', 'checkRevocation', CRL],
    ['check_ocsp_status', 'checkOcspStatus', OCSP],
    ['open_pkcs12', 'openPkcs12', P12],
    ['sign_cms', 'openPkcs12', SIGN_P12],
];

describe('strict reaches the engine compositions', () => {
    beforeAll(() => {
        delete process.env['PKINATIVE_MCP_OUTPUT_DIR'];
        delete process.env['PKINATIVE_MCP_CACHE_DIR'];
        delete process.env['PKINATIVE_MCP_AT'];
        delete process.env['PKINATIVE_MCP_PASSWORD'];
    });

    afterEach(() => {
        for (const spy of Object.values(spies)) spy.mockClear();
    });

    it.each(SITES)('%s passes strict: true to %s, and only when asked', async (tool, spy, args) => {
        const strict = await callToolDirect(tool, { ...args, strict: true });
        expect(strict.isError, tool).toBeUndefined();
        expect(lastOptions(spy).strict, `${tool} under strict`).toBe(true);
        assertResultClean(strict);

        spies[spy].mockClear();
        const lenient = await callToolDirect(tool, args);
        expect(lenient.isError, tool).toBeUndefined();
        expect(lastOptions(spy).strict, `${tool} without strict`).not.toBe(true);
        assertResultClean(lenient);
    });

    const REFUSAL = { code: 'PKI_REASON_SIGNATURE_NOT_CHECKED', errorCode: 'PKI_STRICT_DIAGNOSTIC', message: 'a warning the composition escalated', path: 'certificates[0]' };

    it.each([
        ['verify_certificate_chain', 'verifyCertificateChain', CHAIN],
        ['open_pkcs12', 'openPkcs12', P12],
        ['sign_cms', 'openPkcs12', SIGN_P12],
    ] as const)('%s: a refusal the engine reports in reasons[] is isError PKI_STRICT_DIAGNOSTIC, never a verdict', async (tool, spy, args) => {
        const real = spies[spy].getMockImplementation() as (...a: unknown[]) => Promise<{ valid: boolean; reasons: unknown[] }>;
        spies[spy].mockImplementationOnce(async (...a: unknown[]) => {
            const report = await real(...a);
            return { ...report, valid: false, reasons: [...report.reasons, REFUSAL] };
        });
        const result = await callToolDirect(tool, { ...args, strict: true });
        expect(result.isError).toBe(true);
        expect(errorCodeOf(result)).toBe('PKI_STRICT_DIAGNOSTIC');
        expect(errorOf(result).message).toContain(REFUSAL.message);
        expect(errorOf(result).data).toMatchObject({ errorClass: 'check', engineError: 'PkiError', path: REFUSAL.path, remedy: expect.stringContaining('strict:false') });
        assertResultClean(result);
    });

    it.each([
        ['check_crl_revocation', 'checkRevocation', CRL],
        ['check_ocsp_status', 'checkOcspStatus', OCSP],
    ] as const)('%s: the PKI_STRICT_DIAGNOSTIC the engine throws passes through verbatim', async (tool, spy, args) => {
        const { PkiError } = await import('pkinative');
        spies[spy].mockImplementationOnce(() => {
            throw new PkiError('PKI_STRICT_DIAGNOSTIC', 'a warning the composition escalated');
        });
        const result = await callToolDirect(tool, { ...args, strict: true });
        expect(result.isError).toBe(true);
        expect(errorCodeOf(result)).toBe('PKI_STRICT_DIAGNOSTIC');
        expect(errorOf(result).data).toMatchObject({ errorClass: 'check' });
    });
});

/**
 * The attribute certificate verdict is one engine call. The test fixtures are
 * signed with Ed25519, where neither `allowSha1` nor `requireAlgorithmMatch`
 * can change the answer, so the two options and the engine's refusals are held
 * at the same seam.
 */
describe('verify_attribute_certificate_signature hands its options and its refusals to the engine', () => {
    const AC = { attributeCertificate: fixtureInput('acert.pem'), issuer: fixtureInput('ed25519.crt.pem') };
    const spy = (): ReturnType<typeof vi.fn> => spies.verifyAttributeCertificateSignature;

    afterEach(() => {
        spy().mockClear();
    });

    it('the defaults are requireAlgorithmMatch: true and allowSha1: false; each follows the input', async () => {
        expect((await callToolDirect('verify_attribute_certificate_signature', AC)).isError).toBeUndefined();
        expect(spy().mock.calls.at(-1)![2]).toEqual({ requireAlgorithmMatch: true, allowSha1: false });
        await callToolDirect('verify_attribute_certificate_signature', { ...AC, requireAlgorithmMatch: false, allowSha1: true });
        expect(spy().mock.calls.at(-1)![2]).toEqual({ requireAlgorithmMatch: false, allowSha1: true });
    });

    it('a false from the engine is the negative verdict, with the scope and what was not checked', async () => {
        spy().mockImplementationOnce(async () => false);
        const result = await callToolDirect('verify_attribute_certificate_signature', AC);
        expect(result.isError).toBeUndefined();
        expect(result.structuredContent).toMatchObject({ valid: false, scope: 'signature-only', reasons: [expect.objectContaining({ code: 'PKI_REASON_SIGNATURE_INVALID' })] });
    });

    it.each([
        ['PKI_CRYPTO_ALGORITHM_REFUSED', 'SHA-1 without allowSha1'],
        ['PKI_CRYPTO_ALGORITHM_UNSUPPORTED', 'an algorithm the engine does not verify'],
        ['PKI_CRYPTO_KEY_UNSUPPORTED', 'a key this host cannot verify with (ML-DSA before Node.js 24.7)'],
    ])('%s from the engine (%s) is a coded refusal, never a verdict', async (code) => {
        const { PkiError } = await import('pkinative');
        spy().mockImplementationOnce(() => {
            throw new PkiError(code as ConstructorParameters<typeof PkiError>[0], 'refused by the engine');
        });
        const result = await callToolDirect('verify_attribute_certificate_signature', AC);
        expect(result.isError).toBe(true);
        expect(errorCodeOf(result)).toBe(code);
        expect(result.structuredContent).toBeUndefined();
    });

    it('fields projects the verdict and names what it does not know', async () => {
        const result = await callToolDirect('verify_attribute_certificate_signature', { ...AC, fields: ['valid', 'scope', 'nope'] });
        expect(result.structuredContent).toMatchObject({ valid: true, scope: 'signature-only' });
        expect(Object.keys(result.structuredContent as object).sort()).toEqual(['scope', 'valid']);
        expect((result._meta as Record<string, unknown>)['unmatchedFields']).toEqual(['nope']);
    });
});
