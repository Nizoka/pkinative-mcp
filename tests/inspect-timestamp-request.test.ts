/**
 * Tests for `inspect_timestamp_request` — the RFC 3161 TimeStampReq view, the
 * round trip with create_timestamp_request, projection, path inputs, every
 * error code.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { promises as fs } from 'node:fs';
import path from 'node:path';

import { callToolDirect } from '../src/server.js';
import { inspectTimestampRequest, inspectTimestampRequestSummary, INSPECT_TIMESTAMP_REQUEST_TOOL } from '../src/tools/inspect-timestamp-request.js';
import { artefactBytes, codeOf, errorCodeOf } from './_pki-assert.js';
import { fixture, fixtureBytes, fixtureInput } from './_pki-fixtures.js';
import { cleanupSandbox, makeSandbox } from './_sandbox.js';

const CONTENT_SHA256 = 'b1a1c762480b580288e0737422f01130e824c8014422371ae571880dfc642533';
const der = (bytes: Uint8Array): { derBase64: string } => ({ derBase64: Buffer.from(bytes).toString('base64') });

describe('inspect_timestamp_request', () => {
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
        it('reads the OpenSSL-made request: imprint, nonce, certReq, no policy', async () => {
            const r = await inspectTimestampRequest({ request: fixtureInput('content.tsq') });
            expect(r).toEqual({
                version: 1,
                messageImprint: { hashAlgorithm: { oid: '2.16.840.1.101.3.4.2.1', name: 'sha256', hasParameters: true }, hashedMessage: CONTENT_SHA256 },
                imprintAlgorithm: 'SHA-256',
                policy: null,
                nonce: '672214778591974456',
                certReq: true,
                extensions: [],
                sizeBytes: fixtureBytes('content.tsq').length,
                diagnostics: [],
                diagnosticCounts: {},
            });
        });

        it('reads back what create_timestamp_request writes: digest, policy, nonce, certReq', async () => {
            const made = await callToolDirect('create_timestamp_request', { digestHex: CONTENT_SHA256, policy: '1.3.6.1.4.1.99999.1', nonce: '42', certReq: false });
            expect(made.isError).toBeUndefined();
            const r = await inspectTimestampRequest({ request: der(artefactBytes(made)) });
            expect(r).toMatchObject({ messageImprint: { hashedMessage: CONTENT_SHA256 }, policy: { oid: '1.3.6.1.4.1.99999.1', name: null }, nonce: '42', certReq: false });
        });

        it('imprintAlgorithm is the spelling create_timestamp_request takes, for every algorithm it writes', async () => {
            for (const [hashAlgorithm, bytes] of [['SHA-256', 32], ['SHA-384', 48], ['SHA-512', 64]] as const) {
                const made = await callToolDirect('create_timestamp_request', { digestHex: '00'.repeat(bytes), hashAlgorithm });
                const r = await inspectTimestampRequest({ request: der(artefactBytes(made)) });
                expect(r.imprintAlgorithm, hashAlgorithm).toBe(hashAlgorithm);
                // Fed back unchanged, it writes the same imprint.
                const again = await callToolDirect('create_timestamp_request', { digestHex: r.messageImprint.hashedMessage, hashAlgorithm: r.imprintAlgorithm ?? 'SHA-256' });
                expect(again.isError, hashAlgorithm).toBeUndefined();
            }
        });

        it('reports no nonce as null', async () => {
            const made = await callToolDirect('create_timestamp_request', { digestHex: CONTENT_SHA256 });
            expect((await inspectTimestampRequest({ request: der(artefactBytes(made)) })).nonce).toBeNull();
        });

        it('strict:true passes a request that raises no warning', async () => {
            expect(await codeOf(inspectTimestampRequest({ request: fixtureInput('content.tsq'), strict: true }))).toBe('OK');
        });
    });

    describe('projection', () => {
        it('summary keeps the scalars', async () => {
            expect(inspectTimestampRequestSummary(await inspectTimestampRequest({ request: fixtureInput('content.tsq') })))
                .toEqual({ hashAlgorithm: 'sha256', imprintAlgorithm: 'SHA-256', imprintHex: CONTENT_SHA256, policy: null, nonce: '672214778591974456', certReq: true, diagnosticCount: 0 });
        });

        it('fields project over the wire', async () => {
            const result = await callToolDirect('inspect_timestamp_request', { request: fixtureInput('content.tsq'), fields: ['messageImprint.hashedMessage', 'certReq'] });
            expect(result.isError).toBeUndefined();
            expect(result.structuredContent).toEqual({ messageImprint: { hashedMessage: CONTENT_SHA256 }, certReq: true });
            expect(result.content[0]).toEqual({ type: 'text', text: expect.stringContaining('inspect_timestamp_request: TimeStampReq over sha256 b1a1c762480b5802…') });
        });
    });

    describe('path inputs (sandbox)', () => {
        it('reads a .tsq from the sandbox and refuses escapes', async () => {
            sandbox = await makeSandbox();
            await fs.copyFile(fixture('content.tsq'), path.join(sandbox, 'content.tsq'));
            expect((await inspectTimestampRequest({ request: { path: 'content.tsq' } })).certReq).toBe(true);
            expect(await codeOf(inspectTimestampRequest({ request: { path: '../content.tsq' } }))).toBe('SECURITY_VIOLATION');
            expect(await codeOf(inspectTimestampRequest({ request: { path: 'content.exe' } }))).toBe('INVALID_EXTENSION');
        });
    });

    describe('refusals', () => {
        it.each([
            ['no request', {}],
            ['two input forms', { request: { derBase64: 'AAAA', path: 'x.tsq' } }],
            ['unknown key', { request: fixtureInput('content.tsq'), bogus: 1 }],
            // A TimeStampReq is always read as DER: the option is not offered rather than silently ignored.
            ['encodingRules', { request: fixtureInput('content.tsq'), encodingRules: 'ber' }],
        ])('VALIDATION_ERROR: %s', async (_label, input) => {
            expect(await codeOf(inspectTimestampRequest(input))).toBe('VALIDATION_ERROR');
        });

        it('names the cause when the bytes are not a TimeStampReq', async () => {
            expect(await codeOf(inspectTimestampRequest({ request: fixtureInput('content.tsr') }))).toBe('PKI_CMS_STRUCTURE_INVALID');
            expect(await codeOf(inspectTimestampRequest({ request: der(Uint8Array.from([0x05, 0x00])) }))).toBe('PKI_CMS_STRUCTURE_INVALID');
            expect(await codeOf(inspectTimestampRequest({ request: der(fixtureBytes('content.tsq').subarray(0, 40)) }))).toBe('PKI_ASN1_TRUNCATED');
        });

        it('refuses a version other than 1', async () => {
            const bytes = Uint8Array.from(fixtureBytes('content.tsq'));
            // SEQUENCE { INTEGER 1, … }: the version octet sits at offset 4.
            expect(bytes[2]).toBe(0x02);
            bytes[4] = 2;
            const result = await callToolDirect('inspect_timestamp_request', { request: der(bytes) });
            expect(errorCodeOf(result)).toBe('PKI_CMS_VERSION_UNSUPPORTED');
            expect(result._meta?.['error']).toMatchObject({ data: { errorClass: 'unsupported', engineError: 'PkiCmsError' } });
        });

        it('a private key is refused and never echoed', async () => {
            const result = await callToolDirect('inspect_timestamp_request', { request: fixtureInput('leaf.key.pem') });
            expect(errorCodeOf(result)).toMatch(/^PKI_/);
            expect(JSON.stringify(result)).not.toContain('PRIVATE KEY-----\\n');
        });
    });

    describe('definition', () => {
        it('is read-only, cacheable, with one example', () => {
            expect(INSPECT_TIMESTAMP_REQUEST_TOOL.kind).toBe('read');
            expect(INSPECT_TIMESTAMP_REQUEST_TOOL.annotations.readOnlyHint).toBe(true);
            expect(INSPECT_TIMESTAMP_REQUEST_TOOL.cacheable).toBe(true);
            expect(INSPECT_TIMESTAMP_REQUEST_TOOL.examples?.length).toBe(1);
        });
    });
});
