/**
 * Issue #24: the text of an artefact result says where the bytes are. In hex
 * mode they are in `structuredContent.hex` and no resource block follows, so
 * the text must not promise one; in pem / der mode the embedded resource is
 * announced; in file mode the path is.
 */
import { beforeAll, describe, expect, it } from 'vitest';

import { deliveryText } from '../src/output.js';
import { callToolDirect, ensureEngineReady } from '../src/server.js';
import { fixtureInput } from './_pki-fixtures.js';

type Result = Awaited<ReturnType<typeof callToolDirect>>;

const textOf = (r: Result): string => (r.content.find((c) => c.type === 'text') as { text?: string } | undefined)?.text ?? '';
const hasResource = (r: Result): boolean => r.content.some((c) => c.type === 'resource');

/** One inline call per artefact tool that needs no signer; `encoding` is added by the test. */
const CALLS: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
    ['amend_cms', { signedData: fixtureInput('attached.p7s'), operation: 'add-unsigned-attribute', attribute: '300d06032a0304310606042a030405' }],
    ['decode_asn1', { input: fixtureInput('leaf.crt.pem'), nodePath: '0', reencode: true }],
    ['create_ocsp_request', { certificate: fixtureInput('leaf.crt.pem'), issuer: fixtureInput('inter.crt.pem') }],
    ['create_timestamp_request', { digestHex: '00'.repeat(32), nonce: '1' }],
];

beforeAll(async () => {
    delete process.env['PKINATIVE_MCP_OUTPUT_DIR'];
    await ensureEngineReady();
});

describe('deliveryText', () => {
    it('names the place the bytes are in, for each of the three deliveries', () => {
        expect(deliveryText({ mode: 'base64', encoding: 'hex' })).toBe(' (hex in structuredContent.hex, no resource block)');
        expect(deliveryText({ mode: 'base64', encoding: 'der' })).toBe(' (der delivered as the embedded resource below)');
        expect(deliveryText({ mode: 'base64', encoding: 'pem' })).toBe(' (pem delivered as the embedded resource below)');
        expect(deliveryText({ mode: 'file', encoding: 'der', filePath: 'out/x.der' })).toBe(', written to out/x.der');
    });
});

describe('issue #24: the result text matches the content blocks', () => {
    for (const [tool, args] of CALLS) {
        it(`${tool} in hex mode promises no resource block and sends none`, async () => {
            const r = await callToolDirect(tool, { ...args, encoding: 'hex' });
            expect(r.isError, textOf(r)).not.toBe(true);
            // The text names a path; the bytes are at that path (a read tool that re-encodes carries them under `artefact`).
            const named = /hex in structuredContent.((?:artefact.)?hex), no resource block/.exec(textOf(r))?.[1];
            expect(named, textOf(r)).toBeDefined();
            const at = named!.split('.').reduce<unknown>((node, key) => (node as Record<string, unknown> | undefined)?.[key], r.structuredContent);
            expect(at, `structuredContent.${named}`).toMatch(/^[0-9a-f]+$/);
            expect(textOf(r)).not.toContain('embedded resource');
            expect(hasResource(r)).toBe(false);
        });

        it(`${tool} in der mode announces the embedded resource it sends`, async () => {
            const r = await callToolDirect(tool, { ...args, encoding: 'der' });
            expect(r.isError, textOf(r)).not.toBe(true);
            expect(textOf(r)).toContain('der delivered as the embedded resource below');
            expect(hasResource(r)).toBe(true);
        });
    }
});
