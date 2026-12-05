/**
 * Server-level cache policy: what the opt-in response cache may serve, how a
 * hit is signalled, and what the key is namespaced by.
 *
 * Never cached: sandbox references (a `path` anywhere — a path is a
 * reference, not content), `outputMode: 'file'` (the write is the effect), a
 * call carrying a `password` or a `signer` (secrets), a `'random'` / `'now'`
 * value, an instant input left to the wall clock, `describe_engine`
 * (environment) and `draft_governance_issue` (environment embedded in the
 * draft) — and never an `isError` result.
 */
import { mkdtempSync, readdirSync, readFileSync, rmSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { __resetCeilingsForTests } from '../src/caps.js';
import { PKINATIVE_VERSION } from '../src/engine.js';
import { callToolDirect, ensureEngineReady, toolDefinition, toolNames } from '../src/server.js';
import { TOOL_API_VERSION, PKINATIVE_MCP_VERSION } from '../src/version.js';
import { assertResultClean } from './_pki-assert.js';
import { AT, fixture, fixtureBase64, fixtureInput, fixtureText, PASSWORD } from './_pki-fixtures.js';

let cacheDir: string;

beforeAll(async () => {
    await ensureEngineReady();
});

beforeEach(() => {
    cacheDir = mkdtempSync(join(tmpdir(), 'pkinative-cache-policy-'));
    process.env['PKINATIVE_MCP_CACHE_DIR'] = cacheDir;
    delete process.env['PKINATIVE_MCP_AT'];
});

afterEach(() => {
    delete process.env['PKINATIVE_MCP_CACHE_DIR'];
    delete process.env['PKINATIVE_MCP_OUTPUT_DIR'];
    delete process.env['PKINATIVE_MCP_AT'];
    rmSync(cacheDir, { recursive: true, force: true });
});

const INSPECT = { certificate: fixtureInput('leaf.crt.pem'), issuer: fixtureInput('inter.crt.pem') };
const CHAIN = { leaf: fixtureInput('leaf.crt.pem'), candidates: [fixtureInput('inter.crt.pem')], trustAnchors: [fixtureInput('root.crt.pem')], at: AT };
const CA_SPEC = { serialNumber: 1, subject: { CN: 'cache' }, notBefore: AT, validityDays: 1 };

function cachedFiles(): string[] {
    return readdirSync(cacheDir).filter((f) => f.endsWith('.json'));
}

function cachedFlag(result: { _meta?: Record<string, unknown> }): unknown {
    return (result._meta as Record<string, unknown> | undefined)?.['cached'];
}

describe('A-031: the operator pin is part of the key', () => {
    let cacheDir: string;
    beforeAll(async () => {
        await ensureEngineReady();
    });
    beforeEach(() => {
        cacheDir = mkdtempSync(join(tmpdir(), 'pkinative-cache-a031-'));
        process.env['PKINATIVE_MCP_CACHE_DIR'] = cacheDir;
    });
    afterEach(() => {
        delete process.env['PKINATIVE_MCP_CACHE_DIR'];
        delete process.env['PKINATIVE_MCP_AT'];
        rmSync(cacheDir, { recursive: true, force: true });
    });

    it('A-031: a verdict cached with at omitted under one PKINATIVE_MCP_AT is a miss under another pin, and the new verdict is the pin\'s', async () => {
        const args = { leaf: fixtureInput('leaf.crt.pem'), candidates: [fixtureInput('inter.crt.pem')], trustAnchors: [fixtureInput('root.crt.pem')], verbosity: 'summary' };
        process.env['PKINATIVE_MCP_AT'] = AT;
        const first = await callToolDirect('verify_certificate_chain', args);
        expect(first.isError).not.toBe(true);
        expect((first.structuredContent as { valid: boolean }).valid).toBe(true);
        const hit = await callToolDirect('verify_certificate_chain', args);
        expect((hit._meta as Record<string, unknown>)['cached']).toBe(true);
        process.env['PKINATIVE_MCP_AT'] = '2050-01-01T00:00:00Z';
        const later = await callToolDirect('verify_certificate_chain', args);
        expect((later._meta as Record<string, unknown> | undefined)?.['cached']).toBeUndefined();
        const s = later.structuredContent as { valid: boolean; evaluatedAt: string; reasonCodes: string[] };
        expect(s.valid).toBe(false);
        expect(s.evaluatedAt).toBe('2050-01-01T00:00:00.000Z');
        expect(s.reasonCodes).toContain('PKI_REASON_EXPIRED');
        // Back under the first pin: the first entry is served again, never the second.
        process.env['PKINATIVE_MCP_AT'] = AT;
        const again = await callToolDirect('verify_certificate_chain', args);
        expect((again._meta as Record<string, unknown>)['cached']).toBe(true);
        expect((again.structuredContent as { valid: boolean }).valid).toBe(true);
        expect(readdirSync(cacheDir).filter((f) => f.endsWith('.json'))).toHaveLength(2);
    });
});

describe('response cache policy', () => {
    it('marks a served-from-cache inspect_certificate result with _meta.cached=true and leaves the first (fresh) result unmarked', async () => {
        const fresh = await callToolDirect('inspect_certificate', INSPECT);
        expect(fresh.isError).not.toBe(true);
        expect(cachedFlag(fresh)).toBeUndefined();
        expect(cachedFiles()).toHaveLength(1);
        const hit = await callToolDirect('inspect_certificate', INSPECT);
        expect(cachedFlag(hit)).toBe(true);
        expect(hit.structuredContent).toEqual(fresh.structuredContent);
        expect(hit.content).toEqual(fresh.content);
    });

    it('a cached hit is projected on its projected form; a different projection is a different key', async () => {
        const args = { ...INSPECT, verbosity: 'summary', fields: ['serialNumberHex', 'signatureValid'] };
        const fresh = await callToolDirect('inspect_certificate', args);
        expect(fresh.isError).not.toBe(true);
        const hit = await callToolDirect('inspect_certificate', args);
        expect(cachedFlag(hit)).toBe(true);
        expect(hit.structuredContent).toEqual({ serialNumberHex: '1001', signatureValid: true });
        const other = await callToolDirect('inspect_certificate', { ...INSPECT, verbosity: 'summary' });
        expect(cachedFlag(other)).toBeUndefined();
        expect(cachedFiles()).toHaveLength(2);
    });

    it('namespaces the key by tool API version, package version and engine version (engine lock-step)', async () => {
        await callToolDirect('inspect_certificate', INSPECT);
        const [file] = cachedFiles();
        const entry = JSON.parse(readFileSync(join(cacheDir, file!), 'utf8')) as { apiVersion: string; tool: string };
        expect(entry.tool).toBe('inspect_certificate');
        // The runtime is part of the namespace: a verdict that depends on the host's Web Crypto (ML-DSA, Ed448) is never served to another Node.js.
        // A-015: so are the three operator ceilings (defaults here).
        expect(entry.apiVersion).toBe(`${TOOL_API_VERSION}/${PKINATIVE_MCP_VERSION}/${PKINATIVE_VERSION}/${process.version}/67108864-10000000-1000`);
    });

    it('A-015: an answer cached under a looser operator ceiling is never served under a tighter one', async () => {
        const args = { certificate: fixtureInput('mldsa44.crt.der'), verbosity: 'summary' };
        try {
            await callToolDirect('inspect_certificate', args);
            expect(cachedFlag(await callToolDirect('inspect_certificate', args))).toBe(true);
            process.env['PKINATIVE_MCP_MAX_INPUT_BYTES'] = '2048';
            __resetCeilingsForTests();
            const tight = await callToolDirect('inspect_certificate', args);
            expect(cachedFlag(tight)).toBeUndefined();
            expect((tight._meta?.['error'] as { code: string } | undefined)?.code).toBe('INPUT_TOO_LARGE');
            for (const [env, value] of [['PKINATIVE_MCP_MAX_KDF_ITERATIONS', '5000'], ['PKINATIVE_MCP_MAX_PATHS_EXPLORED', '7']] as const) {
                delete process.env['PKINATIVE_MCP_MAX_INPUT_BYTES'];
                process.env[env] = value;
                __resetCeilingsForTests();
                expect(cachedFlag(await callToolDirect('inspect_certificate', args)), env).toBeUndefined();
                delete process.env[env];
            }
        } finally {
            for (const env of ['PKINATIVE_MCP_MAX_INPUT_BYTES', 'PKINATIVE_MCP_MAX_KDF_ITERATIONS', 'PKINATIVE_MCP_MAX_PATHS_EXPLORED']) delete process.env[env];
            __resetCeilingsForTests();
        }
    });

    it('caches a verdict only when its instant is pinned (input or PKINATIVE_MCP_AT), never the wall clock', async () => {
        await callToolDirect('verify_certificate_chain', CHAIN);
        expect(cachedFlag(await callToolDirect('verify_certificate_chain', CHAIN))).toBe(true);
        const { at: _at, ...clock } = CHAIN;
        void _at;
        await callToolDirect('verify_certificate_chain', clock);
        expect(cachedFlag(await callToolDirect('verify_certificate_chain', clock))).toBeUndefined();
        await callToolDirect('verify_certificate_chain', { ...clock, at: 'now' });
        expect(cachedFlag(await callToolDirect('verify_certificate_chain', { ...clock, at: 'now' }))).toBeUndefined();
        expect(cachedFiles()).toHaveLength(1);
        process.env['PKINATIVE_MCP_AT'] = AT;
        await callToolDirect('verify_certificate_chain', clock);
        expect(cachedFlag(await callToolDirect('verify_certificate_chain', clock))).toBe(true);
        expect(cachedFiles()).toHaveLength(2);
    });

    it('never caches a call carrying a signer or a password, and no cache file ever holds one', async () => {
        const signed = { spec: CA_SPEC, signer: { key: fixtureInput('ed25519.key.pem') } };
        const a = await callToolDirect('create_certificate', signed);
        expect(a.isError, JSON.stringify(a.content[0])).not.toBe(true);
        expect(cachedFlag(await callToolDirect('create_certificate', signed))).toBeUndefined();
        const p12 = { spec: CA_SPEC, signer: { p12: fixtureInput('leaf.p12'), password: PASSWORD } };
        await callToolDirect('create_certificate', p12);
        expect(cachedFlag(await callToolDirect('create_certificate', p12))).toBeUndefined();
        expect(cachedFiles()).toHaveLength(0);
        for (const r of [a]) assertResultClean(r);
    });

    it("never caches a 'random' serial or a clock-dependent notBefore", async () => {
        const random = { spec: { subject: { CN: 'r' }, notBefore: AT, serialNumber: 'random' }, signer: { key: fixtureInput('ed25519.key.pem') } };
        await callToolDirect('create_certificate', random);
        await callToolDirect('create_certificate', random);
        expect(cachedFiles()).toHaveLength(0);
    });

    it('never caches describe_engine (environment-dependent) or draft_governance_issue (environment-embedding)', async () => {
        for (let i = 0; i < 2; i++) {
            const engine = await callToolDirect('describe_engine', {});
            expect(engine.isError).not.toBe(true);
            expect(cachedFlag(engine)).toBeUndefined();
            const draft = await callToolDirect('draft_governance_issue', {
                title: 'inspect_certificate reports the wrong serial rendering',
                summary: 'The serial hex is rendered with a leading zero that OpenSSL omits in the summary projection.',
                issueType: 'bug',
                reproduction: { command: 'inspect_certificate { certificate, verbosity: "summary" }', result: 'serialNumberHex "01"' },
                expectedBehavior: 'serialNumberHex "1"',
                duplicateSearchPerformed: true,
            });
            expect(draft.isError).not.toBe(true);
            expect(cachedFlag(draft)).toBeUndefined();
        }
        expect(cachedFiles()).toHaveLength(0);
    });

    it('never caches file-mode output (the write is the effect) nor a path reference (a path is a reference, not content)', async () => {
        const outDir = mkdtempSync(join(tmpdir(), 'pkinative-cache-out-'));
        process.env['PKINATIVE_MCP_OUTPUT_DIR'] = outDir;
        try {
            copyFileSync(fixture('leaf.crt.pem'), join(outDir, 'leaf.crt.pem'));
            copyFileSync(fixture('ed25519.key.pem'), join(outDir, 'ed.key'));
            const file = await callToolDirect('create_certificate', { spec: CA_SPEC, signer: { key: { path: 'ed.key' } }, outputMode: 'file', outputPath: 'a.crt.pem' });
            expect(file.isError, JSON.stringify(file.content[0])).not.toBe(true);
            for (const [tool, args] of [
                ['inspect_certificate', { certificate: { path: 'leaf.crt.pem' } }],
                ['verify_certificate_chain', { ...CHAIN, candidates: [{ path: 'leaf.crt.pem' }] }],
            ] as const) {
                const a = await callToolDirect(tool, args);
                expect(a.isError, `${tool}: ${JSON.stringify(a.content[0])}`).not.toBe(true);
                expect(cachedFlag(await callToolDirect(tool, args)), tool).toBeUndefined();
            }
            expect(cachedFiles()).toHaveLength(0);
        } finally {
            rmSync(outDir, { recursive: true, force: true });
        }
    });

    it('a cached error is never served: refusals are not persisted', async () => {
        const args = { certificate: { derBase64: 'AAAAAAAA' } };
        const a = await callToolDirect('inspect_certificate', args);
        expect(a.isError).toBe(true);
        expect(cachedFiles()).toHaveLength(0);
        const b = await callToolDirect('inspect_certificate', args);
        expect(b.isError).toBe(true);
        expect(cachedFlag(b)).toBeUndefined();
    });
});

describe('audit round 4, finding 1: key material never reaches the cache', () => {
    it('every tool whose input takes a top-level password (a key tool) is declared non-cacheable', () => {
        const keyTools = toolNames().filter((n) => 'password' in ((toolDefinition(n)?.inputSchema['properties'] ?? {}) as Record<string, unknown>));
        expect(keyTools.sort()).toEqual(['inspect_pkcs12', 'inspect_private_key', 'open_pkcs12']);
        for (const name of keyTools) expect(toolDefinition(name)?.cacheable, name).toBe(false);
    });

    it('an unencrypted key or PKCS#12 given inline, without a password, writes no cache entry and is never served from one', async () => {
        for (const [tool, args] of [
            ['inspect_private_key', { key: fixtureInput('leaf.key.pem') }],
            ['inspect_pkcs12', { pkcs12: fixtureInput('plain-keybag.p12') }],
        ] as const) {
            const first = await callToolDirect(tool, args);
            expect(first.isError, tool).not.toBe(true);
            assertResultClean(first);
            const second = await callToolDirect(tool, args);
            expect(cachedFlag(second), tool).toBeUndefined();
        }
        expect(cachedFiles()).toHaveLength(0);
    });

    it('the tools that take any PEM (compute_fingerprint, convert_pem) are never cacheable: a PRIVATE KEY given to them writes no entry', async () => {
        for (const name of ['compute_fingerprint', 'convert_pem']) expect(toolDefinition(name)?.cacheable, name).toBe(false);
        for (const [tool, args] of [
            ['compute_fingerprint', { input: fixtureInput('leaf.key.pem') }],
            ['convert_pem', { mode: 'decode', input: fixtureInput('leaf.key.pem') }],
        ] as const) {
            const r = await callToolDirect(tool, args);
            assertResultClean(r);
            expect(cachedFlag(await callToolDirect(tool, args)), tool).toBeUndefined();
        }
        expect(cachedFiles()).toHaveLength(0);
    });

    it('final verifier: private-key material anywhere in an inline input is never hashed into a cache key (PEM bundle, DER in another slot, hex)', async () => {
        const bundle = { pem: `${fixtureText('leaf.crt.pem')}\n${fixtureText('leaf.key.pem')}` };
        const keyHex = Buffer.from(fixtureBase64('leaf.key.der'), 'base64').toString('hex');
        for (const [tool, args] of [
            ['inspect_certificate', { certificate: bundle }],
            ['check_certificate_name', { certificate: bundle, host: 'a.wild.example.test' }],
            ['verify_certificate_chain', { ...CHAIN, crls: [{ derBase64: fixtureBase64('leaf.key.der') }] }],
            ['create_timestamp_request', { dataHex: keyHex }],
        ] as const) {
            const r = await callToolDirect(tool, args);
            expect(r.isError, tool).not.toBe(true);
            assertResultClean(r);
            expect(cachedFlag(await callToolDirect(tool, args)), tool).toBeUndefined();
        }
        expect(cachedFiles()).toHaveLength(0);
        // The control: the same certificate alone is cached.
        await callToolDirect('inspect_certificate', { certificate: fixtureInput('leaf.crt.pem') });
        expect(cachedFiles()).toHaveLength(1);
    });

    it('fails closed: an input nested deeper than the walk of the gates (WALK_DEPTH) is never cached', async () => {
        let deep: Record<string, unknown> = { type: 'null' };
        for (let i = 0; i < 6; i++) deep = { type: 'sequence', children: [deep] };
        const r = await callToolDirect('encode_asn1', { spec: deep });
        expect(r.isError).not.toBe(true);
        expect(cachedFlag(await callToolDirect('encode_asn1', { spec: deep }))).toBeUndefined();
        expect(cachedFiles()).toHaveLength(0);
        // The control: a shallow spec is cached.
        await callToolDirect('encode_asn1', { spec: { type: 'sequence', children: [{ type: 'null' }] } });
        expect(cachedFiles()).toHaveLength(1);
    });
});
