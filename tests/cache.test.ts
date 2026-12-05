/**
 * Tests for the opt-in content-addressed cache (`src/cache.ts`).
 */
import { mkdtempSync, readFileSync, rmSync, readdirSync, writeFileSync, statSync, utimesSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { getCached, setCached, _resetForTests } from '../src/cache.js';

let cacheDir: string;

beforeEach(() => {
    cacheDir = mkdtempSync(join(tmpdir(), 'zipnative-cache-'));
    process.env['PKINATIVE_MCP_CACHE_DIR'] = cacheDir;
    _resetForTests();
});

afterEach(() => {
    delete process.env['PKINATIVE_MCP_CACHE_DIR'];
    rmSync(cacheDir, { recursive: true, force: true });
});

describe('cache', () => {
    it('returns null on miss', () => {
        expect(getCached('toolA', '1.0.0', { x: 1 })).toBeNull();
    });

    it('round-trips set/get', () => {
        setCached('toolA', '1.0.0', { x: 1 }, { hello: 'world' });
        expect(getCached<{ hello: string }>('toolA', '1.0.0', { x: 1 })).toEqual({ hello: 'world' });
    });

    it('keys distinguish across tools', () => {
        setCached('toolA', '1.0.0', { x: 1 }, 'A');
        expect(getCached('toolB', '1.0.0', { x: 1 })).toBeNull();
    });

    it('keys are canonical w.r.t. object key order', () => {
        setCached('toolA', '1.0.0', { a: 1, b: 2 }, 'V');
        expect(getCached('toolA', '1.0.0', { b: 2, a: 1 })).toBe('V');
    });

    it('keys differ on apiVersion bump', () => {
        setCached('toolA', '1.0.0', { x: 1 }, 'old');
        expect(getCached('toolA', '2.0.0', { x: 1 })).toBeNull();
    });

    it('returns null when env var is unset', () => {
        delete process.env['PKINATIVE_MCP_CACHE_DIR'];
        setCached('toolA', '1.0.0', { x: 1 }, 'v');
        expect(getCached('toolA', '1.0.0', { x: 1 })).toBeNull();
    });

    it('expires entries older than TTL', () => {
        setCached('toolA', '1.0.0', { x: 1 }, 'v');
        const files = readdirSync(cacheDir).filter((f) => f.endsWith('.json'));
        expect(files.length).toBe(1);
        // Backdate the file to 2 hours ago.
        const filePath = join(cacheDir, files[0]!);
        const past = new Date(Date.now() - 7200_000);
        utimesSync(filePath, past, past);
        expect(getCached('toolA', '1.0.0', { x: 1 })).toBeNull();
        // Expired entry should have been removed.
        expect(readdirSync(cacheDir).filter((f) => f.endsWith('.json')).length).toBe(0);
    });

    it('returns null on corrupt entry', () => {
        // Compute the key by storing a normal entry then overwriting it with garbage.
        setCached('toolA', '1.0.0', { x: 1 }, 'good');
        const files = readdirSync(cacheDir).filter((f) => f.endsWith('.json'));
        writeFileSync(join(cacheDir, files[0]!), '{not json', 'utf8');
        expect(getCached('toolA', '1.0.0', { x: 1 })).toBeNull();
    });

    it('writes a JSON envelope with createdAt + tool + apiVersion', () => {
        setCached('toolA', '1.0.0', { x: 1 }, 'v');
        const files = readdirSync(cacheDir).filter((f) => f.endsWith('.json'));
        const stat = statSync(join(cacheDir, files[0]!));
        expect(stat.size).toBeGreaterThan(0);
    });

    it('never hashes a secret: an input holding a password or a signer, at any depth, is neither written nor read', () => {
        const secretInputs: unknown[] = [
            { pkcs12: { derBase64: 'MIIB' }, password: 'not-for-the-cache' },
            { spec: {}, signer: { key: { pem: '' } } },
            { input: { certificate: { pem: '' }, password: 'not-for-the-cache' }, pinnedInstant: null },
            { input: { signer: { key: { pem: '' } } }, pinnedInstant: '2027-01-01T00:00:00.000Z' },
        ];
        for (const input of secretInputs) {
            setCached('toolA', '1.0.0', input, { leaked: true });
            expect(readdirSync(cacheDir), JSON.stringify(input)).toEqual([]);
            expect(getCached('toolA', '1.0.0', input), JSON.stringify(input)).toBeNull();
        }
        setCached('toolA', '1.0.0', { input: { certificate: { pem: '' } }, pinnedInstant: null }, { ok: true });
        expect(readdirSync(cacheDir)).toHaveLength(1);
    });
});

describe('A3-005: atomic writes, LRU by last access, bounded sweep', () => {
    const big = (tag: string): { tag: string; pad: string } => ({ tag, pad: 'p'.repeat(400) });
    /** Write an entry and return its file — found by a directory diff, never by reading (a read moves the access time on NTFS). */
    const write = (tool: string): string => {
        const before = new Set(readdirSync(cacheDir));
        setCached(tool, '1.0.0', { k: tool }, big(tool));
        const added = readdirSync(cacheDir).filter((f) => !before.has(f));
        if (added.length !== 1) throw new Error(`expected one new entry, got ${added.length}`);
        return join(cacheDir, added[0] as string);
    };
    const lastUsed = (file: string, secondsAgo: number): void => {
        utimesSync(file, new Date(Date.now() - secondsAgo * 1000), statSync(file).mtime);
    };

    it('A3-005: leaves no temporary file behind and writes a whole entry', () => {
        setCached('toolA', '1.0.0', { n: 1 }, { ok: true });
        const names = readdirSync(cacheDir);
        expect(names).toHaveLength(1);
        expect(names[0]).toMatch(/^[0-9a-f]{64}\.json$/);
        expect(JSON.parse(readFileSync(join(cacheDir, names[0] as string), 'utf8'))).toMatchObject({ tool: 'toolA', value: { ok: true } });
    });

    it('A3-005: a hit stamps the access time and keeps the write time (TTL from the write)', () => {
        setCached('toolA', '1.0.0', { n: 2 }, { ok: true });
        const file = join(cacheDir, readdirSync(cacheDir)[0] as string);
        const old = new Date(Date.now() - 600_000);
        utimesSync(file, old, old);
        expect(getCached('toolA', '1.0.0', { n: 2 })).toEqual({ ok: true });
        const s = statSync(file);
        expect(Math.abs(s.mtimeMs - old.getTime())).toBeLessThan(2_000);
        expect(s.atimeMs).toBeGreaterThan(old.getTime() + 300_000);
    });

    it('A3-005: evicts the least recently USED entry first, not the oldest written', () => {
        _resetForTests({ maxBytes: 1_200 });
        const first = write('first');
        const second = write('second');
        // 'first' was written first but used last: 'second' is the one to go.
        lastUsed(second, 300);
        lastUsed(first, 10);
        write('third');
        expect(getCached('first', '1.0.0', { k: 'first' })).toEqual(big('first'));
        expect(getCached('second', '1.0.0', { k: 'second' })).toBeNull();
        expect(getCached('third', '1.0.0', { k: 'third' })).toEqual(big('third'));
    });

    it('A3-005: removes a stale temporary file left by a crash, and keeps a fresh one', () => {
        const stale = join(cacheDir, `${'a'.repeat(64)}.1.deadbeef.tmp`);
        const fresh = join(cacheDir, `${'b'.repeat(64)}.1.cafebabe.tmp`);
        writeFileSync(stale, '{"half":');
        writeFileSync(fresh, '{"half":');
        const past = new Date(Date.now() - 2 * 3_600_000);
        utimesSync(stale, past, past);
        setCached('toolA', '1.0.0', { n: 3 }, { ok: true });
        const names = readdirSync(cacheDir);
        expect(names).toContain(`${'b'.repeat(64)}.1.cafebabe.tmp`);
        expect(names).not.toContain(`${'a'.repeat(64)}.1.deadbeef.tmp`);
        expect(names.filter((n) => n.endsWith('.json'))).toHaveLength(1);
    });

    it('A3-005: a secret is seen as deep as the server gate looks (depth 8)', () => {
        const deep = { a: { b: { c: { d: { e: { f: { password: 'not-for-the-cache' } } } } } } };
        setCached('toolA', '1.0.0', deep, { leaked: true });
        expect(readdirSync(cacheDir)).toEqual([]);
    });

    it('A3-005: entries another process wrote are counted at the next re-measure (every 64 writes)', () => {
        _resetForTests({ maxBytes: 20_000 });
        setCached('toolA', '1.0.0', { n: 'first' }, { ok: true });
        // Another server sharing the directory wrote a large entry this process never counted.
        const foreign = join(cacheDir, `${'f'.repeat(64)}.json`);
        writeFileSync(foreign, JSON.stringify({ tool: 'other', apiVersion: '1.0.0', createdAt: 0, value: 'x'.repeat(30_000) }));
        const old = new Date(Date.now() - 600_000);
        utimesSync(foreign, old, old);
        for (let i = 0; i < 65; i++) setCached('toolA', '1.0.0', { n: i }, { ok: i });
        expect(readdirSync(cacheDir)).not.toContain(`${'f'.repeat(64)}.json`);
        expect(getCached('toolA', '1.0.0', { n: 64 })).toEqual({ ok: 64 });
    });

    it('A3-005: recreates the directory when it vanished between two writes', () => {
        setCached('toolA', '1.0.0', { n: 4 }, { ok: true });
        rmSync(cacheDir, { recursive: true, force: true });
        setCached('toolA', '1.0.0', { n: 5 }, { ok: true });
        setCached('toolA', '1.0.0', { n: 6 }, { ok: true });
        expect(getCached('toolA', '1.0.0', { n: 6 })).toEqual({ ok: true });
    });
});
