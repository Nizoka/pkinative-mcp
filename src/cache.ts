/**
 * Opt-in content-addressed response cache for pkinative-mcp.
 *
 * Enabled by setting the environment variable `PKINATIVE_MCP_CACHE_DIR` to a
 * writable directory. When disabled (env unset), every cache call short-circuits
 * to a miss and incurs zero filesystem I/O — guaranteeing zero-side-effect
 * behaviour for the default install.
 *
 * Design:
 *   - Key = SHA-256 of canonical JSON `{ tool, apiVersion, input }`.
 *   - Stored entries are JSON files (`<key>.json`) of the form
 *     `{ tool, apiVersion, createdAt, value }`, written to a temporary file
 *     and renamed into place (a reader or a crash never sees half an entry).
 *   - TTL: 1 hour (3600 s) per entry, counted from the write (mtime).
 *   - Cap: 256 MiB across all `<key>.json` files combined; least recently
 *     USED first: a hit stamps the entry's access time (atime), the sweep
 *     evicts by it. The sweep runs when a running total of the writes passes
 *     the cap, and re-measures every 64 writes or 30 s (other processes may
 *     share the directory), not on every write.
 *   - Outputs that write to the sandbox (outputMode='file') are NOT cached,
 *     because the produced filesystem side-effect is part of the contract.
 *   - The cache is purely local; no PII is hashed into the key besides the
 *     caller's input (which the caller already controls).
 *
 * Failure model: every IO error degrades to a transparent miss. The cache MUST
 * never throw an error visible to the MCP client.
 */
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, fstatSync, futimesSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { CACHE_MAX_BYTES, CACHE_TTL_SECONDS } from './caps.js';
import { carriesSecret } from './secrets.js';
import { isSecretMaterial } from './pki-input.js';
import { exceedsWalkDepth, someNode } from './walk.js';

const ENV_VAR = 'PKINATIVE_MCP_CACHE_DIR';
const TTL_SECONDS = CACHE_TTL_SECONDS;
/**
 * When the directory is measured again (A3-005): every 64 writes or 30 s, whichever comes
 * first — other processes sharing the directory write entries this one never counts.
 */
const RESCAN_EVERY_WRITES = 64;
const RESCAN_EVERY_MS = 30_000;

let maxBytes = CACHE_MAX_BYTES;

interface CacheEntry<V> {
    readonly tool: string;
    readonly apiVersion: string;
    readonly createdAt: number;
    readonly value: V;
}

let warned = false;
/** The directory created once (A3-005): no mkdir per call while the env value is unchanged. */
let ensuredDir: string | null = null;
/** The running size of the cache directory since the last measurement. */
let tally: { dir: string; bytes: number; writes: number; at: number } | null = null;

function getCacheDir(): string | null {
    const raw = process.env[ENV_VAR];
    if (raw === undefined || raw === '') return null;
    const resolved = resolve(raw);
    if (resolved === ensuredDir) return resolved;
    try {
        mkdirSync(resolved, { recursive: true }); // idempotent: no existence check before it
        ensuredDir = resolved;
        return resolved;
        /* v8 ignore next 7 */
    } catch (err) {
        if (!warned) {
            warned = true;
            process.stderr.write(`[pkinative-mcp] cache disabled: cannot create ${ENV_VAR}=${resolved}: ${err instanceof Error ? err.message : String(err)}\n`);
        }
        return null;
    }
}

/** Stable, deterministic JSON: sort object keys recursively. Arrays preserve order. */
function canonicalize(input: unknown): string {
    return JSON.stringify(input, (_, value): unknown => {
        if (value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Uint8Array)) {
            const obj = value as Record<string, unknown>;
            const sorted: Record<string, unknown> = {};
            for (const key of Object.keys(obj).sort()) sorted[key] = obj[key];
            return sorted;
        }
        return value;
    });
}

/**
 * True when a secret (a `password`, a `signer`, private-key material) sits anywhere in the cache
 * input, at any depth the server wraps it (`{ input, pinnedInstant }`). The
 * cache gate of src/server.ts (`isCacheable`) already refuses such a call;
 * this is the local invariant of the key: a password or a signer is never
 * hashed, so the key — a content address, not a password hash — can never be
 * derived from one. A tool whose input can BE key material (a key, a PKCS#12,
 * any PEM) is `cacheable: false`, so its input never reaches this module.
 */
function holdsSecret(value: unknown): boolean {
    // As deep as the gate of src/server.ts looks (isPathInput, hasVolatileValue): one walk, src/walk.ts.
    // Fail closed: an input deeper than the walk is never called clean.
    return exceedsWalkDepth(value) || someNode(value, carriesSecret) || someNode(value, (node) => Object.values(node).some(isKeyMaterialText));
}

/** Hex digits of a hex input (`0x`, separators and blanks dropped), or null when the text is not hex. */
function hexDigits(text: string): string | null {
    const digits = text.replace(/^0x/i, '').replace(/[\s:.-]/g, '');
    return digits.length >= 2 && digits.length % 2 === 0 && /^[0-9a-f]+$/i.test(digits) ? digits : null;
}

/**
 * True when an inline string of the input carries private-key material, by the
 * probe that guards the sandbox and the content inputs (`isSecretMaterial`: a
 * private-key PEM label, a key in an armoured body, in DER or in a base64 run),
 * or as hex. A PEM bundle that holds a key next to a certificate is refused too:
 * the tool reads the certificate, but the key would be hashed into the cache key.
 */
function isKeyMaterialText(value: unknown): boolean {
    if (typeof value !== 'string' || value.length === 0) return false;
    if (isSecretMaterial(Buffer.from(value, 'utf8'))) return true;
    const hex = hexDigits(value);
    return hex !== null && isSecretMaterial(Buffer.from(hex, 'hex'));
}

/** The content address of a call: SHA-256 of the canonical JSON of `{ tool, apiVersion, input }` — never computed over a secret. */
function computeKey(tool: string, apiVersion: string, input: unknown): string {
    const payload = canonicalize({ tool, apiVersion, input });
    return createHash('sha256').update(payload).digest('hex');
}

/** Resolve to a cached value, or `null` on miss/disabled/expired — and always `null` for an input holding a secret. */
export function getCached<V>(tool: string, apiVersion: string, input: unknown): V | null {
    const dir = getCacheDir();
    if (dir === null || holdsSecret(input)) return null;
    const key = computeKey(tool, apiVersion, input);
    const file = join(dir, `${key}.json`);
    // One open file: its age and its bytes are read through the same descriptor
    // (no existence check, no stat on the path before the read — nothing can be
    // swapped in between). A file that cannot be opened is a miss.
    let fd: number;
    try {
        fd = openSync(file, 'r');
    } catch {
        return null;
    }
    let expired = false;
    try {
        const written = fstatSync(fd).mtime;
        const ageSeconds = (Date.now() - written.getTime()) / 1000;
        if (ageSeconds > TTL_SECONDS) {
            expired = true;
            return null;
        }
        const parsed = JSON.parse(readFileSync(fd, 'utf8')) as CacheEntry<V>;
        // LRU (A3-005): the access time records the hit, the write time (TTL) is kept.
        stampAccess(fd, file, written);
        return parsed.value;
        /* v8 ignore next 3 */
    } catch {
        return null;
    } finally {
        closeSync(fd);
        if (expired) {
            try { unlinkSync(file); } catch { /* ignore */ }
        }
    }
}

/**
 * LRU (A3-005): record a hit as the entry's access time, keeping its write time (the TTL).
 * Through the descriptor of the entry that was read; where the platform refuses that on a
 * read-only handle (Windows), by path — and only while the path still holds that entry
 * (same write time), so a fresh entry renamed into place by another process keeps its own.
 */
function stampAccess(fd: number, file: string, written: Date): void {
    const now = new Date();
    try {
        futimesSync(fd, now, written);
        return;
    } catch {
        // fall through
    }
    try {
        if (statSync(file).mtimeMs === written.getTime()) utimesSync(file, now, written);
    } catch {
        // a read-only cache still serves
    }
}

/** Persist a value to the cache. Silently no-ops on disabled / IO errors, and never writes for an input holding a secret. */
export function setCached<V>(tool: string, apiVersion: string, input: unknown, value: V): void {
    const dir = getCacheDir();
    if (dir === null || holdsSecret(input)) return;
    const key = computeKey(tool, apiVersion, input);
    const file = join(dir, `${key}.json`);
    const entry: CacheEntry<V> = { tool, apiVersion, createdAt: Date.now(), value };
    const body = JSON.stringify(entry);
    // Atomic (A3-005): a temporary name, then one rename onto the entry.
    const temp = join(dir, `${key}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`);
    try {
        writeFileSync(temp, body, { encoding: 'utf8', flag: 'wx' });
        renameSync(temp, file);
        noteWrite(dir, Buffer.byteLength(body));
        /* v8 ignore next 4 -- a vanished directory or a file held open on Windows: a miss, nothing left behind. */
    } catch {
        try { unlinkSync(temp); } catch { /* not written */ }
        ensuredDir = null;
    }
}

/** Count a write; sweep when the running total passes the cap or the count asks for a re-measurement. */
function noteWrite(dir: string, bytes: number): void {
    const now = Date.now();
    if (tally === null || tally.dir !== dir || tally.writes >= RESCAN_EVERY_WRITES || now - tally.at >= RESCAN_EVERY_MS) {
        tally = { dir, bytes: enforceCapacity(dir), writes: 0, at: now };
        return;
    }
    tally.bytes += bytes;
    tally.writes += 1;
    if (tally.bytes > maxBytes) tally = { dir, bytes: enforceCapacity(dir), writes: 0, at: now };
}

/** A cache entry as the capacity count sees it: its path, its size and its last use (atime). */
interface CacheFile { readonly full: string; readonly size: number; readonly used: number }

/**
 * The entry `name` of the directory, for the capacity count: a `.json` entry is returned; a `.tmp` file older
 * than the TTL (a write that never completed) is removed; anything else, or a file gone already, is `null`.
 */
function cacheFileFor(dir: string, name: string, now: number): CacheFile | null {
    const full = join(dir, name);
    try {
        const s = statSync(full);
        if (name.endsWith('.json')) return { full, size: s.size, used: s.atimeMs };
        if (name.endsWith('.tmp') && (now - s.mtimeMs) / 1000 > TTL_SECONDS) unlinkSync(full);
        /* v8 ignore next 3 -- an entry racing another process's eviction. */
    } catch {
        // gone already
    }
    return null;
}

/** Evict least recently used entries (by atime) until the directory holds at most the cap; returns what is left. Stale temporary files go too. */
function enforceCapacity(dir: string): number {
    let total = 0;
    try {
        const now = Date.now();
        const entries = readdirSync(dir).map((name) => cacheFileFor(dir, name, now)).filter((e): e is CacheFile => e !== null);
        entries.sort((a, b) => a.used - b.used);
        total = entries.reduce((sum, e) => sum + e.size, 0);
        for (const entry of entries) {
            if (total <= maxBytes) break;
            try {
                unlinkSync(entry.full);
                total -= entry.size;
                /* v8 ignore next 3 */
            } catch {
                // ignore
            }
        }
        /* v8 ignore next 3 */
    } catch {
        // ignore
    }
    return total;
}

/** Test-only: reset the module state (warning, memoised directory, running total) and, optionally, lower the cap. */
export function _resetForTests(opts?: { readonly maxBytes?: number }): void {
    warned = false;
    ensuredDir = null;
    tally = null;
    maxBytes = opts?.maxBytes ?? CACHE_MAX_BYTES;
}
