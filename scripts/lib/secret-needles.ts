/**
 * pkinative-mcp — the secret-needle table, recomputed from the fixtures
 * ===================================================================
 * `tests/_secrets.ts` derives, at load time, every string a fixture private
 * key can leak as: the raw PEM body, its DER as hex and base64, the private
 * scalars in every encoding (the JWK members, their hex and base64), the
 * body of each encrypted key and the password. This module is THE
 * derivation: `tests/_secrets.ts` adds the password to it, the gate's
 * `dist-probe` too, and the documentation verifier (`no-secret-material` of
 * scripts/verify-docs.ts) uses it as is — scripts never import `src/` or the
 * test helpers, and verify:docs runs before any build.
 *
 * Bytes embedded inside a larger base64 blob encode differently with their
 * offset modulo 3: every secret byte string is also a needle at the three
 * alignments it can take ({@link alignedBase64}).
 *
 * The password is deliberately NOT a needle here: `test-only-password` is
 * public TEST-ONLY material that the documents are allowed — and expected —
 * to quote (tests/fixtures/PROVENANCE.md). Everything else in the table is a
 * key byte in some encoding, and a document, example, release note or draft
 * that carries one has leaked a key.
 */

import { createPrivateKey } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The plain PKCS#8 keys of the fixture set (tests/_secrets.ts KEY_FIXTURES). */
export const KEY_FIXTURES: readonly string[] = ['leaf.key.pem', 'rsa.key.pem', 'ed25519.key.pem'];
/** The DER key and the two encrypted keys (tests/_secrets.ts build()). */
export const DER_KEY_FIXTURE = 'leaf.key.der';
export const ENCRYPTED_KEY_FIXTURES: readonly string[] = ['leaf.key.enc.pem', 'rsa.key.enc.pem'];
/** The ML-DSA key of 1.1.0, plain and encrypted: node:crypto on Node 22 cannot open it, so its needles are read from the bytes. */
export const ML_DSA_KEY_FIXTURE = 'mldsa44.key.pem';
export const ML_DSA_ENCRYPTED_KEY_FIXTURE = 'mldsa44.key.enc.pem';

/** Shortest needle kept (tests/_secrets.ts keeps `n.length >= 8`). */
export const MIN_NEEDLE_LENGTH = 8;

/**
 * The base64 of `bytes` as it reads inside a larger blob, at each of the three
 * alignments: from the first byte that falls on a 3-byte boundary, every whole
 * group the secret alone decides (the partial groups at either end depend on
 * the neighbours). Each rendering, and its first 48 characters (one wrapped line).
 */
export function alignedBase64(bytes: Uint8Array): string[] {
    const out: string[] = [];
    for (const skip of [0, 1, 2]) {
        const tail = Buffer.from(bytes).subarray(skip);
        const whole = Math.floor(tail.length / 3) * 3;
        if (whole < 12) continue;
        const rendering = tail.subarray(0, whole).toString('base64');
        out.push(rendering, rendering.slice(0, 48));
    }
    return out;
}

export function pemBody(text: string): string {
    return text.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
}

/** The private scalars of a PEM key in base64url (the JWK members), hex and base64. */
export function scalarNeedles(pem: string): string[] {
    const jwk = createPrivateKey(pem).export({ format: 'jwk' }) as Record<string, string | undefined>;
    const out: string[] = [];
    for (const member of ['d', 'p', 'q', 'dp', 'dq', 'qi']) {
        const value = jwk[member];
        if (value === undefined || value.length < 16) continue;
        const raw = Buffer.from(value, 'base64url');
        out.push(value, raw.toString('hex'), raw.toString('base64'), ...alignedBase64(raw));
    }
    return out;
}

/**
 * The needle table of a fixture directory, computed exactly as
 * tests/_secrets.ts does (minus the password). Returns `[]` when the
 * directory or one of the key fixtures is absent, so a caller can skip
 * rather than fail.
 */
export function buildSecretNeedles(fixturesDir: string): readonly string[] {
    const needed = [...KEY_FIXTURES, DER_KEY_FIXTURE, ...ENCRYPTED_KEY_FIXTURES];
    if (!existsSync(fixturesDir) || needed.some((n) => !existsSync(join(fixturesDir, n)))) return [];
    const needles = new Set<string>();
    for (const name of KEY_FIXTURES) {
        const pem = readFileSync(join(fixturesDir, name), 'utf8');
        const body = pemBody(pem);
        needles.add(body);
        // A key split across lines: the first 48 characters of the body are
        // enough to recognise it in any wrapped rendering.
        needles.add(body.slice(0, 48));
        const der = Buffer.from(body, 'base64');
        needles.add(der.toString('hex'));
        needles.add(der.toString('hex').slice(0, 64));
        for (const n of alignedBase64(der)) needles.add(n);
        for (const n of scalarNeedles(pem)) needles.add(n);
    }
    const derKey = readFileSync(join(fixturesDir, DER_KEY_FIXTURE));
    needles.add(derKey.toString('hex'));
    needles.add(derKey.toString('base64'));
    for (const n of alignedBase64(derKey)) needles.add(n);
    const [leafEnc, rsaEnc] = ENCRYPTED_KEY_FIXTURES as [string, string];
    const enc = pemBody(readFileSync(join(fixturesDir, leafEnc), 'utf8'));
    needles.add(enc);
    needles.add(enc.slice(0, 48));
    needles.add(pemBody(readFileSync(join(fixturesDir, rsaEnc), 'utf8')).slice(0, 48));
    // The ML-DSA key: the bodies and the 32-octet seed read straight from the PKCS#8 (OCTET STRING 04 20), as tests/_secrets.ts does.
    if (existsSync(join(fixturesDir, ML_DSA_KEY_FIXTURE)) && existsSync(join(fixturesDir, ML_DSA_ENCRYPTED_KEY_FIXTURE))) {
        const mlDsaBody = pemBody(readFileSync(join(fixturesDir, ML_DSA_KEY_FIXTURE), 'utf8'));
        const mlDsaDer = Buffer.from(mlDsaBody, 'base64');
        needles.add(mlDsaBody);
        needles.add(mlDsaBody.slice(0, 48));
        needles.add(mlDsaDer.toString('hex'));
        needles.add(mlDsaDer.toString('hex').slice(0, 64));
        for (const n of alignedBase64(mlDsaDer)) needles.add(n);
        const seedAt = mlDsaDer.indexOf(Buffer.from([0x04, 0x20]));
        if (seedAt !== -1) {
            const seed = mlDsaDer.subarray(seedAt + 2, seedAt + 34);
            needles.add(seed.toString('hex'));
            needles.add(seed.toString('base64'));
            needles.add(seed.toString('base64url'));
            for (const n of alignedBase64(seed)) needles.add(n);
        }
        // The expanded ML-DSA-44 private key (FIPS 204, 2560 octets: OCTET STRING 04 82 0a 00), held beside
        // the seed. Its first 32 octets (rho) are PUBLIC — they open the public key in every certificate —
        // so its needles start at K, the first secret member.
        const expandedAt = mlDsaDer.indexOf(Buffer.from([0x04, 0x82, 0x0a, 0x00]));
        if (expandedAt !== -1) {
            const secretPart = mlDsaDer.subarray(expandedAt + 4 + 32, expandedAt + 4 + 2560);
            needles.add(secretPart.toString('hex'));
            needles.add(secretPart.toString('hex').slice(0, 64));
            for (const n of alignedBase64(secretPart)) needles.add(n);
        }
        needles.add(pemBody(readFileSync(join(fixturesDir, ML_DSA_ENCRYPTED_KEY_FIXTURE), 'utf8')).slice(0, 48));
    }
    return [...needles].filter((n) => n.length >= MIN_NEEDLE_LENGTH);
}

export interface SecretFinding {
    /** Character offset of the match in the text. */
    readonly index: number;
    readonly reason: string;
}

/** `-----BEGIN (EC |RSA |ENCRYPTED )?PRIVATE KEY-----` followed by a base64 body of 40+ characters (whitespace ignored). */
export const PRIVATE_KEY_BLOCK = /-----BEGIN (?:EC |RSA |ENCRYPTED )?PRIVATE KEY-----\s*((?:[A-Za-z0-9+/=]+\s*)+)/g;

/** Paths of the development host that a published document must never carry. */
export const DEV_HOST_PATHS: readonly RegExp[] = [/\bD:\\/g, /\/d\/Github\//g, /\bC:\\Users\\/g];

/**
 * Every secret-material finding in a text: a needle of the table (hex
 * needles match case-insensitively), a private-key PEM block with a real
 * body, or a development-host absolute path.
 */
export function findSecretMaterial(text: string, needles: readonly string[]): SecretFinding[] {
    const out: SecretFinding[] = [];
    const lower = text.toLowerCase();
    for (const n of needles) {
        let at = text.indexOf(n);
        if (at === -1 && /^[0-9a-f]+$/.test(n)) at = lower.indexOf(n);
        if (at !== -1) out.push({ index: at, reason: `carries a fixture private-key needle (${n.slice(0, 12)}…, ${n.length} chars)` });
    }
    PRIVATE_KEY_BLOCK.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PRIVATE_KEY_BLOCK.exec(text)) !== null) {
        const body = (m[1] as string).replace(/\s+/g, '');
        if (body.length >= 40) out.push({ index: m.index, reason: 'carries a PRIVATE KEY PEM block with a base64 body — documents illustrate keys with an ellipsis, never with bytes' });
    }
    for (const re of DEV_HOST_PATHS) {
        re.lastIndex = 0;
        const hit = re.exec(text);
        if (hit !== null) out.push({ index: hit.index, reason: `carries a development-host absolute path (${hit[0]}…) — documents quote relative paths only` });
    }
    return out.sort((a, b) => a.index - b.index);
}
