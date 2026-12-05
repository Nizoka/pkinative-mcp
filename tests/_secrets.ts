/**
 * The needle table of the secret-leak tests.
 *
 * Every value is computed from the fixtures at load time, never written as a
 * literal, by the ONE derivation the gate's `dist-probe` and the
 * documentation verifier also use (scripts/lib/secret-needles.ts): the raw PEM
 * body of each private key, its DER as hex and base64, the private scalars in
 * hex / base64 / base64url (the JWK members), the bodies of the encrypted keys,
 * the ML-DSA seed and expanded key — each byte string at the three base64
 * alignments it can take inside a larger blob — plus the password. A needle
 * found anywhere in a result, on stderr, in a cache file or in a transcript is
 * a leak.
 */
import { alignedBase64, buildSecretNeedles } from '../scripts/lib/secret-needles.js';
import { FIXTURES, PASSWORD } from './_pki-fixtures.js';

export { alignedBase64 };

function build(): readonly string[] {
    const keyNeedles = buildSecretNeedles(FIXTURES);
    // An empty table would make every leak assertion pass: a missing fixture is a broken suite, not a clean one.
    if (keyNeedles.length === 0) throw new Error(`tests/_secrets.ts: no key fixture under ${FIXTURES}`);
    return [...new Set<string>([PASSWORD, ...keyNeedles])];
}

/** Every secret-bearing string the fixtures can leak. */
export const SECRET_NEEDLES: readonly string[] = build();

/** The first needle found in `text`, or null. Case-insensitive for hex. */
export function findNeedle(text: string): string | null {
    const lower = text.toLowerCase();
    for (const n of SECRET_NEEDLES) {
        if (text.includes(n)) return n;
        if (/^[0-9a-f]+$/.test(n) && lower.includes(n)) return n;
    }
    return null;
}
