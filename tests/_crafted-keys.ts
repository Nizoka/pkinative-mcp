/**
 * Key material hidden in shapes the content sniff must see (A-018, V-001 …
 * V-005, D-001), built in the test from the TEST-ONLY fixtures — never
 * committed, never made by OpenSSL. Every builder returns bytes; no test
 * prints them.
 */
import { encodeInteger, encodeNull, encodeObjectIdentifier, encodeOctetString, encodeSequence, parseEncryptedPrivateKeyInfo } from 'pkinative';

import { fixtureBytes, fixtureText } from './_pki-fixtures.js';

/** The DER of a PEM fixture's first block. */
export function pemFixtureDer(name: string): Uint8Array {
    const body = fixtureText(name).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    return new Uint8Array(Buffer.from(body, 'base64'));
}

/** `prefixBytes` bytes of 0x07, then the bytes. */
export function behind(prefixBytes: number, bytes: Uint8Array, fill = 0x07): Uint8Array {
    return new Uint8Array(Buffer.concat([Buffer.alloc(prefixBytes, fill), Buffer.from(bytes)]));
}

/**
 * The TEST-ONLY encrypted leaf key (`leaf.key.enc.pem`) re-wrapped in a
 * PBES2 (PBKDF2 HMAC-SHA-256, AES-256-CBC) EncryptedPrivateKeyInfo that
 * declares `iterations` — above the engine's default `maxKdfIterations`
 * (10,000,000) for V-002. The ciphertext is the fixture's; nothing decrypts it.
 */
export function encryptedKeyWithIterations(iterations: number): Uint8Array {
    const fixture = parseEncryptedPrivateKeyInfo(pemFixtureDer('leaf.key.enc.pem'));
    const salt = new Uint8Array(16).fill(0x5a);
    const iv = new Uint8Array(16).fill(0xa5);
    const pbes2 = encodeSequence([
        encodeObjectIdentifier('1.2.840.113549.1.5.13'),
        encodeSequence([
            encodeSequence([encodeObjectIdentifier('1.2.840.113549.1.5.12'), encodeSequence([encodeOctetString(salt), encodeInteger(BigInt(iterations)), encodeSequence([encodeObjectIdentifier('1.2.840.113549.2.9'), encodeNull()])])]),
            encodeSequence([encodeObjectIdentifier('2.16.840.1.101.3.4.1.42'), encodeOctetString(iv)]),
        ]),
    ]);
    return encodeSequence([pbes2, encodeOctetString(fixture.encryptedData)]);
}

/** The plain TEST-ONLY leaf key (`leaf.key.der`) inside `SEQUENCE { INTEGER 5, key }`. */
export function wrappedKey(): Uint8Array {
    return encodeSequence([encodeInteger(5n), fixtureBytes('leaf.key.der')]);
}

/** A PEM text whose single block, labelled `label`, carries the plain TEST-ONLY leaf key (V-005). */
export function mislabelledKeyPem(label = 'CERTIFICATE'): string {
    const lines = Buffer.from(fixtureBytes('leaf.key.der')).toString('base64').match(/.{1,64}/g) ?? [];
    return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/** True when `haystack` holds `needle` byte for byte (the key DER inside a served blob). */
export function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
    return Buffer.from(haystack).indexOf(Buffer.from(needle)) >= 0;
}
