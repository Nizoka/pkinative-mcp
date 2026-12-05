/**
 * pkinative-mcp — seed corpora of the fuzz targets
 * ================================================
 * A coverage-guided fuzzer started from random bytes spends its first hours
 * rediscovering the tag-length header of a SEQUENCE. Started from a structure
 * that parses, it is inside the grammar on the first mutation. The seeds are
 * the public fixtures of tests/fixtures/pki (pinned by
 * tests/fixtures/SHA256SUMS): certificates, attribute certificates, a
 * request, CRLs, OCSP requests and responses, CMS SignedData, RFC 3161
 * requests, responses and tokens, PEM texts.
 *
 * No key-bearing fixture is ever a seed: the targets are readers of public
 * objects, and a corpus is uploaded to a cache (`assertNoKeyMaterial`).
 *
 * Two readers: .clusterfuzzlite/build.sh writes the seeds as files
 * (`npx tsx fuzz/_seeds.ts <dir>` → `<dir>/<target>/<n>`) and zips them as
 * `<target>_seed_corpus.zip`; tests/tools/fuzz-targets.test.ts runs every
 * target over every seed, and over seeded mutations of them, on every test
 * run. The first seed of a target is its canonical one: the object the tool
 * was written to read, which the test requires the tool to accept.
 *
 * @module fuzz/_seeds
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

/** The targets of fuzz/, the names .clusterfuzzlite/build.sh compiles: one per read tool, by tool name. */
export const TARGETS = [
    'convert_pem', 'decode_asn1', 'inspect_attribute_certificate', 'inspect_certificate', 'inspect_cms',
    'inspect_crl', 'inspect_csr', 'inspect_ocsp_request', 'inspect_ocsp_response', 'inspect_timestamp',
    'inspect_timestamp_request',
] as const;
export type Target = (typeof TARGETS)[number];

/** The fixtures each target starts from, the canonical one first. */
export const SEED_FIXTURES: Readonly<Record<Target, readonly string[]>> = {
    convert_pem: ['leaf.crt.pem', 'inter.crl.pem', 'leaf.csr.pem', 'leaf.pub.pem', 'root.crt.pem'],
    decode_asn1: ['leaf.crt.der', 'leaf.csr.der', 'inter.crl.der', 'leaf.ocsp.der', 'attached.p7s', 'content.tsr'],
    inspect_attribute_certificate: ['acert.der', 'acert-profile.der'],
    inspect_certificate: ['leaf.crt.der', 'inter.crt.der', 'root.crt.der', 'ed25519.crt.der', 'rsa.crt.der'],
    inspect_cms: ['attached.p7s', 'detached.p7s'],
    inspect_crl: ['inter.crl.der', 'ed25519.crl.der', 'ed25519-delta.crl.der'],
    inspect_csr: ['leaf.csr.der'],
    inspect_ocsp_request: ['leaf.ocsp-req.der', 'leaf.ocsp-req-signed.der'],
    inspect_ocsp_response: ['leaf.ocsp.der', 'revoked.ocsp.der'],
    inspect_timestamp: ['content.tsr', 'content.tst'],
    inspect_timestamp_request: ['content.tsq'],
};

const ROOT = resolve(import.meta.dirname, '..');

/** Fixture names that hold, or may hold, a private key: never a seed. */
const KEY_BEARING = /(?:\.key\.|\.p12$|\.pfx$|\.p8$)/;

/**
 * Refuse a key-bearing fixture name.
 *
 * @throws Error naming the fixture.
 */
export function assertNoKeyMaterial(name: string): void {
    if (KEY_BEARING.test(name)) throw new Error(`fuzz seeds: ${name} is key-bearing and can never be a seed`);
}

/** The seeds of one target, in the order of SEED_FIXTURES. */
export function seeds(target: Target): Uint8Array[] {
    return SEED_FIXTURES[target].map((name) => {
        assertNoKeyMaterial(name);
        return new Uint8Array(readFileSync(join(ROOT, 'tests', 'fixtures', 'pki', name)));
    });
}

/** Write every target's seeds under `dir/<target>/<n>`; returns the number of files written. */
export function writeSeeds(dir: string): number {
    let written = 0;
    for (const target of TARGETS) {
        const out = join(dir, target);
        mkdirSync(out, { recursive: true });
        for (const [n, seed] of seeds(target).entries()) {
            writeFileSync(join(out, String(n)), seed);
            written++;
        }
    }
    return written;
}

if (import.meta.filename === resolve(process.argv[1] ?? '')) {
    const dir = process.argv[2];
    if (dir === undefined || dir === '') {
        process.stderr.write('usage: npx tsx fuzz/_seeds.ts <dir>\n');
        process.exit(2);
    }
    process.stdout.write(`fuzz seeds: ${String(writeSeeds(dir))} files for ${String(TARGETS.length)} targets under ${dir}\n`);
}
