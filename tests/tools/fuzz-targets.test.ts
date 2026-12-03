import { describe, expect, it } from 'vitest';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { assertOutcome, codeOf, DEFECT_CODES, DOCUMENTED_CODES, InvariantError, type Outcome, type ToolOutcome } from '../../fuzz/_contract.js';
import { assertNoKeyMaterial, SEED_FIXTURES, seeds, TARGETS, type Target, writeSeeds } from '../../fuzz/_seeds.js';
import { run as convertPem } from '../../fuzz/convert_pem.js';
import { run as decodeAsn1 } from '../../fuzz/decode_asn1.js';
import { run as inspectCertificate } from '../../fuzz/inspect_certificate.js';
import { run as inspectCms } from '../../fuzz/inspect_cms.js';
import { run as inspectCrl } from '../../fuzz/inspect_crl.js';
import { run as inspectCsr } from '../../fuzz/inspect_csr.js';
import { run as inspectAttributeCertificate } from '../../fuzz/inspect_attribute_certificate.js';
import { run as inspectOcspRequest } from '../../fuzz/inspect_ocsp_request.js';
import { run as inspectOcspResponse } from '../../fuzz/inspect_ocsp_response.js';
import { run as inspectTimestampRequest } from '../../fuzz/inspect_timestamp_request.js';
import { run as inspectTimestamp } from '../../fuzz/inspect_timestamp.js';
import { toolNames } from '../../src/server.js';
import { mutate, rng } from '../_fuzz.js';
import { FIXTURE_FILES } from '../_pki-fixtures.js';

// ── The coverage-guided targets, held on every test run ───────────────
//
// ClusterFuzzLite runs fuzz/*.ts, bundled, for minutes a pull request and
// half an hour a week (.github/workflows/fuzz.yml), and is not a required
// check. What this file adds is the link to the blocking half: the same
// targets run here against src/, over their seeds and seeded mutations of
// them, so a target that stopped loading, that stopped reaching its tool, or
// that started swallowing the failures it exists to surface, goes red in
// seconds instead of fuzzing nothing for a week. Seeded (tests/_fuzz.ts): a
// failure reproduces from its case number. tests/pki-fuzz.test.ts is the
// wider seeded suite (every tool, hostile values on every property); this one
// is only about the eight files a fuzzing engine runs.

const ROOT = process.cwd();
const RUNNERS: Readonly<Record<Target, (data: Uint8Array) => Promise<Outcome[]>>> = {
    convert_pem: convertPem,
    decode_asn1: decodeAsn1,
    inspect_certificate: inspectCertificate,
    inspect_cms: inspectCms,
    inspect_crl: inspectCrl,
    inspect_csr: inspectCsr,
    inspect_attribute_certificate: inspectAttributeCertificate,
    inspect_ocsp_request: inspectOcspRequest,
    inspect_ocsp_response: inspectOcspResponse,
    inspect_timestamp_request: inspectTimestampRequest,
    inspect_timestamp: inspectTimestamp,
};
const MUTATIONS_PER_TARGET = 120;
const RANDOM_INPUTS_PER_TARGET = 40;

describe('the fuzz targets', () => {
    it('are exactly the targets build.sh compiles and the seeds name, each one a tool of the catalogue', () => {
        const files = readdirSync(join(ROOT, 'fuzz')).filter((f) => f.endsWith('.ts') && !f.startsWith('_')).map((f) => f.slice(0, -3)).sort();
        expect(files).toEqual([...TARGETS]);
        expect(Object.keys(RUNNERS).sort()).toEqual([...TARGETS]);
        expect(Object.keys(SEED_FIXTURES).sort()).toEqual([...TARGETS]);
        const tools = toolNames();
        for (const target of TARGETS) expect(tools, target).toContain(target);
        const build = readFileSync(join(ROOT, '.clusterfuzzlite', 'build.sh'), 'utf8').replace(/\r\n/g, '\n');
        expect(/^TARGETS="([a-z0-9_ ]+)"$/m.exec(build)?.[1]?.split(' ')).toEqual([...TARGETS]);
        // Asynchronous targets: the tool handlers return promises, so no `--sync`.
        expect(build).toContain('compile_javascript_fuzzer pkinative-mcp "dist/fuzz/${target}.js"\n');
        expect(build).not.toMatch(/compile_javascript_fuzzer[^\n]*--sync/);
    });

    it('seeds only public fixtures that exist, never a key-bearing one', () => {
        for (const target of TARGETS) {
            expect(SEED_FIXTURES[target].length, target).toBeGreaterThan(0);
            for (const name of SEED_FIXTURES[target]) {
                expect(FIXTURE_FILES, `${target}: ${name}`).toContain(name);
                expect(() => assertNoKeyMaterial(name)).not.toThrow();
            }
        }
        for (const name of ['leaf.key.pem', 'leaf.key.der', 'rsa.key.enc.pem', 'leaf.p12', 'x.pfx', 'x.p8']) expect(() => assertNoKeyMaterial(name), name).toThrow(/key-bearing/);
    });

    it('writes one file per seed, per target, the way build.sh zips them', () => {
        const dir = mkdtempSync(join(tmpdir(), 'pkinative-mcp-fuzz-seeds-'));
        try {
            const expected = TARGETS.reduce((n, t) => n + SEED_FIXTURES[t].length, 0);
            expect(writeSeeds(dir)).toBe(expected);
            expect(readdirSync(dir).sort()).toEqual([...TARGETS]);
            for (const target of TARGETS) {
                expect(readdirSync(join(dir, target)).sort()).toEqual(SEED_FIXTURES[target].map((_, n) => String(n)));
                expect(new Uint8Array(readFileSync(join(dir, target, '0')))).toEqual(seeds(target)[0]);
            }
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    });

    it.each(TARGETS)('%s reaches its tool: the canonical seed is read, and no variant is refused at the schema', async (target) => {
        const outcomes = await RUNNERS[target](seeds(target)[0] as Uint8Array);
        expect(outcomes.length).toBeGreaterThanOrEqual(2);
        // The default arguments read the object the tool was written for…
        expect(outcomes[0]).toEqual({ ok: true, code: null });
        // …and every other variant names real arguments: a typo would be VALIDATION_ERROR on every input, and fuzz nothing.
        for (const [n, outcome] of outcomes.entries()) expect(outcome.code, `variant ${String(n)}`).not.toBe('VALIDATION_ERROR');
    });

    it.each(TARGETS)('%s holds the contract over its seeds, seeded mutations of them and random bytes', async (target) => {
        const runTarget = RUNNERS[target];
        const corpus = seeds(target);
        const r = rng(0x5eed + TARGETS.indexOf(target));
        let refused = 0;
        for (const seed of corpus) await runTarget(seed);
        for (let i = 0; i < MUTATIONS_PER_TARGET; i++) {
            const outcomes = await runTarget(mutate(corpus[i % corpus.length] as Uint8Array, r));
            if (outcomes.some((o) => !o.ok)) refused++;
        }
        for (let i = 0; i < RANDOM_INPUTS_PER_TARGET; i++) await runTarget(Uint8Array.from({ length: r.int(0, 64) }, () => r.int(0, 255)));
        await runTarget(new Uint8Array(0));
        // The mutations do reach the refusal paths: a target that accepted everything would prove nothing.
        expect(refused, `${target}: mutations refused`).toBeGreaterThan(0);
    });
});

describe('the contract of fuzz/_contract.ts', () => {
    const text = (t: string): ToolOutcome['content'] => [{ type: 'text', text: t }];
    const failed = (code: string): ToolOutcome => ({ isError: true, content: text(`x failed [${code}]: reason`), _meta: { error: { code, message: 'reason' } } });

    it('treats a success and a documented refusal as results', () => {
        expect(assertOutcome('x', { content: text('ok'), structuredContent: { a: 1 } })).toEqual({ ok: true, code: null });
        expect(assertOutcome('x', failed('VALIDATION_ERROR'))).toEqual({ ok: false, code: 'VALIDATION_ERROR' });
        expect(assertOutcome('x', failed('PKI_ASN1_TRUNCATED'))).toEqual({ ok: false, code: 'PKI_ASN1_TRUNCATED' });
        // The code is read from the text when `_meta` carries none.
        expect(codeOf({ isError: true, content: text('x failed [NOT_FOUND]: reason') })).toBe('NOT_FOUND');
    });

    it('reports everything else: a defect code, an unknown code, an uncoded failure, a result that cannot travel', () => {
        expect([...DEFECT_CODES].sort()).toEqual(['ENGINE_ERROR', 'PKI_INTERNAL']);
        for (const code of DEFECT_CODES) {
            // Both are documented codes — which is why the vocabulary check alone would let them through.
            expect(DOCUMENTED_CODES.has(code), code).toBe(true);
            expect(() => assertOutcome('x', failed(code)), code).toThrow(InvariantError);
        }
        expect(() => assertOutcome('x', failed('PKI_NOT_A_CODE'))).toThrow(/not in the documented vocabulary/);
        expect(() => assertOutcome('x', { isError: true, content: text('Unknown tool: x') })).toThrow(/failed without a code/);
        expect(() => assertOutcome('x', { content: [] })).toThrow(/no content/);
        expect(() => assertOutcome('x', { content: text('ok') })).toThrow(/structuredContent/);
        expect(() => assertOutcome('x', { content: text('ok'), structuredContent: { n: 1n } })).toThrow(TypeError);
        expect(() => assertOutcome('x', failed('ENGINE_ERROR'))).toThrow(/pkinative-mcp fuzz: x answered an input with the defect code ENGINE_ERROR/);
    });
});
