/**
 * Backward-compatibility gate against every PUBLISHED catalogue: each
 * tests/_fixtures/tool-shape.v<version>.json, frozen at its release commit
 * with every description string stripped (v1.0.0 is the first). Within the
 * 1.x line a release may only ADD: every tool, input property, enum value and
 * bound of every published catalogue must still be accepted, no previously
 * unbounded field may gain a bound, nothing may become required, no
 * annotation may flip. The parity gate (catalogue-parity.test.ts) catches
 * drift against the current fixture; this one catches a refresh that silently
 * narrowed the public contract — against 1.0.0, and against each release
 * frozen since, so what 1.1.0 added is held as firmly as what 1.0.0 shipped.
 *
 * A frozen fixture is never regenerated; the frozen set restarts only when a
 * new MAJOR is published (docs/API_STABILITY.md §3). With no frozen fixture
 * at all the suite is skipped — never failed — so the gate stays green while
 * a first release is built.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { strip, type ToolShape } from '../scripts/lib/tool-shape.js';
import { listToolsPayload } from '../src/server.js';

type Schema = Record<string, unknown>;

interface Frozen {
    readonly version: string;
    readonly baseline: readonly ToolShape[];
}

const FIXTURES = new URL('./_fixtures/', import.meta.url);

/** `1.10.0` after `1.9.0`: the published catalogues in release order. */
function bySemver(a: string, b: string): number {
    const pa = a.split('.').map(Number);
    const pb = b.split('.').map(Number);
    for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
    return 0;
}

/** Every frozen catalogue under tests/_fixtures/, oldest first. The file list is the table: nothing here names a version. */
const FROZEN: readonly Frozen[] = readdirSync(FIXTURES)
    .map((file) => /^tool-shape\.v(\d+\.\d+\.\d+)\.json$/.exec(file))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => ({ version: m[1] as string, baseline: JSON.parse(readFileSync(new URL(m[0], FIXTURES), 'utf8')) as ToolShape[] }))
    .sort((a, b) => bySemver(a.version, b.version));

const live = new Map(listToolsPayload().tools.map((t) => [t.name, { inputSchema: strip(t.inputSchema) as Schema, outputSchema: strip(t.outputSchema) as Schema | undefined, annotations: t.annotations as Record<string, unknown> | undefined }]));

/**
 * Deliberate, reviewed deltas that are not pure additions, per published
 * catalogue they are measured against (`'1.0.0': ['tool.in.properties.x: widened to anyOf']`).
 * Each entry must be justified in docs/API_STABILITY.md §5; anything else is
 * a failure. Empty: every release so far only added.
 */
const ACCEPTED_DELTAS: Readonly<Record<string, readonly string[]>> = {};

const acceptedFor = (version: string): ReadonlySet<string> => new Set(ACCEPTED_DELTAS[version] ?? []);

const UPPER_BOUNDS = ['maxLength', 'maximum', 'maxItems', 'exclusiveMaximum', 'maxProperties'];
const LOWER_BOUNDS = ['minLength', 'minimum', 'minItems', 'exclusiveMinimum', 'minProperties'];

/** Walk the old schema and assert the new one still accepts everything it accepted. */
export function assertSuperset(oldS: Schema, newS: Schema | undefined, at: string, issues: string[]): void {
    if (newS === undefined) {
        issues.push(`${at}: removed`);
        return;
    }
    // A plain schema widened into `anyOf`: sound when one member accepts everything the old schema accepted
    // (the widening is still reported, so it must be listed in ACCEPTED_DELTAS).
    if (oldS['oneOf'] === undefined && oldS['anyOf'] === undefined && newS['type'] === undefined && Array.isArray(newS['anyOf'])) {
        const covers = (newS['anyOf'] as Schema[]).some((member) => {
            const sub: string[] = [];
            assertSuperset(oldS, member, at, sub);
            return sub.length === 0;
        });
        issues.push(covers ? `${at}: widened to anyOf` : `${at}: replaced by an anyOf with no member accepting the published schema`);
        return;
    }
    if (oldS['type'] !== undefined && JSON.stringify(oldS['type']) !== JSON.stringify(newS['type'])) {
        const oldT = ([] as unknown[]).concat(oldS['type'] as unknown[]);
        const newT = ([] as unknown[]).concat(newS['type'] as unknown[]);
        if (!oldT.every((t) => newT.includes(t))) issues.push(`${at}: type ${JSON.stringify(oldS['type'])} -> ${JSON.stringify(newS['type'])}`);
    }
    if (Array.isArray(oldS['enum'])) {
        const newEnum = Array.isArray(newS['enum']) ? (newS['enum'] as unknown[]) : null;
        if (newEnum === null) issues.push(`${at}: enum removed`);
        else for (const v of oldS['enum'] as unknown[]) if (!newEnum.some((n) => JSON.stringify(n) === JSON.stringify(v))) issues.push(`${at}: enum value ${JSON.stringify(v)} removed`);
    }
    if (oldS['const'] !== undefined && JSON.stringify(oldS['const']) !== JSON.stringify(newS['const'])) issues.push(`${at}: const changed`);
    if (oldS['default'] !== undefined && JSON.stringify(oldS['default']) !== JSON.stringify(newS['default'])) issues.push(`${at}: default ${JSON.stringify(oldS['default'])} -> ${JSON.stringify(newS['default'])}`);
    for (const k of UPPER_BOUNDS) {
        const o = oldS[k] as number | undefined;
        const n = newS[k] as number | undefined;
        if (o === undefined && n !== undefined) issues.push(`${at}: ${k} introduced (${n})`);
        else if (o !== undefined && n !== undefined && n < o) issues.push(`${at}: ${k} tightened ${o} -> ${n}`);
    }
    for (const k of LOWER_BOUNDS) {
        const o = oldS[k] as number | undefined;
        const n = newS[k] as number | undefined;
        if (o === undefined && n !== undefined) issues.push(`${at}: ${k} introduced (${n})`);
        else if (o !== undefined && n !== undefined && n > o) issues.push(`${at}: ${k} tightened ${o} -> ${n}`);
    }
    if (oldS['pattern'] !== undefined && newS['pattern'] !== oldS['pattern']) issues.push(`${at}: pattern changed`);
    if (Array.isArray(newS['required'])) {
        const oldReq = Array.isArray(oldS['required']) ? (oldS['required'] as string[]) : [];
        for (const r of newS['required'] as string[]) if (!oldReq.includes(r)) issues.push(`${at}: '${r}' became required`);
    } else if (Array.isArray(oldS['required'])) {
        issues.push(`${at}: required removed`);
    }
    if (oldS['additionalProperties'] === false && newS['additionalProperties'] !== false) issues.push(`${at}: additionalProperties loosened`);
    const oldProps = (oldS['properties'] ?? {}) as Record<string, Schema>;
    const newProps = (newS['properties'] ?? {}) as Record<string, Schema>;
    for (const [k, v] of Object.entries(oldProps)) assertSuperset(v, newProps[k], `${at}.properties.${k}`, issues);
    if (oldS['items'] !== undefined && typeof oldS['items'] === 'object') assertSuperset(oldS['items'] as Schema, newS['items'] as Schema | undefined, `${at}.items`, issues);
    for (const comb of ['oneOf', 'anyOf'] as const) {
        if (!Array.isArray(oldS[comb])) continue;
        const newList = (newS[comb] ?? newS[comb === 'oneOf' ? 'anyOf' : 'oneOf']) as Schema[] | undefined;
        if (newS[comb] === undefined && newList !== undefined) issues.push(`${at}: ${comb} -> ${comb === 'oneOf' ? 'anyOf' : 'oneOf'}`);
        if (newList === undefined) {
            issues.push(`${at}: ${comb} removed`);
            continue;
        }
        (oldS[comb] as Schema[]).forEach((member, i) => assertSuperset(member, newList[i], `${at}.${comb}[${i}]`, issues));
    }
}

/** Everything the live tool no longer accepts, returns or declares that the published one did. */
function issuesAgainst(old: ToolShape): string[] {
    const current = live.get(old.name);
    if (current === undefined) return [`${old.name}: removed`];
    const issues: string[] = [];
    assertSuperset(old.inputSchema as Schema, current.inputSchema, `${old.name}.in`, issues);
    if (old.outputSchema !== undefined) assertSuperset(old.outputSchema as Schema, current.outputSchema, `${old.name}.out`, issues);
    for (const [k, v] of Object.entries((old.annotations ?? {}) as Record<string, unknown>)) {
        if (current.annotations?.[k] !== v) issues.push(`${old.name}.annotations.${k}: ${String(v)} -> ${String(current.annotations?.[k])}`);
    }
    return issues;
}

describe.skipIf(FROZEN.length === 0)('the frozen catalogues', () => {
    it('are found under tests/_fixtures/, one per published release, each a non-empty catalogue without a repeated tool', () => {
        expect(new Set(FROZEN.map((f) => f.version)).size).toBe(FROZEN.length);
        for (const { version, baseline } of FROZEN) {
            expect(Array.isArray(baseline) && baseline.length > 0, `tool-shape.v${version}.json holds a catalogue`).toBe(true);
            expect(new Set(baseline.map((t) => t.name)).size, `tool-shape.v${version}.json names each tool once`).toBe(baseline.length);
        }
    });

    it('grow from one release to the next: a published tool is in every later frozen catalogue', () => {
        for (let i = 1; i < FROZEN.length; i++) {
            const earlier = FROZEN[i - 1] as Frozen;
            const later = FROZEN[i] as Frozen;
            const names = new Set(later.baseline.map((t) => t.name));
            expect(earlier.baseline.map((t) => t.name).filter((n) => !names.has(n)), `tools of ${earlier.version} missing from ${later.version}`).toEqual([]);
        }
    });

    it('are the only versions an accepted delta is filed under', () => {
        const versions = FROZEN.map((f) => f.version);
        expect(Object.keys(ACCEPTED_DELTAS).filter((v) => !versions.includes(v))).toEqual([]);
    });
});

for (const { version, baseline } of FROZEN) {
    describe(`tools/list is a superset of the published ${version} catalogue`, () => {
        const accepted = acceptedFor(version);

        it(`every tool of ${version} still exists`, () => {
            expect(baseline.map((t) => t.name).filter((name) => !live.has(name))).toEqual([]);
            expect(live.size).toBeGreaterThanOrEqual(baseline.length);
        });

        for (const old of baseline) {
            it(`${old.name}: every ${version} input is still accepted, nothing narrowed, the output only grew, no annotation flipped`, () => {
                expect(live.has(old.name), `${old.name} still exists`).toBe(true);
                expect(issuesAgainst(old).filter((i) => !accepted.has(i))).toEqual([]);
            });
        }

        it('no accepted delta is stale (each one still occurs)', () => {
            const seen = new Set(baseline.flatMap(issuesAgainst));
            expect([...accepted].filter((d) => !seen.has(d))).toEqual([]);
        });
    });
}

describe('the superset rule itself', () => {
    it('reports a removed enum value, a tightened bound, a new required member and a narrowed union', () => {
        const issues: string[] = [];
        assertSuperset({ type: 'object', additionalProperties: false, properties: { a: { type: 'string', enum: ['x', 'y'], maxLength: 8 }, b: { type: 'integer' } } }, { type: 'object', additionalProperties: false, required: ['b'], properties: { a: { type: 'string', enum: ['x'], maxLength: 4 }, b: { type: 'integer', minimum: 1 } } }, 't.in', issues);
        expect(issues).toEqual(["t.in: 'b' became required", 't.in.properties.a: enum value "y" removed', 't.in.properties.a: maxLength tightened 8 -> 4', 't.in.properties.b: minimum introduced (1)']);
        const union: string[] = [];
        assertSuperset({ type: 'string', pattern: '^[0-9a-f]+$' }, { anyOf: [{ type: 'string', pattern: '^[0-9]+$' }, { type: 'array' }] }, 'x', union);
        expect(union).toEqual(['x: replaced by an anyOf with no member accepting the published schema']);
        const widened: string[] = [];
        assertSuperset({ type: 'string', pattern: '^[0-9a-f]+$' }, { anyOf: [{ type: 'string', pattern: '^[0-9a-f]+$' }, { type: 'array' }] }, 'x', widened);
        expect(widened).toEqual(['x: widened to anyOf']);
    });

    it('accepts pure additions: a new optional property, a new enum value, a loosened bound', () => {
        const issues: string[] = [];
        assertSuperset({ type: 'object', additionalProperties: false, properties: { a: { type: 'string', enum: ['x'], maxLength: 4 } } }, { type: 'object', additionalProperties: false, properties: { a: { type: 'string', enum: ['x', 'y'], maxLength: 8 }, c: { type: 'boolean' } } }, 't.in', issues);
        expect(issues).toEqual([]);
    });
});
