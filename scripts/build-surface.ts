#!/usr/bin/env tsx
/**
 * pkinative-mcp — the release surface, `docs/assets/surface.json`
 * ================================================================
 *   npx tsx scripts/build-surface.ts            # print the surface
 *   npx tsx scripts/build-surface.ts --write    # refresh docs/assets/surface.json
 *   npx tsx scripts/build-surface.ts --check    # exit 1 when the committed file is stale
 *   npx tsx scripts/build-surface.ts --write --date 2026-12-05 --previous 1.0.0
 *
 * The file states what a release exposes — tools in `tools/list` order with
 * their group, annotation class and inputs, prompts, resource templates,
 * operator variables, error codes, transports, protocol revisions, examples —
 * as lists, plus the delta against the previous release, in the satellite
 * surface contract of the engine repository (`computeSurface()` of
 * scripts/lib/mcp-surface.ts). pkinative.dev reads it instead of deriving the
 * surface from source text.
 *
 * It needs no build: every list comes from the files the server is built
 * from, and each tool's inputs from the committed tests/_fixtures/tool-shape.json.
 * So the order after a catalogue change is `npm run build`,
 * `npx tsx scripts/tool-shape.ts --write`, then this script with `--write`;
 * `verify:docs` (rule `surface-sync`) says when the file is stale.
 *
 * The release-time facts are inputs, not derived: `--date` is the day the tag
 * is made (`releasedOn`), `--previous` the release the delta is taken
 * against. `scripts/release-prepare.ts` passes both. Without them, the
 * committed file's values are kept while the version has not moved; otherwise
 * the previous release is the highest frozen `tool-shape.v<version>.json`
 * below the current version, and the day is today (UTC).
 *
 * The delta is computed against `git show v<previous>:docs/assets/surface.json`;
 * when that release committed no surface (1.0.0), against its frozen
 * tests/_fixtures/tool-shape.v<previous>.json, which states tools and inputs
 * only — the file then says so under `unverified`.
 *
 * Exit codes: 0 ok · 1 --check found a difference · 2 bad usage.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    SURFACE_REL,
    computeSurface,
    frozenPreviousSurface,
    previousFrozenVersion,
    serialiseSurface,
    surfaceSyncFindings,
    type PreviousSurface,
} from './lib/mcp-surface.js';

export const USAGE = 'Usage: npx tsx scripts/build-surface.ts [--write | --check] [--date YYYY-MM-DD] [--previous X.Y.Z]';

export interface SurfaceOptions {
    /** `releasedOn`: the day the tag is made. */
    readonly date?: string;
    /** The previous release, `1.0.0` (a leading `v` is accepted). */
    readonly previous?: string;
}

export interface Arguments extends SurfaceOptions {
    readonly mode: 'print' | 'write' | 'check';
}

const SEMVER = /^\d+\.\d+\.\d+$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

/** The arguments, or a usage error message. */
export function parseArgs(argv: readonly string[]): Arguments | string {
    let mode: Arguments['mode'] = 'print';
    let date: string | undefined;
    let previous: string | undefined;
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i] as string;
        const value = (): string | undefined => (i + 1 < argv.length ? argv[++i] : undefined);
        if (arg === '--write' || arg === '--check') {
            if (mode !== 'print') return USAGE;
            mode = arg === '--write' ? 'write' : 'check';
        } else if (arg === '--date') date = value() ?? '';
        else if (arg === '--previous') previous = value() ?? '';
        else if (arg.startsWith('--date=')) date = arg.slice('--date='.length);
        else if (arg.startsWith('--previous=')) previous = arg.slice('--previous='.length);
        else return `unknown argument "${arg}"\n${USAGE}`;
    }
    if (date !== undefined && (!ISO_DATE.test(date) || Number.isNaN(Date.parse(date)))) return `--date "${date}" is not an ISO date (YYYY-MM-DD)`;
    if (previous !== undefined) {
        previous = previous.replace(/^v/, '');
        if (!SEMVER.test(previous)) return `--previous "${previous}" is not a version of the form X.Y.Z`;
    }
    if (mode === 'check' && (date !== undefined || previous !== undefined)) return `--check compares the committed file as it is: it takes no --date and no --previous\n${USAGE}`;
    return { mode, ...(date === undefined ? {} : { date }), ...(previous === undefined ? {} : { previous }) };
}

/** The surface a tag committed, or null when the tag, its file or git itself is missing. */
export function surfaceAt(tag: string, root: string): PreviousSurface | null {
    const r = spawnSync('git', ['show', `${tag}:${SURFACE_REL}`], { cwd: root, encoding: 'utf8', windowsHide: true, maxBuffer: 64 * 1024 * 1024 });
    if (r.status !== 0 || typeof r.stdout !== 'string') return null;
    try {
        const parsed = JSON.parse(r.stdout) as { lists?: unknown };
        return parsed.lists !== null && typeof parsed.lists === 'object' ? (parsed as PreviousSurface) : null;
    } catch {
        return null;
    }
}

/** The text of `file`, or null when it is absent — the read decides, never an existence check before it. */
function readIfPresent(file: string): string | null {
    try {
        return readFileSync(file, 'utf8');
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
        throw err;
    }
}

/** The text of `docs/assets/surface.json` for the tree at `root`, with the release-time facts resolved. */
export function buildSurface(options: SurfaceOptions = {}, root = resolve(import.meta.dirname, '..'), today: string = new Date().toISOString().slice(0, 10)): string {
    const version = (JSON.parse(readIfPresent(join(root, 'package.json')) ?? '{}') as { version?: unknown }).version;
    let committed: { version?: unknown; releasedOn?: unknown; previous?: unknown } = {};
    try {
        committed = JSON.parse(readIfPresent(join(root, SURFACE_REL)) ?? '{}') as typeof committed;
    } catch {
        committed = {}; // an unreadable file is rewritten, not trusted
    }
    // The committed facts describe one release: they are kept until the version moves.
    const kept = typeof version === 'string' && committed.version === version ? committed : {};
    const previous = options.previous ?? (typeof kept.previous === 'string' ? kept.previous : null) ?? (typeof version === 'string' ? previousFrozenVersion(root, version) : null);
    const previousSurface = previous === null ? null : surfaceAt(`v${previous}`, root) ?? frozenPreviousSurface(root, previous);
    const releasedOn = options.date ?? (typeof kept.releasedOn === 'string' ? kept.releasedOn : null) ?? today;
    return serialiseSurface(computeSurface(root, { releasedOn, previous, previousSurface }));
}

export function writeSurface(options: SurfaceOptions = {}, root = resolve(import.meta.dirname, '..')): void {
    const target = join(root, SURFACE_REL);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, buildSurface(options, root));
}

export function main(argv: readonly string[], root = resolve(import.meta.dirname, '..')): number {
    const args = parseArgs(argv);
    if (typeof args === 'string') {
        process.stderr.write(`${args}\n`);
        return 2;
    }
    if (args.mode === 'check') {
        const findings = surfaceSyncFindings(root);
        if (findings.length > 0) {
            for (const f of findings) process.stderr.write(`${SURFACE_REL} ${f}\n`);
            return 1;
        }
        const surface = JSON.parse(readFileSync(join(root, SURFACE_REL), 'utf8')) as { version: string; counts: Record<string, number> };
        process.stdout.write(`${SURFACE_REL} is current (pkinative-mcp ${surface.version}: ${surface.counts['tools'] ?? 0} tools, ${surface.counts['prompts'] ?? 0} prompts, ${surface.counts['errorCodes'] ?? 0} error codes)\n`);
        return 0;
    }
    if (args.mode === 'write') {
        writeSurface(args, root);
        process.stdout.write(`wrote ${SURFACE_REL}\n`);
        return 0;
    }
    process.stdout.write(buildSurface(args, root));
    return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
    process.exitCode = main(process.argv.slice(2));
}
