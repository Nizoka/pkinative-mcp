#!/usr/bin/env tsx
/**
 * pkinative-mcp — compat-previous: the previous release's own test suite, run
 * against the current sources (ported from pkinative-cli's and pkinative's
 * scripts/run-compat.ts)
 * ===================================================================
 * The 1.x promise of the consumer contract (docs/AGENT_CONTRACT.md,
 * docs/API_STABILITY.md: tool names, additive schemas, the wrapper and
 * `PKI_*` codes, byte-identical default artefacts) is held in two halves.
 * The frozen catalogue (`tests/_fixtures/tool-shape.v1.0.0.json`), the schema
 * lock-step and the sample baseline hold what the surface *is*; THIS script
 * holds what the release *did*: it runs the test suite of the previous tag,
 * exactly as it was tagged, against today's `src/` and today's build. A test
 * of 1.0.0 that fails on 1.1.0 is a breaking change until
 * `tests/compat/allow-<version>.json` names it with its reason.
 *
 * What it does:
 *   1. `git archive <tag> tests vitest.config.ts` into
 *      `test-output/.compat/<version>/` (git-ignored, a dot-directory, and
 *      removed again when the run ends unless `--keep`): the archived suite
 *      comes with its own fixtures, its own catalogue fixture and its own
 *      sample baseline;
 *   2. copies the current `src/`, `scripts/`, `docs/` and `examples/` and the
 *      single files they reach for next to it, so the archived tests'
 *      relative imports (`../src/…`, `../scripts/…`) resolve to the sources
 *      under test; `dist/` goes with them when it exists, so the archived
 *      suites that drive the BUILT server (tests/cli-stdio.test.ts) run the
 *      current build instead of failing for want of one;
 *   3. runs vitest in that directory with the archived configuration,
 *      excluding the files the allow-list names, and the single tests it
 *      names by their full name (the `describe` chain and the title,
 *      space-joined, as vitest's `-t` matches them): a tool's suite keeps
 *      every other assertion when one changed on purpose.
 *
 * Exit code: vitest's (0 green, 1 red); 2 on a usage or git failure — among
 * them a tag that is not in this clone, named with the command that fetches
 * it, so that a skip is never mistaken for a pass.
 *
 * Usage:
 *   npx tsx scripts/run-compat.ts                 # tag from tests/compat/allow-*.json
 *   npx tsx scripts/run-compat.ts --tag v1.0.0
 *   npx tsx scripts/run-compat.ts --list          # print the exclusions and exit
 *   npx tsx scripts/run-compat.ts --print-tag     # print the tag the allow-list names (CI fetches it)
 *   npx tsx scripts/run-compat.ts --keep          # leave test-output/.compat/<version> behind
 *   npx tsx scripts/run-compat.ts --keep --json   # also write vitest's JSON report to <dir>/compat-report.json
 */

import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');

/** What `git archive` takes from the previous tag: its suite and its configuration — never its sources. */
export const ARCHIVED_PATHS: readonly string[] = ['tests', 'vitest.config.ts'];
/** The current trees the archived suite imports or reads, besides its own files. */
export const CURRENT_TREES: readonly string[] = ['src', 'scripts', 'docs', 'examples'];
/** Copied when present: the build the archived built-server suites drive (ci.yml builds it first). */
export const OPTIONAL_TREES: readonly string[] = ['dist'];
/**
 * Single files the suite or the copied trees reach for: `scripts/` and the
 * suites read the package manifest, the registry manifest, the TypeScript
 * projects and the documents whose figures they hold.
 */
export const CURRENT_FILES: readonly string[] = [
    'package.json', 'server.json', 'tsconfig.json', 'tsconfig.build.json', 'tsconfig.scripts.json',
    'README.md', 'AGENTS.md', 'CLAUDE.md', 'CHANGELOG.md', 'SECURITY.md', 'CONTRIBUTING.md', 'llms.txt',
];

export interface CompatExclusion {
    /** A vitest `--exclude` glob, relative to the archived tree (e.g. `tests/tools/**`). */
    readonly pattern: string;
    /** Why this file of the previous suite does not run against the current sources. */
    readonly reason: string;
    /** `tree` when the file tests the repository, not the server's behaviour; `behaviour` when the server changed on purpose. */
    readonly kind: 'tree' | 'behaviour';
    /**
     * When present, only these tests of the file are excluded, each by its
     * full name, and the rest of the file runs; `pattern` is then one file.
     */
    readonly tests?: readonly string[];
}

export interface CompatAllowList {
    readonly tag: string;
    readonly exclude: readonly CompatExclusion[];
}

/** The newest `tests/compat/allow-<version>.json` — the previous release's. */
export function findAllowList(root: string): string | null {
    const dir = join(root, 'tests', 'compat');
    if (!existsSync(dir)) return null;
    const files = readdirSync(dir)
        .filter((f) => /^allow-\d+\.\d+\.\d+\.json$/.test(f))
        .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
    const last = files[files.length - 1];
    return last === undefined ? null : join(dir, last);
}

/**
 * Parse and validate an allow-list.
 *
 * @throws Error naming the entry, when the tag is not `vX.Y.Z`, an exclusion
 *   has no pattern, its reason is shorter than a sentence, or its kind is
 *   neither `tree` nor `behaviour`.
 */
export function parseAllowList(text: string): CompatAllowList {
    const parsed = JSON.parse(text) as { tag?: unknown; exclude?: unknown };
    if (typeof parsed.tag !== 'string' || !/^v\d+\.\d+\.\d+$/.test(parsed.tag)) throw new Error('allow-list: "tag" must be a vX.Y.Z string');
    if (!Array.isArray(parsed.exclude)) throw new Error('allow-list: "exclude" must be an array');
    const exclude: CompatExclusion[] = [];
    for (const entry of parsed.exclude as Array<Record<string, unknown>>) {
        const { pattern, reason, kind, tests } = entry;
        if (typeof pattern !== 'string' || pattern === '') throw new Error('allow-list: every exclusion needs a "pattern"');
        if (typeof reason !== 'string' || reason.length < 40) throw new Error(`allow-list: ${pattern} needs a "reason" (a sentence, not a word)`);
        if (kind !== 'tree' && kind !== 'behaviour') throw new Error(`allow-list: ${pattern} needs "kind": "tree" (a test of the repository) or "behaviour" (the server changed on purpose)`);
        if (tests === undefined) {
            exclude.push({ pattern, reason, kind });
            continue;
        }
        if (!/^tests\/[^*?{}[\]]+\.test\.ts$/.test(pattern)) throw new Error(`allow-list: ${pattern} names "tests", so its "pattern" must be one test file, not a glob`);
        if (!Array.isArray(tests) || tests.length === 0 || !tests.every((n): n is string => typeof n === 'string' && n.trim() !== '')) {
            throw new Error(`allow-list: ${pattern} needs "tests" to be a non-empty list of full test names`);
        }
        exclude.push({ pattern, reason, kind, tests });
    }
    return { tag: parsed.tag, exclude };
}

const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The vitest arguments of a run: the archived configuration, minus the
 * allow-list — whole files by `--exclude`, single tests by one
 * `--testNamePattern` that matches every full name except the ones named.
 */
export function vitestArguments(allow: CompatAllowList): string[] {
    const args = ['run', '--config', 'vitest.config.ts'];
    const names: string[] = [];
    for (const e of allow.exclude) {
        if (e.tests === undefined) args.push('--exclude', e.pattern);
        else names.push(...e.tests);
    }
    if (names.length > 0) args.push('--testNamePattern', `^(?!(?:${names.map(escapeRegExp).join('|')})$)`);
    return args;
}

function git(args: string[], cwd: string = ROOT): { status: number | null; stdout: Buffer; stderr: string } {
    const r = spawnSync('git', args, { cwd, windowsHide: true, maxBuffer: 256 * 1024 * 1024 });
    return { status: r.status, stdout: r.stdout ?? Buffer.alloc(0), stderr: r.stderr?.toString('utf8') ?? '' };
}

/** Whether `tag` resolves to a commit in this clone. */
export function tagAvailable(root: string, tag: string): boolean {
    return git(['rev-parse', '--verify', '--quiet', `${tag}^{commit}`], root).status === 0;
}

function main(): number {
    const args = process.argv.slice(2);
    const tagArg = args.indexOf('--tag');

    const allowPath = findAllowList(ROOT);
    if (allowPath === null) {
        process.stderr.write('run-compat: no tests/compat/allow-<version>.json — nothing to check against\n');
        return 2;
    }
    let allow: CompatAllowList;
    try {
        allow = parseAllowList(readFileSync(allowPath, 'utf8'));
    } catch (err) {
        process.stderr.write(`run-compat: ${(err as Error).message}\n`);
        return 2;
    }
    const tag = tagArg >= 0 ? (args[tagArg + 1] ?? '') : allow.tag;
    if (!/^v\d+\.\d+\.\d+$/.test(tag)) {
        process.stderr.write(`run-compat: tag "${tag}" is not of the form vX.Y.Z\n`);
        return 2;
    }
    if (args.includes('--print-tag')) {
        process.stdout.write(`${tag}\n`);
        return 0;
    }
    if (args.includes('--list')) {
        process.stdout.write(`compat-previous: the ${tag} suite against the current sources; exclusions of tests/compat/allow-${allow.tag.slice(1)}.json:\n`);
        for (const e of allow.exclude) {
            process.stdout.write(`  ${e.pattern.padEnd(48)} [${e.kind}] ${e.reason}\n`);
            for (const name of e.tests ?? []) process.stdout.write(`    - ${name}\n`);
        }
        return 0;
    }
    if (!tagAvailable(ROOT, tag)) {
        process.stderr.write(`run-compat: tag ${tag} is not in this clone — fetch it first: git fetch --no-tags origin +refs/tags/${tag}:refs/tags/${tag}\n`);
        return 2;
    }

    const dir = join(ROOT, 'test-output', '.compat', tag.slice(1));
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });

    // 1. The archived tree. `git archive` writes a tar on stdout; it is
    //    extracted from inside the target directory, because Git for
    //    Windows' tar reads a `D:\…` argument to -C as a remote host.
    const archive = git(['archive', '--format=tar', tag, ...ARCHIVED_PATHS]);
    if (archive.status !== 0) {
        process.stderr.write(`run-compat: git archive ${tag} failed — ${archive.stderr.trim()}\n`);
        return 2;
    }
    const untar = spawnSync('tar', ['-x', '-f', '-'], { cwd: dir, input: archive.stdout, windowsHide: true });
    if (untar.status !== 0) {
        process.stderr.write(`run-compat: tar extraction failed — ${untar.stderr?.toString('utf8').trim() ?? ''}\n`);
        return 2;
    }

    // 2. The sources under test, where the archived tests expect them.
    for (const tree of CURRENT_TREES) cpSync(join(ROOT, tree), join(dir, tree), { recursive: true });
    const optional = OPTIONAL_TREES.filter((tree) => existsSync(join(ROOT, tree)));
    for (const tree of optional) cpSync(join(ROOT, tree), join(dir, tree), { recursive: true });
    for (const file of CURRENT_FILES) {
        mkdirSync(dirname(join(dir, file)), { recursive: true });
        cpSync(join(ROOT, file), join(dir, file));
    }

    // 3. The archived suite with the archived configuration, minus the allow-list.
    const vitest = join(ROOT, 'node_modules', 'vitest', 'vitest.mjs');
    if (!existsSync(vitest)) {
        process.stderr.write('run-compat: node_modules/vitest/vitest.mjs is missing — npm ci first\n');
        return 2;
    }
    const built = optional.includes('dist') ? 'the current dist/' : 'no dist/ (the built-server suites fail or skip; run npm run build first)';
    process.stdout.write(`compat-previous: the ${tag} suite (${String(allow.exclude.length)} exclusion${allow.exclude.length === 1 ? '' : 's'}) against the current src/ and ${built}, in test-output/.compat/${tag.slice(1)}\n`);
    const env: NodeJS.ProcessEnv = { ...process.env, TZ: 'UTC' };
    delete env['GATE']; // the archived configuration would otherwise write its JSON report over the gate's
    // The operator knobs of a developer shell must not reach the archived suite either.
    for (const name of Object.keys(env)) if (name.startsWith('PKINATIVE_MCP_')) delete env[name];
    const report = args.includes('--json') ? ['--reporter=dot', '--reporter=json', '--outputFile.json=compat-report.json'] : [];
    const r = spawnSync(process.execPath, [vitest, ...vitestArguments(allow), ...report], { cwd: dir, stdio: 'inherit', env, windowsHide: true });
    // Left behind, the archived fixtures and the copied trees would be walked
    // by every walker that does not skip dot-directories.
    if (!args.includes('--keep')) rmSync(dir, { recursive: true, force: true });
    return r.status ?? 1;
}

if (import.meta.filename === resolve(process.argv[1] ?? '')) {
    process.exit(main());
}
