// Issue 29 — docs/assets/surface.json, the surface a release states about
// itself for pkinative.dev, in the satellite surface contract of the engine
// repository (its `normaliseSurface` reads `lists`, `structured`, `counts`,
// `delta`, `releasedOn`, `previous`, `engine`, `runtime`, `ledger`, `docs`,
// `unverified`). Three layers, as in tests/tools/mcp-surface.test.ts: the
// pure parsers over inline text, `computeSurface()` and the build script over
// an inline tree (no git, no build), then the real tree against the live
// server — a parser that silently stops matching must fail here, not ship a
// surface with an empty list.

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import {
    ENV_VAR_DEFAULTS,
    SURFACE_REL,
    computeDerived,
    computeSurface,
    frozenPreviousSurface,
    ledgerOf,
    previousFrozenVersion,
    previousSurfaceOfShape,
    registeredTools,
    resourceTemplates,
    serialiseSurface,
    serverJsonEnvVars,
    shapeDeltaOf,
    surfaceDelta,
    surfaceLists,
    surfaceSyncFindings,
    toolAnnotationClass,
    toolApiVersion,
    toolShapeTools,
    transportsOf,
    type SatelliteSurface,
} from '../../scripts/lib/mcp-surface.js';
import { buildSurface, main, parseArgs, surfaceAt, writeSurface } from '../../scripts/build-surface.js';
import { DEFAULT_MAX_INPUT_BYTES_CEILING, DEFAULT_MAX_KDF_ITERATIONS_CEILING, DEFAULT_MAX_PATHS_EXPLORED_CEILING, MAX_INPUT_BYTES_ENV, MAX_KDF_ITERATIONS_ENV, MAX_PATHS_EXPLORED_ENV } from '../../src/caps.js';
import { RESOURCE_URI_PREFIX } from '../../src/resources.js';
import { __prompts, listToolsPayload } from '../../src/server.js';
import { TOOL_API_VERSION } from '../../src/version.js';
import { WRAPPER_CODES } from '../../src/wrapper-codes.js';

const ROOT = resolve(import.meta.dirname, '..', '..');
const read = (...parts: string[]): string => readFileSync(resolve(ROOT, ...parts), 'utf8');

describe('surface: pure parsers', () => {
    it('reads the annotation class of a tool module from the constant it names', () => {
        expect(toolAnnotationClass('export const A_TOOL = defineTool({\n    name: A_NAME,\n    annotations: READ_ONLY,\n});')).toBe('readOnly');
        expect(toolAnnotationClass('    annotations: WRITES,')).toBe('writes');
        expect(toolAnnotationClass('    annotations: PRODUCES,')).toBe('produces');
        expect(toolAnnotationClass('    annotations: { readOnlyHint: true },')).toBeNull();
        expect(toolAnnotationClass('const annotations: ToolAnnotations = READ_ONLY;')).toBeNull();
    });

    it('resolves the uriTemplate literals of the resources module, once each', () => {
        const text = "export const RESOURCE_URI_PREFIX = 'pkinative://output/';\nconst a = { uriTemplate: `${RESOURCE_URI_PREFIX}{+path}` };\nconst b = { uriTemplate: `${RESOURCE_URI_PREFIX}{+path}` };\nconst c = { uriTemplate: 'x://y/{id}' };\ninterface T { readonly uriTemplate: string }";
        expect(resourceTemplates(text)).toEqual(['pkinative://output/{+path}', 'x://y/{id}']);
        // An interpolation the parser cannot resolve is dropped, never emitted half-resolved.
        expect(resourceTemplates('const a = { uriTemplate: `${OTHER}{+path}` };')).toEqual([]);
        expect(resourceTemplates('nothing')).toEqual([]);
    });

    it('reads the tool API version, and the transports server.json establishes', () => {
        expect(toolApiVersion("export const PKINATIVE_MCP_VERSION = '1.1.0';\nexport const TOOL_API_VERSION = '1.2.0';")).toBe('1.2.0');
        expect(toolApiVersion('nothing')).toBeNull();
        const stdioOnly = JSON.stringify({ packages: [{ transport: { type: 'stdio' }, environmentVariables: [{ name: 'PKINATIVE_MCP_AT' }] }] });
        expect(transportsOf(stdioOnly)).toEqual(['stdio']);
        const both = JSON.stringify({ packages: [{ transport: { type: 'stdio' }, environmentVariables: [{ name: 'PKINATIVE_MCP_PORT' }] }, { transport: { type: 'stdio' } }] });
        expect(transportsOf(both)).toEqual(['stdio', 'streamable-http']);
        expect(transportsOf('{}')).toEqual([]);
    });

    it('projects a tool-shape fingerprint to names and top-level inputs, and nothing from a text that is not one', () => {
        const shape = JSON.stringify([
            { name: 'alpha', inputSchema: { type: 'object', properties: { input: { type: 'object', properties: { nested: {} } }, strict: {} } } },
            { name: 'beta', inputSchema: { type: 'object' } },
            { title: 'nameless' },
            null,
        ]);
        expect(toolShapeTools(shape)).toEqual([{ name: 'alpha', inputs: ['input', 'strict'] }, { name: 'beta', inputs: [] }]);
        expect(toolShapeTools('{"not":"an array"}')).toEqual([]);
        expect(toolShapeTools('not json')).toEqual([]);
        expect(previousSurfaceOfShape(shape)).toEqual({ lists: { tools: ['alpha', 'beta'] }, structured: { tools: [{ name: 'alpha', inputs: ['input', 'strict'] }, { name: 'beta', inputs: [] }] } });
        expect(previousSurfaceOfShape('[]')).toBeNull();
    });

    it('reads the ledger from the Downstream integration notes, continuation lines joined and the placeholder dropped', () => {
        const note = '# v1.1.0\n\n## Added\n\n- not this\n\n## Downstream integration notes\n\n<!-- a comment -->\n\n- First bullet,\n  continued here.\n- Second `bullet`.\n- ...\n\n## Install\n\n- nor this\n';
        expect(ledgerOf(note)).toEqual(['First bullet, continued here.', 'Second `bullet`.']);
        expect(ledgerOf('# v1.1.0\n\n## Added\n\n- x\n')).toEqual([]);
        expect(ledgerOf('## Downstream integration notes\r\n\r\n- CRLF bullet\r\n')).toEqual(['CRLF bullet']);
    });

    it('diffs the lists both sides state and the inputs of the tools both sides have, sorted, unchanged entries omitted', () => {
        const previous = { lists: { tools: ['alpha', 'gone'], prompts: ['p1'] }, structured: { tools: [{ name: 'alpha', inputs: ['a', 'old'] }, { name: 'gone', inputs: ['x'] }] } };
        const lists = { tools: ['alpha', 'zeta', 'beta'], prompts: ['p1'], examples: ['e.json'] };
        const tools = [{ name: 'alpha', inputs: ['a', 'new', 'b'] }, { name: 'zeta', inputs: ['z'] }, { name: 'beta', inputs: [] }];
        const delta = surfaceDelta(previous, lists, tools);
        expect(delta).toEqual({
            tools: { added: ['beta', 'zeta'], removed: ['gone'] },
            'inputs:alpha': { added: ['b', 'new'], removed: ['old'] },
        });
        // `examples` is not stated by the previous side: it is not compared, so it is not reported as all-added.
        expect(Object.keys(delta)).not.toContain('examples');
        expect(surfaceDelta(null, lists, tools)).toEqual({});
        expect(shapeDeltaOf({ prompts: { added: ['p2'], removed: [] }, 'inputs:b': { added: ['x'], removed: [] }, tools: { added: ['t'], removed: [] }, 'inputs:a': { added: ['y'], removed: [] } })).toEqual({
            'inputs:a': { added: ['y'], removed: [] },
            'inputs:b': { added: ['x'], removed: [] },
            tools: { added: ['t'], removed: [] },
        });
    });
});

// ── An inline tree: three tools in two groups, one of them newer than the fingerprint ──

function seedTree(): string {
    const root = mkdtempSync(join(tmpdir(), 'pkinative-mcp-surface-'));
    const put = (rel: string, text: string): void => {
        mkdirSync(join(root, rel, '..'), { recursive: true });
        writeFileSync(join(root, rel), text);
    };
    const tool = (constant: string, name: string, annotation: string, code: string): string =>
        `import { defineTool, ${annotation} } from './_definition.js';\nexport const ${constant}_NAME = '${name}';\nfunction run(): never {\n    throw new ToolError('${code}', 'x');\n}\nexport const ${constant}_TOOL = defineTool({\n    name: ${constant}_NAME,\n    annotations: ${annotation},\n    run,\n});\n`;
    put('package.json', JSON.stringify({ name: 'pkinative-mcp', version: '1.1.0', engines: { node: '>=22' }, dependencies: { pkinative: '^1.1.0', zod: '^4.2.0' } }, null, 4));
    put('server.json', JSON.stringify({
        name: 'io.github.Example/pkinative-mcp',
        packages: [{ transport: { type: 'stdio' }, environmentVariables: [
            { name: 'PKINATIVE_MCP_PORT', description: 'Serve Streamable HTTP.', isSecret: false },
            { name: 'PKINATIVE_MCP_HTTP_TOKEN', description: 'Bearer token.', isSecret: true },
            { name: 'PKINATIVE_MCP_MAX_PATHS_EXPLORED', description: 'Ceiling (default 1000, the engine default).', isSecret: false },
        ] }],
    }, null, 2));
    put('src/version.ts', "export const PKINATIVE_MCP_VERSION = '1.1.0';\nexport const TOOL_API_VERSION = '1.1.0';\n");
    put('src/server.ts', "const PROMPTS: readonly PromptDefinition[] = [\n    {\n        name: 'first_prompt',\n    },\n    {\n        name: 'second_prompt',\n    },\n];\n");
    put('src/resources.ts', "export const RESOURCE_URI_PREFIX = 'pkinative://output/';\nexport const T = { uriTemplate: `${RESOURCE_URI_PREFIX}{+path}` };\n");
    put('src/wrapper-codes.ts', "export const WRAPPER_CODES = [\n    { code: 'VALIDATION_ERROR', meaning: 'x' },\n    { code: 'IO_ERROR', meaning: 'y' },\n];\n");
    put('src/tools/alpha.ts', tool('ALPHA', 'alpha', 'READ_ONLY', 'VALIDATION_ERROR'));
    put('src/tools/beta.ts', tool('BETA', 'beta', 'PRODUCES', 'IO_ERROR'));
    put('src/tools/gamma.ts', tool('GAMMA', 'gamma', 'WRITES', 'PKI_LIMIT_EXCEEDED'));
    put('src/tools/_group-first.ts', "export const FIRST_TOOLS: readonly ToolDefinition[] = [ALPHA_TOOL, BETA_TOOL];\n");
    put('src/tools/_registry.ts', "export const META_TOOLS: readonly ToolDefinition[] = [GAMMA_TOOL];\n\nexport const TOOLS: readonly ToolDefinition[] = [\n    ...FIRST_TOOLS,\n    ...META_TOOLS,\n];\n");
    put('tests/_fixtures/tool-shape.json', JSON.stringify([
        { name: 'alpha', inputSchema: { properties: { input: {}, strict: {}, fields: {} } } },
        { name: 'beta', inputSchema: { properties: { subject: {} } } },
    ]));
    put('tests/_fixtures/tool-shape.v1.0.0.json', JSON.stringify([
        { name: 'alpha', inputSchema: { properties: { input: {}, strict: {} } } },
        { name: 'retired', inputSchema: { properties: { x: {} } } },
    ]));
    put('tests/_fixtures/tool-shape.v0.9.0.json', '[]');
    put('tests/a.test.ts', '');
    put('docs/assets/ecosystem.json', JSON.stringify({
        declared: { mcpRevision: '2026-07-28', legacyRevisions: ['2024-11-05', '2025-06-18'], toolsListBytes: 1234, instructionsBytes: 56 },
        derived: { toolGroups: { First: ['alpha', 'beta'], Meta: ['gamma'] } },
    }, null, 2));
    put('docs/AGENT_CONTRACT.md', '# contract\n');
    put('src/data/pkinative/core-exports.json', JSON.stringify({ counts: { exports: 10, capability: 4, typeOnly: 6 }, exports: [] }));
    put('examples/b-example.json', '{}');
    put('examples/a-example.json', '{}');
    put('examples/README.md', '# examples\n');
    put('release-notes/v1.1.0.md', '# pkinative-mcp v1.1.0\n\n## Downstream integration notes\n\n- `beta` and `gamma` are new.\n\n## Install\n');
    return root;
}

describe('surface: computeSurface() over an inline tree', () => {
    let root = '';
    beforeAll(() => {
        root = seedTree();
    });
    afterAll(() => {
        if (root) rmSync(root, { recursive: true, force: true });
    });

    const EXPECTED_LISTS = {
        tools: ['alpha', 'beta', 'gamma'],
        prompts: ['first_prompt', 'second_prompt'],
        resourceTemplates: ['pkinative://output/{+path}'],
        envVars: ['PKINATIVE_MCP_PORT', 'PKINATIVE_MCP_HTTP_TOKEN', 'PKINATIVE_MCP_MAX_PATHS_EXPLORED'],
        errorCodes: ['IO_ERROR', 'PKI_LIMIT_EXCEEDED', 'VALIDATION_ERROR'],
        wrapperCodes: ['VALIDATION_ERROR', 'IO_ERROR'],
        transports: ['stdio', 'streamable-http'],
        legacyRevisions: ['2024-11-05', '2025-06-18'],
        examples: ['a-example.json', 'b-example.json'],
    };

    it('reads the registered tools with their group index and annotation class', () => {
        expect(registeredTools(root)).toEqual([
            { name: 'alpha', groupIndex: 0, annotation: 'readOnly' },
            { name: 'beta', groupIndex: 0, annotation: 'produces' },
            { name: 'gamma', groupIndex: 1, annotation: 'writes' },
        ]);
        expect(surfaceLists(root)).toEqual(EXPECTED_LISTS);
    });

    it('states the whole surface: the envelope, the lists, the structured items, and counts that are list lengths', () => {
        const surface = computeSurface(root);
        expect(surface).toEqual({
            $schema: 'https://pkinative.dev/schema/surface/1.json',
            kind: 'satellite-surface',
            package: 'pkinative-mcp',
            version: '1.1.0',
            previous: null,
            releasedOn: null,
            engine: { pin: '^1.1.0', pinField: 'dependencies', minimum: '1.1.0' },
            runtime: { node: '>=22' },
            lists: EXPECTED_LISTS,
            structured: {
                tools: [
                    { name: 'alpha', group: 'First', annotation: 'readOnly', inputs: ['input', 'strict', 'fields'] },
                    { name: 'beta', group: 'First', annotation: 'produces', inputs: ['subject'] },
                    { name: 'gamma', group: 'Meta', annotation: 'writes', inputs: [] },
                ],
                envVars: [
                    { name: 'PKINATIVE_MCP_PORT', default: null, isSecret: false },
                    { name: 'PKINATIVE_MCP_HTTP_TOKEN', default: null, isSecret: true },
                    { name: 'PKINATIVE_MCP_MAX_PATHS_EXPLORED', default: '1000', isSecret: false },
                ],
                mcpRevision: '2026-07-28',
                registryName: 'io.github.Example/pkinative-mcp',
                toolApiVersion: '1.1.0',
                toolsListBytes: 1234,
                instructionsBytes: 56,
            },
            counts: { tools: 3, prompts: 2, resourceTemplates: 1, envVars: 3, errorCodes: 3, wrapperCodes: 2, transports: 2, legacyRevisions: 2, examples: 2, readOnlyTools: 1, writingTools: 1, producingTools: 1 },
            delta: {},
            engineCoverage: { exports: 10, capability: 4, typeOnly: 6 },
            ledger: [{ id: 'M1', summary: '`beta` and `gamma` are new.' }],
            docs: { llms: 'https://raw.githubusercontent.com/Nizoka/pkinative-mcp/main/llms.txt', agentContract: 'docs/AGENT_CONTRACT.md', knowledgeBase: null },
            // gamma is registered but the committed fingerprint predates it: said, never passed off as a tool without inputs.
            unverified: [expect.stringMatching(/^toolInputs: tests\/_fixtures\/tool-shape\.json has no entry for gamma — /)],
        });
        for (const [key, items] of Object.entries(surface.lists)) expect(surface.counts[key], key).toBe(items.length);
        expect(surface.counts['readOnlyTools']! + surface.counts['writingTools']! + surface.counts['producingTools']!).toBe(surface.lists.tools.length);
    });

    it('issue 18: computeDerived() counts the same lists, the error codes split in two', () => {
        const derived = computeDerived(root);
        expect(derived).toMatchObject({ tools: 3, prompts: 2, errorCodes: 3, wrapperCodes: 2, wrapperRaisedEngineCodes: 1, envVars: 3, examples: 2, testFiles: 1 });
        expect(derived.wrapperCodes + derived.wrapperRaisedEngineCodes).toBe(derived.errorCodes);
    });

    it('takes the first delta from the frozen tool shape of the previous release, and says what that shape cannot compare', () => {
        expect(previousFrozenVersion(root, '1.1.0')).toBe('1.0.0');
        expect(previousFrozenVersion(root, '1.0.0')).toBe('0.9.0');
        expect(previousFrozenVersion(root, '0.9.0')).toBeNull();
        expect(frozenPreviousSurface(root, '0.9.0')).toBeNull();
        expect(frozenPreviousSurface(root, '7.7.7')).toBeNull();
        const surface = computeSurface(root, { releasedOn: '2026-12-05', previous: '1.0.0', previousSurface: frozenPreviousSurface(root, '1.0.0') });
        expect(surface.previous).toBe('1.0.0');
        expect(surface.releasedOn).toBe('2026-12-05');
        expect(surface.delta).toEqual({
            tools: { added: ['beta', 'gamma'], removed: ['retired'] },
            'inputs:alpha': { added: ['fields'], removed: [] },
        });
        expect(surface.unverified).toEqual([
            expect.stringMatching(/^toolInputs: /),
            'delta: 1.0.0 is compared through its frozen tool shape, which states tools and inputs only — not compared: prompts, resourceTemplates, envVars, errorCodes, wrapperCodes, transports, legacyRevisions, examples',
        ]);
        // A previous release nothing describes: the delta is empty and says why.
        expect(computeSurface(root, { previous: '0.5.0' }).unverified).toEqual([expect.stringMatching(/^toolInputs: /), expect.stringMatching(/^delta: no surface and no frozen tool shape of 0\.5\.0/)]);
        // A full previous surface leaves nothing unsaid about the delta.
        const full = computeSurface(root, { previous: '1.0.0', previousSurface: { lists: { ...EXPECTED_LISTS, prompts: ['first_prompt'] }, structured: { tools: [] } } });
        expect(full.delta).toEqual({ prompts: { added: ['second_prompt'], removed: [] } });
        expect(full.unverified).toEqual([expect.stringMatching(/^toolInputs: /)]);
    });

    it('tolerates a tree that has none of the files: empty lists, no throw', () => {
        const empty = mkdtempSync(join(tmpdir(), 'pkinative-mcp-surface-empty-'));
        try {
            const surface = computeSurface(empty);
            expect(surface.version).toBe('0.0.0');
            expect(Object.values(surface.lists).flat()).toEqual([]);
            expect(surface.structured).toEqual({ tools: [], envVars: [] });
            expect(surface.engine).toEqual({ pin: null, pinField: null, minimum: null });
            expect(surface.unverified).toBeUndefined();
            expect(surfaceSyncFindings(empty)).toEqual([expect.stringMatching(/^missing — /)]);
        } finally {
            rmSync(empty, { recursive: true, force: true });
        }
    });
});

describe('surface: scripts/build-surface.ts and the surface-sync rule over an inline tree', () => {
    let root = '';
    const committed = (): SatelliteSurface => JSON.parse(readFileSync(join(root, SURFACE_REL), 'utf8')) as SatelliteSurface;
    const rewrite = (fn: (surface: Record<string, unknown>) => void): void => {
        const surface = JSON.parse(readFileSync(join(root, SURFACE_REL), 'utf8')) as Record<string, unknown>;
        fn(surface);
        writeFileSync(join(root, SURFACE_REL), `${JSON.stringify(surface, null, 2)}\n`);
    };
    beforeAll(() => {
        root = seedTree();
    });
    afterAll(() => {
        if (root) rmSync(root, { recursive: true, force: true });
    });

    it('parses its flags the way scripts/tool-shape.ts does, plus the two release-time facts', () => {
        expect(parseArgs([])).toEqual({ mode: 'print' });
        expect(parseArgs(['--write', '--date', '2026-12-05', '--previous', 'v1.0.0'])).toEqual({ mode: 'write', date: '2026-12-05', previous: '1.0.0' });
        expect(parseArgs(['--date=2026-12-05', '--previous=1.0.0'])).toEqual({ mode: 'print', date: '2026-12-05', previous: '1.0.0' });
        expect(parseArgs(['--check'])).toEqual({ mode: 'check' });
        expect(parseArgs(['--write', '--check'])).toMatch(/^Usage:/);
        expect(parseArgs(['--force'])).toMatch(/unknown argument "--force"/);
        expect(parseArgs(['--date', '05/12/2026'])).toMatch(/not an ISO date/);
        expect(parseArgs(['--date'])).toMatch(/not an ISO date/);
        expect(parseArgs(['--previous', 'latest'])).toMatch(/not a version/);
        expect(parseArgs(['--check', '--date', '2026-12-05'])).toMatch(/takes no --date/);
    });

    it('finds no surface at a tag outside a git checkout', () => {
        expect(surfaceAt('v1.0.0', root)).toBeNull();
    });

    it('writes the file with the previous release resolved from the frozen shapes and the day given, and the rule then passes', () => {
        expect(surfaceSyncFindings(root)).toEqual([expect.stringMatching(/^missing — /)]);
        const text = buildSurface({ date: '2026-12-05' }, root);
        expect(existsSync(join(root, SURFACE_REL))).toBe(false);
        writeSurface({ date: '2026-12-05' }, root);
        expect(readFileSync(join(root, SURFACE_REL), 'utf8')).toBe(text);
        expect(text.endsWith('}\n')).toBe(true);
        const surface = committed();
        expect(surface).toMatchObject({ version: '1.1.0', previous: '1.0.0', releasedOn: '2026-12-05' });
        expect(surface.delta['tools']).toEqual({ added: ['beta', 'gamma'], removed: ['retired'] });
        expect(surfaceSyncFindings(root)).toEqual([]);
        expect(serialiseSurface(surface)).toBe(text);
    });

    it('keeps the committed release-time facts on a plain rewrite, until the version moves', () => {
        writeSurface({}, root);
        expect(committed()).toMatchObject({ previous: '1.0.0', releasedOn: '2026-12-05' });
        // Another release: the facts of 1.1.0 are not carried over.
        const pkgPath = join(root, 'package.json');
        const before = readFileSync(pkgPath, 'utf8');
        writeFileSync(pkgPath, before.replace('"version": "1.1.0"', '"version": "1.0.0"'));
        const earlier = JSON.parse(buildSurface({}, root, '2026-10-17')) as SatelliteSurface;
        expect(earlier).toMatchObject({ version: '1.0.0', previous: '0.9.0', releasedOn: '2026-10-17' });
        writeFileSync(pkgPath, before);
        expect(surfaceSyncFindings(root)).toEqual([]);
    });

    it('reports a stale file by the members that differ, and a delta that contradicts the frozen shape', () => {
        const pristine = readFileSync(join(root, SURFACE_REL), 'utf8');
        rewrite((s) => {
            (s['lists'] as Record<string, string[]>)['tools']!.pop();
            (s['counts'] as Record<string, number>)['tools'] = 2;
        });
        expect(surfaceSyncFindings(root)).toEqual([expect.stringMatching(/^is stale \(lists, counts\) — it must equal a fresh computeSurface\(\): run npx tsx scripts\/build-surface\.ts --write$/)]);
        writeFileSync(join(root, SURFACE_REL), pristine);

        // The tree moves under the file: a new example.
        writeFileSync(join(root, 'examples', 'c-example.json'), '{}');
        expect(surfaceSyncFindings(root)).toEqual([expect.stringMatching(/^is stale \(lists, counts\)/)]);
        rmSync(join(root, 'examples', 'c-example.json'));

        // The delta is the committed file's own, except what the frozen shape establishes.
        rewrite((s) => {
            (s['delta'] as Record<string, unknown>)['prompts'] = { added: ['second_prompt'], removed: [] };
        });
        expect(surfaceSyncFindings(root)).toEqual([]);
        rewrite((s) => {
            delete (s['delta'] as Record<string, unknown>)['inputs:alpha'];
        });
        expect(surfaceSyncFindings(root)).toEqual([expect.stringMatching(/^delta does not state the tools and inputs added since tests\/_fixtures\/tool-shape\.v1\.0\.0\.json/)]);

        writeFileSync(join(root, SURFACE_REL), pristine.replace(/\n/g, '\r\n'));
        expect(surfaceSyncFindings(root)).toEqual([]);
        writeFileSync(join(root, SURFACE_REL), '{ not json');
        expect(surfaceSyncFindings(root)).toEqual([expect.stringMatching(/^not valid JSON — /)]);
        writeFileSync(join(root, SURFACE_REL), pristine);
    });

    it('main(): prints, writes, checks — exit 0, 1 on a stale file, 2 on bad usage', () => {
        const out = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
        const err = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
        try {
            expect(main(['--check'], root)).toBe(0);
            expect(out.mock.calls.flat().join('')).toContain('docs/assets/surface.json is current (pkinative-mcp 1.1.0: 3 tools, 2 prompts, 3 error codes)');
            out.mockClear();
            expect(main([], root)).toBe(0);
            expect(out.mock.calls.flat().join('')).toBe(readFileSync(join(root, SURFACE_REL), 'utf8'));
            expect(main(['--nope'], root)).toBe(2);
            writeFileSync(join(root, 'examples', 'd-example.json'), '{}');
            expect(main(['--check'], root)).toBe(1);
            expect(err.mock.calls.flat().join('')).toContain('docs/assets/surface.json is stale (lists, counts)');
            expect(main(['--write'], root)).toBe(0);
            expect(main(['--check'], root)).toBe(0);
        } finally {
            out.mockRestore();
            err.mockRestore();
        }
    });
});

describe('surface: the real tree agrees with the live server', () => {
    const live = listToolsPayload().tools;
    const surface = computeSurface(ROOT);

    /** The engine's own classification (`annotationOf` of its scripts/lib/satellite-surface.ts). */
    const classOf = (annotations: { readOnlyHint?: boolean; idempotentHint?: boolean } | undefined): string | null => {
        if (annotations === undefined || typeof annotations.readOnlyHint !== 'boolean') return null;
        if (annotations.readOnlyHint) return 'readOnly';
        return annotations.idempotentHint === true ? 'writes' : 'produces';
    };

    it('lists the tools of tools/list, in order, each with the annotation class its hints give and a group', () => {
        expect(surface.lists.tools).toEqual(live.map((t) => t.name));
        expect(surface.structured.tools.map((t) => [t.name, t.annotation])).toEqual(live.map((t) => [t.name, classOf(t.annotations)]));
        const manifest = JSON.parse(read('docs', 'assets', 'ecosystem.json')) as { derived: { toolGroups: Record<string, string[]> } };
        const labels = Object.keys(manifest.derived.toolGroups);
        for (const t of surface.structured.tools) {
            expect(t.group, `${t.name} has a group`).not.toBeNull();
            expect(labels, t.name).toContain(t.group);
        }
        // Groups are contiguous runs in registration order: the labels, read once each, are the manifest's keys in order.
        expect([...new Set(surface.structured.tools.map((t) => t.group))]).toEqual(labels);
        expect(surface.counts['readOnlyTools']! + surface.counts['writingTools']! + surface.counts['producingTools']!).toBe(live.length);
    });

    it('states, for every tool the committed fingerprint knows, the top-level inputs of the live schema', () => {
        const known = new Set(toolShapeTools(read('tests', '_fixtures', 'tool-shape.json')).map((t) => t.name));
        expect(known.size).toBeGreaterThan(0);
        for (const t of surface.structured.tools) {
            if (!known.has(t.name)) continue;
            const properties = (live.find((l) => l.name === t.name)!.inputSchema as { properties?: Record<string, unknown> }).properties ?? {};
            expect(t.inputs, t.name).toEqual(Object.keys(properties));
        }
        // A tool the fingerprint does not know yet is named under `unverified`, and only then.
        const unknown = surface.structured.tools.filter((t) => !known.has(t.name)).map((t) => t.name);
        const note = (surface.unverified ?? []).find((u) => u.startsWith('toolInputs:'));
        if (unknown.length === 0) expect(note).toBeUndefined();
        else for (const name of unknown) expect(note, name).toContain(name);
    });

    it('lists the prompts, the wrapper table, the resource template, the transports and the tool API version the server has', () => {
        expect(surface.lists.prompts).toEqual(__prompts.map((p) => p.name));
        expect(surface.lists.wrapperCodes).toEqual(WRAPPER_CODES.map((w) => w.code));
        expect(surface.lists.resourceTemplates).toEqual([`${RESOURCE_URI_PREFIX}{+path}`]);
        expect(surface.lists.transports).toEqual(['stdio', 'streamable-http']);
        expect(surface.structured.toolApiVersion).toBe(TOOL_API_VERSION);
        expect(surface.lists.examples.length).toBeGreaterThan(0);
        expect(surface.lists.examples.every((e) => e.endsWith('.json') && !e.includes('/'))).toBe(true);
        expect(surface.lists.legacyRevisions.length).toBeGreaterThan(0);
        expect(surface.structured.mcpRevision).toMatch(/^\d{4}-\d{2}-\d{2}$/);
        expect(surface.structured.registryName).toBe('io.github.Nizoka/pkinative-mcp');
        expect(surface.engineCoverage['exports']).toBe(surface.engineCoverage['capability']! + surface.engineCoverage['typeOnly']!);
    });

    it('states each operator variable with the default the server boots with — a value, also the one the description quotes', () => {
        expect(ENV_VAR_DEFAULTS).toEqual({
            [MAX_INPUT_BYTES_ENV]: String(DEFAULT_MAX_INPUT_BYTES_CEILING),
            [MAX_KDF_ITERATIONS_ENV]: String(DEFAULT_MAX_KDF_ITERATIONS_CEILING),
            [MAX_PATHS_EXPLORED_ENV]: String(DEFAULT_MAX_PATHS_EXPLORED_CEILING),
        });
        const declared = (JSON.parse(read('server.json')) as { packages: Array<{ environmentVariables: Array<{ name: string; description: string; isSecret: boolean }> }> }).packages[0]!.environmentVariables;
        const vars = serverJsonEnvVars(read('server.json'));
        expect(surface.structured.envVars).toEqual(vars);
        expect(vars.map((v) => v.name)).toEqual(declared.map((v) => v.name));
        for (const v of vars) {
            const row = declared.find((d) => d.name === v.name)!;
            expect(v.isSecret, v.name).toBe(row.isSecret);
            // The engine's degraded mode reads `default <value>` out of the description: both readings agree.
            const quoted = /\bdefault\s+([\d`'"][^\s;,)]*)/i.exec(row.description)?.[1] ?? null;
            expect(v.default, v.name).toBe(quoted);
        }
    });

    it('issue 29: the committed docs/assets/surface.json has the shape the engine parses', () => {
        const file = JSON.parse(read('docs', 'assets', 'surface.json')) as SatelliteSurface & Record<string, unknown>;
        expect(file).toMatchObject({ $schema: 'https://pkinative.dev/schema/surface/1.json', kind: 'satellite-surface', package: 'pkinative-mcp' });
        expect(file.version).toMatch(/^\d+\.\d+\.\d+$/);
        expect(file.releasedOn).toMatch(/^\d{4}-\d{2}-\d{2}$/);
        expect(file.previous === null || /^\d+\.\d+\.\d+$/.test(file.previous)).toBe(true);
        expect(Object.keys(file.lists)).toEqual(['tools', 'prompts', 'resourceTemplates', 'envVars', 'errorCodes', 'wrapperCodes', 'transports', 'legacyRevisions', 'examples']);
        for (const [key, items] of Object.entries(file.lists)) {
            expect(items.every((x) => typeof x === 'string'), key).toBe(true);
            expect(file.counts[key], `counts.${key} is the length of lists.${key}`).toBe(items.length);
        }
        expect(Object.keys(file.counts).filter((k) => !(k in file.lists))).toEqual(['readOnlyTools', 'writingTools', 'producingTools']);
        // The engine keeps its own inventories when a tool has no group or no annotation class (`classifiedTools`).
        for (const t of file.structured.tools) {
            expect(typeof t.group, t.name).toBe('string');
            expect(['readOnly', 'writes', 'produces'], t.name).toContain(t.annotation);
            expect(Array.isArray(t.inputs), t.name).toBe(true);
        }
        expect(file.structured.tools.map((t) => t.name)).toEqual(file.lists.tools);
        for (const v of file.structured.envVars) expect(Object.keys(v)).toEqual(['name', 'default', 'isSecret']);
        expect(file.structured.envVars.map((v) => v.name)).toEqual(file.lists.envVars);
        for (const [key, entry] of Object.entries(file.delta)) {
            expect(key === 'tools' || key in file.lists || key.startsWith('inputs:'), key).toBe(true);
            expect(Object.keys(entry)).toEqual(['added', 'removed']);
        }
        for (const entry of file.ledger) expect(Object.keys(entry)).toEqual(['id', 'summary']);
        // An `unverified` entry names a key before its colon; it never names a list, which would make the engine discard it.
        for (const u of file.unverified ?? []) expect(Object.keys(file.lists), u).not.toContain(u.split(':')[0]);
    });
});
