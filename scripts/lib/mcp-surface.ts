/**
 * pkinative-mcp — the server surface, derived from the source tree
 * ================================================================
 * `docs/assets/ecosystem.json` quotes counts the docs repeat in prose: how
 * many tools, prompts, error codes, operator variables, examples, samples,
 * corpus entries. None of those figures is hand-maintained here: they are
 * read from the files the server is built from — the `<NAME>_NAME` constants
 * under `src/tools/`, the `<NAME>_TOOL` lists of the `src/tools/_group-*.ts`
 * files in the order `src/tools/_registry.ts` spreads them, the `PROMPTS`
 * table of `src/server.ts`, every `ToolError('CODE'` literal under `src/`,
 * the `environmentVariables` of `server.json`, the corpus table — and from
 * directory walks for the examples, the tests and the sample baseline.
 *
 * Scripts never import `src/` (scripts/helpers/server.ts), and `verify:docs`
 * runs in the gate's fast profile, before any build: every parser below is a
 * pure function over text, unit-tested in tests/tools/mcp-surface.test.ts.
 * `computeDerived()` and `computeSurface()` are the functions that touch the
 * filesystem. Ported from pdfnative-mcp 1.7.0 with the registry split into
 * group files.
 *
 * `computeSurface()` states the same surface as lists, in the satellite
 * surface contract of the engine repository (pkinative
 * `.claude/skills/satellite-align/surface-contract.md`, read by
 * `normaliseSurface` of its `scripts/lib/satellite-surface.ts`):
 * `docs/assets/surface.json` is that value, written by
 * `scripts/build-surface.ts` and held by the `surface-sync` rule of
 * `verify:docs`, so pkinative.dev reads a release as a file.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

import { CONFORMANT, CORPUS, REFUSED } from './pki-corpus.js';

/** The operator-variable prefix (every variable the server reads). */
export const ENV_PREFIX = 'PKINATIVE_MCP_';

// ── Pure parsers ─────────────────────────────────────────────────────

/** `export const CREATE_CSR_NAME = 'create_csr';` → `['CREATE_CSR_NAME', 'create_csr']`, or null. */
export function toolNameConstant(toolModuleText: string): readonly [string, string] | null {
    const m = /^export const ([A-Z][A-Z0-9_]*_NAME)\s*=\s*'([a-z][a-z0-9_]*)'\s*;/m.exec(toolModuleText);
    return m ? [m[1] as string, m[2] as string] : null;
}

/** `export const CREATE_CSR_TOOL = defineTool…` → `CREATE_CSR_TOOL`, or null. */
export function toolDefinitionConstant(toolModuleText: string): string | null {
    const m = /^export const ([A-Z][A-Z0-9_]*_TOOL)\s*(?::\s*ToolDefinition\s*)?=\s*defineTool\b/m.exec(toolModuleText);
    return m?.[1] ?? null;
}

/** The `<NAME>_TOOL` identifiers of every `export const X_TOOLS: readonly ToolDefinition[] = [ … ]` list, keyed by list name, in list order. */
export function toolLists(groupText: string): Map<string, string[]> {
    const out = new Map<string, string[]>();
    for (const m of groupText.matchAll(/^export const ([A-Z][A-Z0-9_]*_TOOLS)\s*:[^=]*=\s*\[([\s\S]*?)\];/gm)) {
        out.set(m[1] as string, [...(m[2] as string).matchAll(/\b([A-Z][A-Z0-9_]*_TOOL)\b/g)].map((x) => x[1] as string));
    }
    return out;
}

/** The lists `TOOLS` spreads, in order: `...ENCODING_TOOLS, ...CERTIFICATE_TOOLS, …`. */
export function registrySpreadOrder(registryText: string): string[] {
    const m = /^export const TOOLS\s*:[^=]*=\s*\[([\s\S]*?)\];/m.exec(registryText);
    if (m === null) return [];
    return [...(m[1] as string).matchAll(/\.\.\.([A-Z][A-Z0-9_]*_TOOLS)\b/g)].map((x) => x[1] as string);
}

/** The `name: '<prompt>'` entries of the `PROMPTS` table. */
export function promptNames(serverText: string): string[] {
    const start = serverText.search(/^(?:export )?const PROMPTS\b/m);
    if (start === -1) return [];
    const rest = serverText.slice(start);
    const end = rest.search(/^\];/m);
    const table = end === -1 ? rest : rest.slice(0, end);
    return [...table.matchAll(/^\s{8}name:\s*'([a-z][a-z0-9_]*)'\s*,/gm)].map((m) => m[1] as string);
}

/** Every `ToolError('CODE'` literal of one source text (a line break after the parenthesis is allowed). */
export function toolErrorCodes(sourceText: string): string[] {
    return [...sourceText.matchAll(/ToolError\(\s*'([A-Z][A-Z0-9_]+)'/g)].map((m) => m[1] as string);
}

/** The fixed codes `src/errors.ts` subclasses pass through `super('CODE'`. */
export function subclassErrorCodes(errorsText: string): string[] {
    return [...errorsText.matchAll(/super\(\s*'([A-Z][A-Z0-9_]+)'/g)].map((m) => m[1] as string);
}

/** The `code: 'CODE'` rows of the wrapper-code table (`src/wrapper-codes.ts`). */
export function wrapperCodes(wrapperText: string): string[] {
    return [...new Set([...wrapperText.matchAll(/\bcode:\s*'([A-Z][A-Z0-9_]+)'/g)].map((m) => m[1] as string))];
}

/** The first-column codes of the `## 6. Error reference` table of the agent contract. */
export function contractErrorRows(contractText: string): string[] {
    const start = contractText.search(/^## 6\. /m);
    if (start === -1) return [];
    const rest = contractText.slice(start + 1);
    const end = rest.search(/^## /m);
    const section = end === -1 ? rest : rest.slice(0, end);
    const out: string[] = [];
    for (const line of section.split(/\r?\n/)) {
        const cell = /^\|\s*([^|]+?)\s*\|/.exec(line)?.[1];
        if (cell === undefined) continue;
        for (const m of cell.matchAll(/`([A-Z][A-Z0-9_]+)`/g)) out.push(m[1] as string);
    }
    return [...new Set(out)];
}

/** Every backticked lower_snake token with an underscore — the shape of a tool name — in a text. */
export function snakeTokens(text: string): string[] {
    return [...new Set([...text.matchAll(/`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`/g)].map((m) => m[1] as string))];
}

/** Every operator-variable token (`PKINATIVE_MCP_*`) in a text. */
export function envVarTokens(text: string): string[] {
    return [...new Set([...text.matchAll(/\bPKINATIVE_MCP_[A-Z][A-Z0-9_]*[A-Z0-9]\b/g)].map((m) => m[0]))];
}

/** One operator variable as the surface states it: its default is a value, never a phrase of the description. */
export interface EnvVarEntry {
    readonly name: string;
    /** The value in force when the variable is unset, or null when unset means "off" (no sandbox, no cache, stdio, the wall clock). */
    readonly default: string | null;
    readonly isSecret: boolean;
}

/**
 * The defaults `server.json` does not carry as a field: the three operator
 * ceilings of `src/caps.ts`, which equal the engine defaults. A `default`
 * field of `server.json` wins over this table; tests/tools/mcp-surface.test.ts
 * holds every row to the constant the server boots with.
 */
export const ENV_VAR_DEFAULTS: Readonly<Record<string, string>> = {
    PKINATIVE_MCP_MAX_INPUT_BYTES: '67108864',
    PKINATIVE_MCP_MAX_KDF_ITERATIONS: '10000000',
    PKINATIVE_MCP_MAX_PATHS_EXPLORED: '1000',
};

/** The `environmentVariables` of the packages of `server.json`, once each: `{ name, default, isSecret }`. */
export function serverJsonEnvVars(serverJsonText: string): EnvVarEntry[] {
    const parsed = JSON.parse(serverJsonText) as { packages?: Array<{ environmentVariables?: Array<{ name?: unknown; default?: unknown; isSecret?: unknown }> }> };
    const out: EnvVarEntry[] = [];
    for (const pkg of parsed.packages ?? []) {
        for (const v of pkg.environmentVariables ?? []) {
            const name = v.name;
            if (typeof name !== 'string' || out.some((e) => e.name === name)) continue;
            out.push({ name, default: typeof v.default === 'string' ? v.default : ENV_VAR_DEFAULTS[name] ?? null, isSecret: v.isSecret === true });
        }
    }
    return out;
}

/** The names of `serverJsonEnvVars()`, in declaration order. */
export function serverJsonEnvVarNames(serverJsonText: string): string[] {
    return serverJsonEnvVars(serverJsonText).map((v) => v.name);
}

/** The annotation class of a tool: read-only, writes a deterministic artefact, or produces a non-idempotent one. */
export type ToolAnnotationClass = 'readOnly' | 'writes' | 'produces';

const ANNOTATION_CONSTANTS: Readonly<Record<string, ToolAnnotationClass>> = { READ_ONLY: 'readOnly', WRITES: 'writes', PRODUCES: 'produces' };

/** `annotations: READ_ONLY,` of a `defineTool` call (the three constants of `src/tools/_definition.ts`) → its class, or null. */
export function toolAnnotationClass(toolModuleText: string): ToolAnnotationClass | null {
    const m = /^\s+annotations:\s*(READ_ONLY|WRITES|PRODUCES)\b/m.exec(toolModuleText);
    return m ? ANNOTATION_CONSTANTS[m[1] as string] ?? null : null;
}

/** The `uriTemplate` literals of `src/resources.ts`, with `${RESOURCE_URI_PREFIX}` resolved. */
export function resourceTemplates(resourcesText: string): string[] {
    const prefix = /\bRESOURCE_URI_PREFIX\s*=\s*'([^']+)'/.exec(resourcesText)?.[1];
    const found = [...resourcesText.matchAll(/\buriTemplate:\s*[`'"]([^`'"]+)[`'"]/g)]
        .map((m) => (m[1] as string).replace('${RESOURCE_URI_PREFIX}', prefix ?? '${RESOURCE_URI_PREFIX}'))
        .filter((t) => !t.includes('${'));
    return [...new Set(found)];
}

/** `export const TOOL_API_VERSION = '1.1.0';` (`src/version.ts`) → `1.1.0`, or null. */
export function toolApiVersion(versionText: string): string | null {
    return /\bTOOL_API_VERSION\s*=\s*['"](\d+\.\d+\.\d+)['"]/.exec(versionText)?.[1] ?? null;
}

/**
 * The transports the binary serves, read from `server.json`: the registry
 * transport of each package (`stdio`), and Streamable HTTP when the variable
 * that turns the loopback listener on (`PKINATIVE_MCP_PORT`) is declared.
 */
export function transportsOf(serverJsonText: string): string[] {
    const parsed = JSON.parse(serverJsonText) as { packages?: Array<{ transport?: { type?: unknown } }> };
    const out: string[] = [];
    for (const pkg of parsed.packages ?? []) {
        const type = pkg.transport?.type;
        if (typeof type === 'string' && !out.includes(type)) out.push(type);
    }
    if (serverJsonEnvVarNames(serverJsonText).includes(`${ENV_PREFIX}PORT`) && !out.includes('streamable-http')) out.push('streamable-http');
    return out;
}

/** One tool of a `tests/_fixtures/tool-shape*.json` fingerprint: its name and the top-level properties of its input schema. */
export interface ShapeTool {
    readonly name: string;
    readonly inputs: readonly string[];
}

/** The tools of a tool-shape fingerprint, in `tools/list` order; `[]` when the text is not one. */
export function toolShapeTools(shapeText: string): ShapeTool[] {
    let parsed: unknown;
    try {
        parsed = JSON.parse(shapeText);
    } catch {
        return [];
    }
    if (!Array.isArray(parsed)) return [];
    const out: ShapeTool[] = [];
    for (const entry of parsed as Array<{ name?: unknown; inputSchema?: { properties?: unknown } } | null>) {
        if (entry === null || typeof entry !== 'object' || typeof entry.name !== 'string') continue;
        const properties = entry.inputSchema?.properties;
        out.push({ name: entry.name, inputs: properties !== null && typeof properties === 'object' ? Object.keys(properties) : [] });
    }
    return out;
}

/** The bullets of `## Downstream integration notes` in a release note, one line each; a `...` placeholder is not a bullet. */
export function ledgerOf(releaseNote: string): string[] {
    const lines = releaseNote.split(/\r?\n/);
    const start = lines.findIndex((l) => /^## Downstream integration notes\s*$/.test(l));
    if (start === -1) return [];
    const out: string[] = [];
    for (let i = start + 1; i < lines.length && !(lines[i] as string).startsWith('## '); i++) {
        const line = lines[i] as string;
        if (/^[-*] /.test(line)) out.push(line.slice(2).trim());
        else if (/^\s+\S/.test(line) && out.length > 0) out[out.length - 1] += ` ${line.trim()}`;
    }
    return out.filter((b) => b !== '' && !/^(?:\.\.\.|…)$/.test(b));
}

/** What a release adds to and removes from one list. */
export interface ListDelta {
    readonly added: string[];
    readonly removed: string[];
}

export type SurfaceDelta = Record<string, ListDelta>;

/** The previous release as the delta needs it: its lists, and the inputs of each tool it had. */
export interface PreviousSurface {
    readonly lists: Readonly<Record<string, readonly string[]>>;
    readonly structured?: { readonly tools?: ReadonlyArray<{ readonly name: string; readonly inputs: readonly string[] }> };
}

/** The previous surface a frozen `tool-shape.v<version>.json` gives: the tools and their inputs, nothing else. */
export function previousSurfaceOfShape(shapeText: string): PreviousSurface | null {
    const tools = toolShapeTools(shapeText);
    if (tools.length === 0) return null;
    return { lists: { tools: tools.map((t) => t.name) }, structured: { tools } };
}

function listDelta(before: readonly string[], after: readonly string[]): ListDelta {
    return { added: after.filter((x) => !before.includes(x)).sort(), removed: before.filter((x) => !after.includes(x)).sort() };
}

/**
 * Items added and removed, per list present on both sides and per
 * `inputs:<tool>` for a tool present on both sides (the engine's
 * `diffSurface`, item for item). An unchanged list is omitted; a null
 * `previous` gives `{}`.
 */
export function surfaceDelta(previous: PreviousSurface | null, lists: Readonly<Record<string, readonly string[]>>, tools: ReadonlyArray<{ readonly name: string; readonly inputs: readonly string[] }>): SurfaceDelta {
    const out: SurfaceDelta = {};
    if (previous === null) return out;
    for (const [name, after] of Object.entries(lists)) {
        const before = previous.lists[name];
        if (before === undefined) continue;
        const d = listDelta(before, after);
        if (d.added.length + d.removed.length > 0) out[name] = d;
    }
    const before = new Map((previous.structured?.tools ?? []).map((t) => [t.name, t.inputs] as const));
    for (const tool of tools) {
        const prior = before.get(tool.name);
        if (prior === undefined) continue;
        const d = listDelta(prior, tool.inputs);
        if (d.added.length + d.removed.length > 0) out[`inputs:${tool.name}`] = d;
    }
    return out;
}

/** The entries of a delta the tree can always recompute: `tools` and `inputs:<tool>`, which a frozen tool shape establishes. */
export function shapeDeltaOf(delta: SurfaceDelta): SurfaceDelta {
    return Object.fromEntries(Object.entries(delta).filter(([key]) => key === 'tools' || key.startsWith('inputs:')).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

/** The numbered rows of the `## 1. Tool catalogue` table: backticked name in the second column. */
export function contractCatalogueTools(contractText: string): string[] {
    const start = contractText.search(/^## 1\. /m);
    if (start === -1) return [];
    const rest = contractText.slice(start + 1);
    const end = rest.search(/^## /m);
    const section = end === -1 ? rest : rest.slice(0, end);
    const out: string[] = [];
    for (const line of section.split(/\r?\n/)) {
        const m = /^\|\s*\d+\s*\|\s*`([a-z][a-z0-9_]*)`/.exec(line);
        if (m) out.push(m[1] as string);
    }
    return out;
}

/** `[1.1.0]: https://…/compare/v1.0.0...v1.1.0` → `{ label, from, to }` per link definition, in file order. */
export interface CompareLink {
    readonly label: string;
    readonly from: string | null;
    readonly to: string;
    readonly line: number;
}

export function changelogCompareLinks(changelogText: string): CompareLink[] {
    const out: CompareLink[] = [];
    changelogText.split(/\r?\n/).forEach((text, i) => {
        const compare = /^\[([^\]]+)\]:\s*\S+\/compare\/(\S+?)\.\.\.(\S+)\s*$/.exec(text);
        if (compare) {
            out.push({ label: compare[1] as string, from: compare[2] as string, to: compare[3] as string, line: i + 1 });
            return;
        }
        const tag = /^\[([^\]]+)\]:\s*\S+\/releases\/tag\/(\S+)\s*$/.exec(text);
        if (tag) out.push({ label: tag[1] as string, from: null, to: tag[2] as string, line: i + 1 });
    });
    return out;
}

export interface ChangelogHeading {
    readonly label: string;
    readonly line: number;
    /** The date after the label, or null (`[Unreleased]`, or a heading without one). */
    readonly date: string | null;
    /** The character between the label and the date: an en dash in the form this family writes, or what the file has. */
    readonly separator: string | null;
}

/** The dated heading of a release, as the engine, the CLI and this server write it: an en dash before the date. */
export function changelogHeading(version: string, date: string): string {
    return `## [${version}] – ${date}`;
}

/** `## [1.1.0] – 2026-11-01` / `## [Unreleased]` headings, in file order (a hyphen or an em dash before the date is read too, and reported by the ladder). */
export function changelogHeadings(changelogText: string): ChangelogHeading[] {
    const out: ChangelogHeading[] = [];
    changelogText.split(/\r?\n/).forEach((text, i) => {
        const m = /^## \[([^\]]+)\](?:\s*([-–—])\s*(\d{4}-\d{2}-\d{2})\s*$)?/.exec(text);
        if (m) out.push({ label: m[1] as string, line: i + 1, date: m[3] ?? null, separator: m[2] ?? null });
    });
    return out;
}

export interface LadderFinding {
    readonly line: number;
    readonly message: string;
}

/**
 * The compare-link ladder: every heading has a link definition, every link
 * compares the previous heading's tag with its own, and `[Unreleased]`
 * starts at the newest released tag. The first release has a tag link.
 * A dated heading carries an en dash before its date (`## [X.Y.Z] – YYYY-MM-DD`),
 * the form the engine and pkinative-cli write and pkinative.dev reads.
 */
export function checkChangelogLadder(changelogText: string): LadderFinding[] {
    const headings = changelogHeadings(changelogText);
    const links = new Map(changelogCompareLinks(changelogText).map((l) => [l.label, l] as const));
    const out: LadderFinding[] = [];
    const released = headings.filter((h) => h.label !== 'Unreleased');
    headings.forEach((h) => {
        if (h.date !== null && h.separator !== '–') {
            out.push({ line: h.line, message: `heading [${h.label}] must read "${changelogHeading(h.label, h.date)}" — an en dash before the date, not "${h.separator ?? ''}"` });
        }
        const link = links.get(h.label);
        if (!link) {
            out.push({ line: h.line, message: `heading [${h.label}] has no link definition at the foot of the file` });
            return;
        }
        if (h.label === 'Unreleased') {
            const newest = released[0]?.label;
            if (newest !== undefined && (link.from !== `v${newest}` || link.to !== 'HEAD')) {
                out.push({ line: link.line, message: `[Unreleased] must compare v${newest}...HEAD — found ${link.from ?? '(tag link)'}...${link.to}` });
            }
            return;
        }
        const index = released.findIndex((r) => r.label === h.label);
        const previous = released[index + 1]?.label;
        if (link.to !== `v${h.label}`) out.push({ line: link.line, message: `[${h.label}] must end at v${h.label} — found ${link.to}` });
        if (previous !== undefined && link.from !== `v${previous}`) {
            out.push({ line: link.line, message: `[${h.label}] must compare v${previous}...v${h.label} — found ${link.from ?? '(tag link)'}...${link.to}` });
        }
    });
    for (const [label, link] of links) {
        if (!headings.some((h) => h.label === label)) out.push({ line: link.line, message: `link definition [${label}] has no heading` });
    }
    return out;
}

// ── Filesystem ───────────────────────────────────────────────────────

function walk(dir: string, filter: (p: string) => boolean, out: string[] = []): string[] {
    if (!existsSync(dir)) return out;
    for (const entry of readdirSync(dir).sort()) {
        if (entry === 'node_modules' || entry.startsWith('.')) continue;
        const full = join(dir, entry);
        if (statSync(full).isDirectory()) walk(full, filter, out);
        else if (filter(full)) out.push(full);
    }
    return out;
}

/** Tool names declared under `src/tools/`, keyed by their `<NAME>_NAME` constant. */
export function declaredTools(root: string): Map<string, string> {
    const out = new Map<string, string>();
    for (const file of walk(join(root, 'src', 'tools'), (p) => p.endsWith('.ts'))) {
        const pair = toolNameConstant(readFileSync(file, 'utf8'));
        if (pair) out.set(pair[0], pair[1]);
    }
    return out;
}

/** `<NAME>_TOOL` definition constants under `src/tools/`, mapped to the tool name their module declares. */
export function definedTools(root: string): Map<string, string> {
    const out = new Map<string, string>();
    for (const file of walk(join(root, 'src', 'tools'), (p) => p.endsWith('.ts'))) {
        const text = readFileSync(file, 'utf8');
        const def = toolDefinitionConstant(text);
        const pair = toolNameConstant(text);
        if (def !== null && pair !== null) out.set(def, pair[1]);
    }
    return out;
}

/** One registered tool: its name, the index of the `<X>_TOOLS` list that registers it in the registry's spread order, and its annotation class. */
export interface RegisteredTool {
    readonly name: string;
    readonly groupIndex: number;
    readonly annotation: ToolAnnotationClass | null;
}

/** The registered tools, in `TOOLS` order (the registry's spread order, then each group list, resolved through `src/tools/`). */
export function registeredTools(root: string): RegisteredTool[] {
    const toolsDir = join(root, 'src', 'tools');
    const registryPath = join(toolsDir, '_registry.ts');
    if (!existsSync(registryPath)) return [];
    const registryText = readFileSync(registryPath, 'utf8');
    const lists = toolLists(registryText);
    const modules = new Map<string, { name: string; annotation: ToolAnnotationClass | null }>();
    for (const file of walk(toolsDir, (p) => p.endsWith('.ts'))) {
        const text = readFileSync(file, 'utf8');
        if (/[\\/]_group-[^\\/]+\.ts$/.test(file)) for (const [name, ids] of toolLists(text)) lists.set(name, ids);
        const def = toolDefinitionConstant(text);
        const pair = toolNameConstant(text);
        if (def !== null && pair !== null) modules.set(def, { name: pair[1], annotation: toolAnnotationClass(text) });
    }
    const out: RegisteredTool[] = [];
    registrySpreadOrder(registryText).forEach((list, groupIndex) => {
        for (const id of lists.get(list) ?? []) {
            const module = modules.get(id);
            if (module !== undefined && !out.some((t) => t.name === module.name)) out.push({ ...module, groupIndex });
        }
    });
    return out;
}

/** The registered tool names, in `TOOLS` order. */
export function toolNames(root: string): string[] {
    return registeredTools(root).map((t) => t.name);
}

/** Every `ToolError` code emitted under `src/`, sorted. */
export function errorCodes(root: string): string[] {
    const codes = new Set<string>();
    for (const file of walk(join(root, 'src'), (p) => p.endsWith('.ts'))) {
        for (const c of toolErrorCodes(readFileSync(file, 'utf8'))) codes.add(c);
    }
    const errorsPath = join(root, 'src', 'errors.ts');
    if (existsSync(errorsPath)) for (const c of subclassErrorCodes(readFileSync(errorsPath, 'utf8'))) codes.add(c);
    return [...codes].sort();
}

function baselineEntryCount(root: string): number {
    const path = join(root, 'tests', '_fixtures', 'samples.sha256.json');
    if (!existsSync(path)) return 0;
    try {
        const parsed = JSON.parse(readFileSync(path, 'utf8')) as { entries?: Record<string, unknown> };
        return Object.keys(parsed.entries ?? {}).length;
    } catch {
        return 0;
    }
}

/** True for an engine code (`PKI_*`): one the wrapper raises itself is still the engine's, counted in the engine registry. */
export function isEngineCode(code: string): boolean {
    return code.startsWith('PKI_');
}

/**
 * The two halves of `errorCodes()`: the codes that are the server's own (the
 * `WRAPPER_CODES` table of `src/wrapper-codes.ts`, 21 at 1.0.0) and the
 * engine `PKI_*` codes a `ToolError` under `src/` is constructed with (five at
 * 1.0.0), both sorted. `verify:docs` rule `error-code-split` holds the first
 * half to the table and to `declared.wrapperCodes`.
 */
export function splitErrorCodes(codes: readonly string[]): { wrapper: string[]; engine: string[] } {
    return { wrapper: codes.filter((c) => !isEngineCode(c)), engine: codes.filter(isEngineCode) };
}

export interface DerivedCounts {
    readonly tools: number;
    readonly prompts: number;
    /** Every code a `ToolError` is constructed with under `src/`: `wrapperCodes` + `wrapperRaisedEngineCodes`. */
    readonly errorCodes: number;
    /** The `ToolError` codes that are not `PKI_*` — the server's own. */
    readonly wrapperCodes: number;
    /** The engine `PKI_*` codes the wrapper raises itself (already counted in `declared.engineErrorCodes`). */
    readonly wrapperRaisedEngineCodes: number;
    readonly envVars: number;
    readonly examples: number;
    readonly testFiles: number;
    readonly samples: number;
    readonly corpusEntries: number;
    readonly corpusConformant: number;
    readonly corpusRefused: number;
}

/** Every count is the length of a list `surfaceLists()` names, or of a walk no list carries (tests, samples, the corpus). */
export function computeDerived(root: string): DerivedCounts {
    const lists = surfaceLists(root);
    const split = splitErrorCodes(lists.errorCodes);
    return {
        tools: lists.tools.length,
        prompts: lists.prompts.length,
        errorCodes: lists.errorCodes.length,
        wrapperCodes: split.wrapper.length,
        wrapperRaisedEngineCodes: split.engine.length,
        envVars: lists.envVars.length,
        examples: lists.examples.length,
        testFiles: walk(join(root, 'tests'), (p) => p.endsWith('.test.ts')).length,
        samples: baselineEntryCount(root),
        corpusEntries: CORPUS.length,
        corpusConformant: CONFORMANT.length,
        corpusRefused: REFUSED.length,
    };
}

// ── The release surface (docs/assets/surface.json) ───────────────────

export const SURFACE_REL = 'docs/assets/surface.json';
export const SURFACE_SCHEMA = 'https://pkinative.dev/schema/surface/1.json';
export const SURFACE_PACKAGE = 'pkinative-mcp';
/** The committed structural fingerprint of `tools/list` (`scripts/tool-shape.ts --write`): the source of each tool's inputs. */
export const TOOL_SHAPE_REL = 'tests/_fixtures/tool-shape.json';
const ECOSYSTEM_REL = 'docs/assets/ecosystem.json';

/** The frozen fingerprint of a published catalogue: `tests/_fixtures/tool-shape.v1.0.0.json`. */
export function frozenShapeRel(version: string): string {
    return `tests/_fixtures/tool-shape.v${version}.json`;
}

function readOr(root: string, rel: string): string | null {
    const path = join(root, ...rel.split('/'));
    return existsSync(path) && statSync(path).isFile() ? readFileSync(path, 'utf8') : null;
}

function jsonOr(root: string, rel: string): Record<string, unknown> | null {
    const text = readOr(root, rel);
    if (text === null) return null;
    try {
        const parsed: unknown = JSON.parse(text);
        return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
    } catch {
        return null;
    }
}

const record = (value: unknown): Record<string, unknown> => (value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {});
const stringOr = (value: unknown): string | null => (typeof value === 'string' ? value : null);
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((x): x is string => typeof x === 'string') : []);

function compareVersions(a: string, b: string): number {
    const pa = a.split('.').map(Number);
    const pb = b.split('.').map(Number);
    for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
    return 0;
}

/** The highest `tool-shape.v<version>.json` frozen strictly below `version` — the previous published catalogue — or null. */
export function previousFrozenVersion(root: string, version: string): string | null {
    const dir = join(root, 'tests', '_fixtures');
    if (!existsSync(dir)) return null;
    let best: string | null = null;
    for (const file of readdirSync(dir)) {
        const v = /^tool-shape\.v(\d+\.\d+\.\d+)\.json$/.exec(file)?.[1];
        if (v === undefined || compareVersions(v, version) >= 0) continue;
        if (best === null || compareVersions(v, best) > 0) best = v;
    }
    return best;
}

/** The previous surface the frozen fingerprint of `version` gives, or null when that release froze none. */
export function frozenPreviousSurface(root: string, version: string): PreviousSurface | null {
    const text = readOr(root, frozenShapeRel(version));
    return text === null ? null : previousSurfaceOfShape(text);
}

/** The lists of the surface, in the order the file states them. Every count the docs quote about the surface is one of these lengths. */
export type SurfaceLists = {
    readonly tools: string[];
    readonly prompts: string[];
    readonly resourceTemplates: string[];
    readonly envVars: string[];
    /** Every `ToolError` code under `src/`, sorted (`derived.errorCodes`). */
    readonly errorCodes: string[];
    /** The `WRAPPER_CODES` table of `src/wrapper-codes.ts`, in table order — the codes that are the server's own. */
    readonly wrapperCodes: string[];
    readonly transports: string[];
    readonly legacyRevisions: string[];
    readonly examples: string[];
};

export function surfaceLists(root: string): SurfaceLists {
    const serverText = readOr(root, 'src/server.ts');
    const serverJson = readOr(root, 'server.json');
    const resources = readOr(root, 'src/resources.ts');
    const wrapper = readOr(root, 'src/wrapper-codes.ts');
    const examplesDir = join(root, 'examples');
    const fromServerJson = <T>(fn: (text: string) => T[]): T[] => {
        if (serverJson === null) return [];
        try {
            return fn(serverJson);
        } catch {
            return []; // verify:docs rule manifest-shape reports invalid JSON
        }
    };
    return {
        tools: toolNames(root),
        prompts: serverText === null ? [] : promptNames(serverText),
        resourceTemplates: resources === null ? [] : resourceTemplates(resources),
        envVars: fromServerJson(serverJsonEnvVarNames),
        errorCodes: errorCodes(root),
        wrapperCodes: wrapper === null ? [] : wrapperCodes(wrapper),
        transports: fromServerJson(transportsOf),
        legacyRevisions: strings(record(jsonOr(root, ECOSYSTEM_REL)?.['declared'])['legacyRevisions']),
        examples: walk(examplesDir, (p) => p.endsWith('.json')).map((p) => relative(examplesDir, p).replace(/\\/g, '/')),
    };
}

export interface SurfaceTool {
    readonly name: string;
    /** The label of the tool's group (`derived.toolGroups` of the manifest, in the registry's spread order), or null when the manifest has none. */
    readonly group: string | null;
    readonly annotation: ToolAnnotationClass | null;
    /** The top-level properties of the input schema, in schema order. */
    readonly inputs: readonly string[];
}

/** `docs/assets/surface.json`: the envelope of the satellite surface contract, with the lists and structured items of an MCP server. */
export interface SatelliteSurface {
    readonly $schema: string;
    readonly kind: 'satellite-surface';
    readonly package: string;
    readonly version: string;
    /** The previous release (`1.0.0`), or null for a first one. */
    readonly previous: string | null;
    /** The day the tag is made (`--date` of release-prepare), not the day the release was prepared. */
    readonly releasedOn: string | null;
    readonly engine: { readonly pin: string | null; readonly pinField: 'dependencies' | 'peerDependencies' | null; readonly minimum: string | null };
    readonly runtime: { readonly node: string | null };
    readonly lists: SurfaceLists;
    readonly structured: {
        readonly tools: SurfaceTool[];
        readonly envVars: EnvVarEntry[];
        readonly mcpRevision?: string;
        readonly registryName?: string;
        readonly toolApiVersion?: string;
        readonly toolsListBytes?: number;
        readonly instructionsBytes?: number;
    };
    /** The list lengths, plus `readOnlyTools`, `writingTools` and `producingTools`. */
    readonly counts: Record<string, number>;
    readonly delta: SurfaceDelta;
    /** The counts of the engine-export reach matrix (`src/data/pkinative/core-exports.json`). */
    readonly engineCoverage: Record<string, number>;
    /** The release note's `## Downstream integration notes`, one entry per bullet. */
    readonly ledger: Array<{ readonly id: string; readonly summary: string }>;
    readonly docs: { readonly llms: string; readonly agentContract: string | null; readonly knowledgeBase: string | null };
    /** What the tree could not establish, `<key>: <why>` — absent when there is nothing to name. */
    readonly unverified?: string[];
}

/** The release-time facts no source file states: they are inputs, kept from the committed file between two releases. */
export interface SurfaceRelease {
    readonly releasedOn?: string | null;
    readonly previous?: string | null;
    /** The previous release's surface, for the delta; null for a first release. */
    readonly previousSurface?: PreviousSurface | null;
    /** A delta to state as it is, instead of computing one (the `surface-sync` rule: a shallow checkout has no previous tag). */
    readonly delta?: SurfaceDelta;
    /** With `delta`: the `delta: …` entry of `unverified` that came with it, or null. */
    readonly deltaNote?: string | null;
}

/**
 * The surface of the tree at `root`. Everything is read from the files the
 * server is built from; the two sizes only the built catalogue can measure
 * (`toolsListBytes`, `instructionsBytes`) and the protocol revisions the SDK
 * answers come from `declared` of `docs/assets/ecosystem.json`, and each
 * tool's inputs from the committed tool-shape fingerprint — no build needed.
 */
export function computeSurface(root: string, release: SurfaceRelease = {}): SatelliteSurface {
    const pkg = jsonOr(root, 'package.json') ?? {};
    const serverJson = readOr(root, 'server.json');
    const versionTs = readOr(root, 'src/version.ts');
    const eco = jsonOr(root, ECOSYSTEM_REL) ?? {};
    const declared = record(eco['declared']);
    const groupLabels = Object.keys(record(record(eco['derived'])['toolGroups']));
    const lists = surfaceLists(root);
    const unverified: string[] = [];

    const shapeText = readOr(root, TOOL_SHAPE_REL);
    const inputs = new Map((shapeText === null ? [] : toolShapeTools(shapeText)).map((t) => [t.name, t.inputs] as const));
    const tools: SurfaceTool[] = registeredTools(root).map((t) => ({ name: t.name, group: groupLabels[t.groupIndex] ?? null, annotation: t.annotation, inputs: [...(inputs.get(t.name) ?? [])] }));
    const noInputs = tools.filter((t) => !inputs.has(t.name)).map((t) => t.name);
    if (noInputs.length > 0) {
        unverified.push(`toolInputs: ${TOOL_SHAPE_REL} has no entry for ${noInputs.join(', ')} — refresh it (npm run build, npx tsx scripts/tool-shape.ts --write), then npx tsx scripts/build-surface.ts --write`);
    }

    let envVars: EnvVarEntry[] = [];
    let registryName: string | null = null;
    if (serverJson !== null) {
        try {
            envVars = serverJsonEnvVars(serverJson);
            registryName = stringOr((JSON.parse(serverJson) as { name?: unknown }).name);
        } catch {
            // verify:docs rule manifest-shape reports invalid JSON
        }
    }
    const mcpRevision = stringOr(declared['mcpRevision']);
    const apiVersion = versionTs === null ? null : toolApiVersion(versionTs);
    const number = (key: string): number | null => (typeof declared[key] === 'number' ? (declared[key] as number) : null);
    const toolsListBytes = number('toolsListBytes');
    const instructionsBytes = number('instructionsBytes');

    const count = (annotation: ToolAnnotationClass): number => tools.filter((t) => t.annotation === annotation).length;
    const counts: Record<string, number> = Object.fromEntries(Object.entries(lists).map(([key, items]) => [key, items.length]));
    counts['readOnlyTools'] = count('readOnly');
    counts['writingTools'] = count('writes');
    counts['producingTools'] = count('produces');

    const version = stringOr(pkg['version']) ?? '0.0.0';
    const dependency = stringOr(record(pkg['dependencies'])['pkinative']);
    const peer = stringOr(record(pkg['peerDependencies'])['pkinative']);
    const pin = dependency ?? peer;
    const previous = release.previous ?? null;
    const previousSurface = previous === null ? null : release.previousSurface ?? null;
    // A delta says only what the previous surface lets it say: a list that surface does not state is named, never read as unchanged.
    let deltaNote = release.deltaNote ?? null;
    if (release.delta === undefined) {
        const unstated = previousSurface === null ? [] : Object.keys(lists).filter((key) => previousSurface.lists[key] === undefined);
        if (previous !== null && previousSurface === null) deltaNote = `delta: no surface and no frozen tool shape of ${previous} to compare with — nothing is stated`;
        else deltaNote = unstated.length === 0 ? null : `delta: ${previous ?? '?'} is compared through its frozen tool shape, which states tools and inputs only — not compared: ${unstated.join(', ')}`;
    }
    if (deltaNote !== null) unverified.push(deltaNote);
    const coverage = Object.fromEntries(Object.entries(record((jsonOr(root, 'src/data/pkinative/core-exports.json') ?? {})['counts'])).filter((e): e is [string, number] => typeof e[1] === 'number'));
    const note = readOr(root, `release-notes/v${version}.md`);

    return {
        $schema: SURFACE_SCHEMA,
        kind: 'satellite-surface',
        package: SURFACE_PACKAGE,
        version,
        previous,
        releasedOn: release.releasedOn ?? null,
        engine: { pin, pinField: dependency !== null ? 'dependencies' : peer !== null ? 'peerDependencies' : null, minimum: pin === null ? null : /(\d+\.\d+\.\d+)/.exec(pin)?.[1] ?? null },
        runtime: { node: stringOr(record(pkg['engines'])['node']) },
        lists,
        structured: {
            tools,
            envVars,
            ...(mcpRevision === null ? {} : { mcpRevision }),
            ...(registryName === null ? {} : { registryName }),
            ...(apiVersion === null ? {} : { toolApiVersion: apiVersion }),
            ...(toolsListBytes === null ? {} : { toolsListBytes }),
            ...(instructionsBytes === null ? {} : { instructionsBytes }),
        },
        counts,
        delta: release.delta ?? surfaceDelta(previousSurface, lists, tools),
        engineCoverage: coverage,
        ledger: (note === null ? [] : ledgerOf(note)).map((summary, i) => ({ id: `M${i + 1}`, summary })),
        docs: {
            llms: `https://raw.githubusercontent.com/Nizoka/${SURFACE_PACKAGE}/main/llms.txt`,
            agentContract: readOr(root, 'docs/AGENT_CONTRACT.md') === null ? null : 'docs/AGENT_CONTRACT.md',
            knowledgeBase: readOr(root, 'docs/KNOWLEDGE_BASE.md') === null ? null : 'docs/KNOWLEDGE_BASE.md',
        },
        ...(unverified.length === 0 ? {} : { unverified }),
    };
}

/** The exact text of `docs/assets/surface.json` for a surface. */
export function serialiseSurface(surface: SatelliteSurface): string {
    return `${JSON.stringify(surface, null, 2)}\n`;
}

/**
 * The `surface-sync` rule: the committed file equals a fresh computation.
 * The release-time facts (`releasedOn`, `previous`) are the committed file's
 * own, and so is the delta — the previous release's `surface.json` lives at
 * its tag, which a shallow checkout does not hold. What the tree can always
 * recompute is checked: when the previous release froze a tool shape, the
 * `tools` and `inputs:<tool>` entries of the delta must be the ones it gives.
 */
export function surfaceSyncFindings(root: string): string[] {
    const fix = 'run npx tsx scripts/build-surface.ts --write';
    const committedText = readOr(root, SURFACE_REL);
    if (committedText === null) return [`missing — the release states its surface in this file (${fix})`];
    let committed: { releasedOn?: unknown; previous?: unknown; delta?: unknown; unverified?: unknown };
    try {
        committed = JSON.parse(committedText) as typeof committed;
    } catch (err) {
        return [`not valid JSON — ${(err as Error).message}`];
    }
    const delta = record(committed.delta) as SurfaceDelta;
    const previous = stringOr(committed.previous);
    const deltaNote = strings(committed.unverified).find((u) => u.startsWith('delta:')) ?? null;
    const fresh = computeSurface(root, { releasedOn: stringOr(committed.releasedOn), previous, delta, deltaNote });
    const freshText = serialiseSurface(fresh);
    const out: string[] = [];
    if (freshText !== committedText.replace(/\r\n/g, '\n')) {
        const a = JSON.parse(freshText) as Record<string, unknown>;
        const b = committed as Record<string, unknown>;
        const stale = Object.keys({ ...a, ...b }).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
        out.push(`is stale (${stale.length > 0 ? stale.join(', ') : 'formatting'}) — it must equal a fresh computeSurface(): ${fix}`);
    }
    const frozen = previous === null ? null : frozenPreviousSurface(root, previous);
    if (frozen !== null) {
        const expected = shapeDeltaOf(surfaceDelta(frozen, fresh.lists, fresh.structured.tools));
        if (JSON.stringify(shapeDeltaOf(delta)) !== JSON.stringify(expected)) {
            out.push(`delta does not state the tools and inputs added since ${frozenShapeRel(previous as string)}: ${fix}`);
        }
    }
    return out;
}
