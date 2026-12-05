/**
 * Architecture: the dependency rule of `src/`. A tool module
 * (`src/tools/<name>.ts`) imports the shared modules of `src/` and the
 * underscore plumbing of `src/tools/` (`_definition`, `_shared`, `_registry`,
 * `_group-*`), never another tool: what two tools share lives in a
 * domain-named module under `src/` (certificates, cms, ocsp, views, …).
 * A shared module never reaches into `src/tools/`, save the exceptions below.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(ROOT, 'src');
const TOOLS = path.join(SRC, 'tools');

/** Modules outside `src/tools/` allowed to import from it, each with its reason. */
const TOOLS_IMPORTERS: Readonly<Record<string, string>> = {
    'server.ts': 'the dispatcher: it serves the catalogue of src/tools/_registry.ts',
};

function walk(dir: string, out: string[] = []): string[] {
    for (const entry of readdirSync(dir)) {
        const full = path.join(dir, entry);
        if (statSync(full).isDirectory()) walk(full, out);
        else if (entry.endsWith('.ts')) out.push(full);
    }
    return out;
}

/** The files a module imports or re-exports by a relative specifier (static, side-effect or dynamic), resolved. */
function relativeImports(file: string): string[] {
    const text = readFileSync(file, 'utf8');
    const specifiers = [...text.matchAll(/(?:\bfrom\s+|\bimport\s*\(?\s*)'(\.{1,2}\/[^']+)'/g)].map((m) => m[1] as string);
    return specifiers.map((s) => path.resolve(path.dirname(file), s));
}

const isUnderscore = (file: string): boolean => path.basename(file).startsWith('_');
const inTools = (file: string): boolean => path.dirname(file) === TOOLS;
const rel = (file: string): string => path.relative(SRC, file).split(path.sep).join('/');

describe('architecture', () => {
    it('the dependency rule: a tool module imports no other tool module', () => {
        const toolModules = readdirSync(TOOLS).filter((n) => n.endsWith('.ts')).map((n) => path.join(TOOLS, n)).filter((f) => !isUnderscore(f));
        expect(toolModules.length).toBeGreaterThan(0);
        const violations = toolModules.flatMap((file) => relativeImports(file)
            .filter((target) => inTools(target) && !isUnderscore(target))
            .map((target) => `${rel(file)} -> ${rel(target)}`));
        expect(violations).toEqual([]);
    });

    it('the dependency rule: no shared module imports from src/tools/, save the listed exceptions', () => {
        const shared = walk(SRC).filter((f) => !f.startsWith(TOOLS + path.sep));
        const importers = shared.filter((file) => relativeImports(file).some((target) => target.startsWith(TOOLS + path.sep)));
        const violations = importers.map(rel).filter((name) => !Object.hasOwn(TOOLS_IMPORTERS, name));
        expect(violations).toEqual([]);
        for (const name of Object.keys(TOOLS_IMPORTERS)) expect(importers.map(rel), `${name} is listed but no longer imports src/tools/`).toContain(name);
    });
});
