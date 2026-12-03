import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
    isSemver,
    isIsoDate,
    todayUtc,
    stripTag,
    minorLine,
    bumpJsonVersion,
    bumpLockVersion,
    engineVersion,
    bumpVersionTs,
    bumpServerJson,
    bumpManifest,
    restampVerifiedOn,
    bumpCitation,
    bumpSecurityTable,
    bumpReadmeEngineBadge,
    bumpCurrentRelease,
    scaffoldFromTemplate,
    stampChangelog,
    enginePin,
    parseSiblings,
    bumpEngineRow,
    bumpCliRow,
    parseArgs,
    main,
} from '../../scripts/release-prepare.js';
import { checkChangelogLadder, surfaceSyncFindings } from '../../scripts/lib/mcp-surface.js';

// The pure half of scripts/release-prepare.ts: every edit is a targeted regex
// on the one field it owns, and these fixtures pin exactly which text each
// one may and may not touch. The last block runs main() against a sandbox
// tree (no git: --previous is passed).

describe('release-prepare: helpers', () => {
    it('accepts plain semver triples only', () => {
        expect(isSemver('1.0.0')).toBe(true);
        expect(isSemver('v1.0.0')).toBe(false);
        expect(isSemver('1.0')).toBe(false);
        expect(isSemver('1.0.0-rc.1')).toBe(false);
    });

    it('validates ISO dates and formats today in UTC', () => {
        expect(isIsoDate('2026-10-13')).toBe(true);
        expect(isIsoDate('13/10/2026')).toBe(false);
        expect(isIsoDate('2026-13-45')).toBe(false);
        expect(todayUtc(new Date(Date.UTC(2026, 9, 13, 23, 59)))).toBe('2026-10-13');
    });

    it('strips the tag prefix and derives the minor line', () => {
        expect(stripTag('v1.0.0')).toBe('1.0.0');
        expect(stripTag('1.0.0')).toBe('1.0.0');
        expect(minorLine('1.7.3')).toBe('1.7');
        expect(minorLine('2.0.0')).toBe('2.0');
    });
});

describe('release-prepare: package manifests', () => {
    const PKG = '{\n    "name": "pkinative-mcp",\n    "version": "1.0.0",\n    "dependencies": {\n        "pkinative": "^1.0.0"\n    },\n    "devDependencies": {\n        "tsx": {\n            "version": "4.0.0"\n        }\n    }\n}\n';

    it('bumps the top-level version and nothing nested', () => {
        const r = bumpJsonVersion(PKG, '1.1.0');
        expect(r.matched).toBe(1);
        expect(r.text).toContain('    "version": "1.1.0",');
        expect(r.text).toContain('            "version": "4.0.0"');
        expect(r.text).not.toContain('"version": "1.0.0"');
    });

    it('reports matched=1 with unchanged text when already at the version', () => {
        const r = bumpJsonVersion(PKG.replace('"version": "1.0.0"', '"version": "1.1.0"'), '1.1.0');
        expect(r.matched).toBe(1);
        expect(r.text).toBe(PKG.replace('"version": "1.0.0"', '"version": "1.1.0"'));
    });

    it('reports matched=0 when there is no top-level version', () => {
        expect(bumpJsonVersion('{\n  "name": "x"\n}\n', '1.1.0').matched).toBe(0);
    });

    it('bumps the lockfile root and packages[""] but no dependency — at the four-space indent this repository uses', () => {
        const LOCK =
            '{\n    "name": "pkinative-mcp",\n    "version": "1.0.0",\n    "lockfileVersion": 3,\n    "packages": {\n        "": {\n            "name": "pkinative-mcp",\n            "version": "1.0.0",\n            "bin": {\n                "x": "y"\n            }\n        },\n        "node_modules/a": {\n            "version": "1.0.0"\n        }\n    }\n}\n';
        const r = bumpLockVersion(LOCK, '1.1.0');
        expect(r.matched).toBe(2);
        expect(r.text.match(/"version": "1\.1\.0"/g)).toHaveLength(2);
        expect(r.text).toContain('"node_modules/a": {\n            "version": "1.0.0"');
    });

    it('reads the pkinative dependency floor as the engine version', () => {
        expect(engineVersion(PKG)).toBe('1.0.0');
        expect(engineVersion(PKG.replace('^1.0.0', '~1.0.2'))).toBe('1.0.2');
        expect(engineVersion('{ "devDependencies": { "pkinative": "^1.0.0" } }')).toBeNull();
    });
});

describe('release-prepare: the version lock-step', () => {
    it('bumps the version constant of src/version.ts and nothing else', () => {
        const ts = "/** Kept in lock-step with package.json 1.0.0. */\nexport const PKINATIVE_MCP_VERSION = '1.0.0';\nexport const TOOL_API_VERSION = '1.0.0';\n";
        const r = bumpVersionTs(ts, '1.1.0');
        expect(r.matched).toBe(1);
        expect(r.text).toContain("export const PKINATIVE_MCP_VERSION = '1.1.0';");
        expect(r.text).toContain("export const TOOL_API_VERSION = '1.0.0';");
        expect(r.text).toContain('package.json 1.0.0');
        expect(bumpVersionTs('export const OTHER = 1;', '1.1.0').matched).toBe(0);
    });

    it('bumps both versions of server.json and leaves the schema date and the runtime hint alone', () => {
        const server =
            '{\n  "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",\n  "name": "io.github.Nizoka/pkinative-mcp",\n  "version": "1.0.0",\n  "packages": [\n    {\n      "registryType": "npm",\n      "identifier": "pkinative-mcp",\n      "version": "1.0.0",\n      "runtimeHint": "npx"\n    }\n  ]\n}\n';
        const r = bumpServerJson(server, '1.1.0');
        expect(r.matched).toBe(2);
        expect(r.text.match(/"version": "1\.1\.0"/g)).toHaveLength(2);
        expect(r.text).toContain('schemas/2025-12-11/server.schema.json');
        expect(bumpServerJson('{ "name": "x" }', '1.1.0').matched).toBe(0);
    });
});

describe('release-prepare: ecosystem manifest and stamps', () => {
    const MANIFEST =
        '{\n  "$comment": "x",\n  "verifiedOn": "2026-10-13",\n  "packages": {\n    "pkinative-mcp": {\n      "version": "1.0.0",\n      "pin": null\n    },\n    "pkinative": {\n      "version": "1.0.0"\n    }\n  }\n}\n';

    it('bumps only the pkinative-mcp package version and the verifiedOn date', () => {
        const r = bumpManifest(MANIFEST, '1.1.0', '2026-11-01');
        expect(r.matched).toBe(2);
        expect(r.text).toContain('"verifiedOn": "2026-11-01"');
        expect(r.text).toContain('"pkinative-mcp": {\n      "version": "1.1.0"');
        expect(r.text).toContain('"pkinative": {\n      "version": "1.0.0"');
    });

    it('re-stamps the prose and JSON forms of the verified-on marker', () => {
        const prose = restampVerifiedOn('_Verified on 2026-10-13 against the source tree._', '2026-11-01');
        expect(prose.matched).toBe(1);
        expect(prose.text).toBe('_Verified on 2026-11-01 against the source tree._');
        const json = restampVerifiedOn('{\n  "verifiedOn": "2026-10-13",\n  "x": 1\n}', '2026-11-01');
        expect(json.text).toContain('"verifiedOn": "2026-11-01"');
        expect(restampVerifiedOn('no stamp here', '2026-11-01').matched).toBe(0);
    });
});

describe('release-prepare: CITATION.cff', () => {
    const CFF = 'cff-version: 1.2.0\ntitle: "pkinative-mcp"\nlicense: MIT\nversion: 1.0.0\nkeywords:\n  - pki\n';

    it('bumps version, never cff-version, and adds date-released when absent', () => {
        const r = bumpCitation(CFF, '1.1.0', '2026-11-01');
        expect(r.matched).toBe(2);
        expect(r.text).toContain('cff-version: 1.2.0\n');
        expect(r.text).toContain('license: MIT\nversion: 1.1.0\ndate-released: 2026-11-01\nkeywords:');
    });

    it('rewrites an existing date-released in place, keeping its quoting style', () => {
        const quoted = bumpCitation(CFF.replace('version: 1.0.0\n', 'version: 1.0.0\ndate-released: "2026-10-13"\n'), '1.1.0', '2026-11-01');
        expect(quoted.matched).toBe(2);
        expect(quoted.text).toContain('version: 1.1.0\ndate-released: "2026-11-01"\n');
        expect(quoted.text.match(/date-released/g)).toHaveLength(1);
        const bare = bumpCitation(CFF.replace('version: 1.0.0\n', 'version: 1.0.0\ndate-released: 2026-10-13\n'), '1.1.0', '2026-11-01');
        expect(bare.text).toContain('date-released: 2026-11-01\n');
    });

    it('reports matched=0 on a file without a version key', () => {
        expect(bumpCitation('cff-version: 1.2.0\ntitle: x\n', '1.1.0', '2026-11-01').matched).toBe(0);
    });
});

describe('release-prepare: SECURITY.md table', () => {
    const TABLE =
        '## Supported Versions\n\n| Version  | Supported          |\n| -------- | ------------------ |\n| `1.0.x`  | :white_check_mark: |\n| `< 1.0`  | :x:                |\n\n## Reporting\n';

    it('moves the supported line and the cut-off to the new minor', () => {
        const r = bumpSecurityTable(TABLE, '1.1.0');
        expect(r.matched).toBe(1);
        expect(r.text).toContain('| `1.1.x`  | :white_check_mark: |\n| `< 1.1`  | :x:                |');
        expect(r.text).not.toContain('1.0');
    });

    it('leaves the table alone on a patch release', () => {
        const r = bumpSecurityTable(TABLE, '1.0.4');
        expect(r.matched).toBe(1);
        expect(r.text).toBe(TABLE);
    });

    it('reports matched=0 when the table shape is unrecognised', () => {
        expect(bumpSecurityTable('| 1.0 | yes |\n', '1.1.0').matched).toBe(0);
    });
});

describe('release-prepare: README badge and llms.txt', () => {
    it('moves the engine badge to the minor line of the dependency floor', () => {
        const readme = '[![pkinative](https://img.shields.io/badge/pkinative-1.0-0a7e8c.svg)](https://github.com/Nizoka/pkinative)\n[![MCP](https://img.shields.io/badge/MCP-2026--07--28-6f42c1.svg)](x)\n';
        const r = bumpReadmeEngineBadge(readme, '1.1.0');
        expect(r.matched).toBe(1);
        expect(r.text).toContain('badge/pkinative-1.1-0a7e8c.svg');
        expect(r.text).toContain('badge/MCP-2026--07--28-6f42c1.svg');
        expect(bumpReadmeEngineBadge('# nothing', '1.1.0').matched).toBe(0);
        // The badge is matched as a whole URL at a Markdown boundary: a look-alike under another host is left alone.
        expect(bumpReadmeEngineBadge('[![x](https://evil.example/img.shields.io/badge/pkinative-1.0-0a7e8c.svg)](x)\n', '1.1.0').matched).toBe(0);
        expect(bumpReadmeEngineBadge('see img.shields.io/badge/pkinative-1.0-0a7e8c.svg\n', '1.1.0').matched).toBe(0);
        expect(bumpReadmeEngineBadge('https://img.shields.io/badge/pkinative-1.0-0a7e8c.svg', '1.1.0').text).toBe('https://img.shields.io/badge/pkinative-1.1-0a7e8c.svg');
    });

    it('bumps the Current release line, bold or plain', () => {
        expect(bumpCurrentRelease('Current release: 1.0.0 (on pkinative 1.0.0)\n', '1.1.0').text).toBe('Current release: 1.1.0 (on pkinative 1.0.0)\n');
        expect(bumpCurrentRelease('Current release: **1.0.0** (on pkinative 1.0.0).', '1.1.0').text).toBe('Current release: **1.1.0** (on pkinative 1.0.0).');
        expect(bumpCurrentRelease('Current version: v1.0.0', '1.1.0').text).toBe('Current version: v1.1.0');
        expect(bumpCurrentRelease('no line', '1.1.0').matched).toBe(0);
    });
});

describe('release-prepare: scaffolds', () => {
    const TEMPLATE = [
        '# Release Notes Template',
        '',
        '```markdown',
        '# pkinative-mcp vX.Y.Z',
        '',
        '_Released YYYY-MM-DD_',
        '',
        '## Install',
        '',
        '\\`\\`\\`bash',
        'npm install -g pkinative-mcp@X.Y.Z',
        '\\`\\`\\`',
        '',
        'Drop-in replacement for vX.Y.Z-1.',
        '- [Full diff](https://github.com/Nizoka/pkinative-mcp/compare/vX.Y.Z-1...vX.Y.Z)',
        '```',
        '',
        '## Conventions',
    ].join('\n');

    it('extracts the fenced block, resolves the placeholders and unescapes the fences', () => {
        const note = scaffoldFromTemplate(TEMPLATE, '1.1.0', '2026-11-01', 'v1.0.0');
        expect(note).toBe(
            [
                '# pkinative-mcp v1.1.0',
                '',
                '_Released 2026-11-01_',
                '',
                '## Install',
                '',
                '```bash',
                'npm install -g pkinative-mcp@1.1.0',
                '```',
                '',
                'Drop-in replacement for v1.0.0.',
                '- [Full diff](https://github.com/Nizoka/pkinative-mcp/compare/v1.0.0...v1.1.0)',
                '',
            ].join('\n'),
        );
    });

    it('refuses a template without a markdown block, naming it', () => {
        expect(() => scaffoldFromTemplate('# nothing here', '1.1.0', '2026-11-01', 'v1.0.0', '.github/drafts/TEMPLATE.md')).toThrow(/TEMPLATE\.md has no/);
    });
});

describe('release-prepare: the CHANGELOG heading (issue 29)', () => {
    const REPO = 'https://github.com/Nizoka/pkinative-mcp';
    const BEFORE = [
        '# Changelog', '', '## [Unreleased]', '', '- **feat(tools):** a new tool.', '', '## [1.0.0] – 2026-10-17', '', '- the first release.', '',
        `[Unreleased]: ${REPO}/compare/v1.0.0...HEAD`,
        `[1.0.0]: ${REPO}/releases/tag/v1.0.0`,
        '',
    ].join('\n');

    it('opens the release under [Unreleased] in the en-dash form, and extends the compare ladder', () => {
        const r = stampChangelog(BEFORE, '1.1.0', '2026-12-05', 'v1.0.0');
        expect(r.matched).toBe(1);
        expect(r.text).toBe([
            '# Changelog', '', '## [Unreleased]', '', '## [1.1.0] – 2026-12-05', '', '- **feat(tools):** a new tool.', '', '## [1.0.0] – 2026-10-17', '', '- the first release.', '',
            `[Unreleased]: ${REPO}/compare/v1.1.0...HEAD`,
            `[1.1.0]: ${REPO}/compare/v1.0.0...v1.1.0`,
            `[1.0.0]: ${REPO}/releases/tag/v1.0.0`,
            '',
        ].join('\n'));
        expect(checkChangelogLadder(r.text)).toEqual([]);
        // A second run changes nothing.
        expect(stampChangelog(r.text, '1.1.0', '2026-12-05', 'v1.0.0')).toEqual({ text: r.text, matched: 1 });
    });

    it('restamps a heading written by hand — a hyphen, another day — and keeps its link', () => {
        const byHand = stampChangelog(BEFORE, '1.1.0', '2026-12-05', 'v1.0.0').text.replace('## [1.1.0] – 2026-12-05', '## [1.1.0] - 2026-11-30');
        expect(checkChangelogLadder(byHand).map((f) => f.message)).toEqual([expect.stringContaining('an en dash before the date')]);
        const r = stampChangelog(byHand, '1.1.0', '2026-12-05', 'v1.0.0');
        expect(r.text).toContain('## [1.1.0] – 2026-12-05');
        expect(r.text).not.toContain('2026-11-30');
        expect(r.text.match(/^\[1\.1\.0\]:/gm)).toHaveLength(1);
        expect(checkChangelogLadder(r.text)).toEqual([]);
    });

    it('keeps CRLF line endings, and reports matched=0 on a file with neither heading', () => {
        const crlf = stampChangelog(BEFORE.replace(/\n/g, '\r\n'), '1.1.0', '2026-12-05', 'v1.0.0').text;
        expect(crlf).toContain('## [Unreleased]\r\n\r\n## [1.1.0] – 2026-12-05\r\n');
        expect(crlf).toContain(`HEAD\r\n[1.1.0]: ${REPO}/compare/v1.0.0...v1.1.0\r\n`);
        expect(/[^\r]\n/.test(crlf)).toBe(false);
        expect(stampChangelog('# Changelog\n\nnothing yet\n', '1.1.0', '2026-12-05', 'v1.0.0')).toEqual({ text: '# Changelog\n\nnothing yet\n', matched: 0 });
    });
});

describe('release-prepare: the sibling rows of the manifest (issue 29)', () => {
    const MANIFEST = [
        '{',
        '  "packages": {',
        '    "pkinative-mcp": {',
        '      "version": "1.1.0",',
        '      "pinField": null,',
        '      "pin": null',
        '    },',
        '    "pkinative": {',
        '      "version": "1.0.0",',
        '      "pinField": "dependencies",',
        '      "pin": "^1.0.0",',
        '      "repo": "https://github.com/Nizoka/pkinative"',
        '    },',
        '    "pkinative-cli": {',
        '      "version": "1.0.0",',
        '      "pinField": null,',
        '      "pin": null',
        '    }',
        '  },',
        '  "declared": {',
        '    "cliCommandGroups": 18,',
        '    "cliInvocations": 53',
        '  }',
        '}',
        '',
    ].join('\n');
    const ENGINE = JSON.stringify({ packages: { pkinative: { version: '1.1.0' }, 'pkinative-mcp': { version: '1.0.0' } } });
    const CLI = JSON.stringify({ package: 'pkinative-cli', version: '1.1.0', counts: { commands: 19, invocations: 57 } });

    it('reads what each neighbouring checkout says about itself, and nothing from a file that is absent or is not the one expected', () => {
        expect(parseSiblings(ENGINE, CLI)).toEqual({ engineVersion: '1.1.0', cli: { version: '1.1.0', commands: 19, invocations: 57 } });
        expect(parseSiblings(null, null)).toEqual({ engineVersion: null, cli: null });
        expect(parseSiblings('not json', '[]')).toEqual({ engineVersion: null, cli: null });
        expect(parseSiblings('{"packages":{"pkinative":{"version":"next"}}}', JSON.stringify({ package: 'pkinative-mcp', version: '1.1.0' }))).toEqual({ engineVersion: null, cli: null });
        expect(parseSiblings(null, JSON.stringify({ package: 'pkinative-cli', version: '1.1.0' })).cli).toEqual({ version: '1.1.0', commands: null, invocations: null });
        expect(enginePin('{\n    "dependencies": {\n        "pkinative": "^1.1.0",\n        "zod": "^4.2.0"\n    }\n}')).toBe('^1.1.0');
        expect(enginePin('{ "devDependencies": { "pkinative": "^1.1.0" } }')).toBeNull();
    });

    it('moves the engine row (version and pin) and nothing of the two other rows', () => {
        const r = bumpEngineRow(MANIFEST, '1.1.0', '^1.1.0');
        expect(r.matched).toBe(1);
        const parsed = JSON.parse(r.text) as { packages: Record<string, { version: string; pin: string | null }> };
        expect(parsed.packages['pkinative']).toMatchObject({ version: '1.1.0', pin: '^1.1.0' });
        expect(parsed.packages['pkinative-mcp']).toMatchObject({ version: '1.1.0', pin: null });
        expect(parsed.packages['pkinative-cli']).toMatchObject({ version: '1.0.0', pin: null });
        expect(bumpEngineRow(r.text, '1.1.0', '^1.1.0')).toEqual({ text: r.text, matched: 1 });
        expect(bumpEngineRow('{ "packages": {} }', '1.1.0', '^1.1.0').matched).toBe(0);
    });

    it('moves the CLI row and the two CLI counts, keeping a count the surface does not state', () => {
        const r = bumpCliRow(MANIFEST, { version: '1.1.0', commands: 19, invocations: 57 });
        expect(r.matched).toBe(1);
        const parsed = JSON.parse(r.text) as { packages: Record<string, { version: string; pin: string | null }>; declared: Record<string, number> };
        expect(parsed.packages['pkinative-cli']).toMatchObject({ version: '1.1.0', pin: null });
        expect(parsed.packages['pkinative']).toMatchObject({ version: '1.0.0', pin: '^1.0.0' });
        expect(parsed.declared).toEqual({ cliCommandGroups: 19, cliInvocations: 57 });
        const partial = JSON.parse(bumpCliRow(MANIFEST, { version: '1.2.0', commands: null, invocations: 60 }).text) as typeof parsed;
        expect(partial.declared).toEqual({ cliCommandGroups: 18, cliInvocations: 60 });
        expect(partial.packages['pkinative-cli']!.version).toBe('1.2.0');
    });
});

describe('release-prepare: argument parsing', () => {
    it('requires --version and validates it', () => {
        expect(parseArgs([])).toMatch(/--version is required/);
        expect(parseArgs(['--version', '1.1'])).toMatch(/not a plain semver/);
        expect(parseArgs(['--version', 'v1.1.0'])).toMatch(/not a plain semver/);
    });

    it('defaults the date to today (UTC) and the previous tag to git', () => {
        const opts = parseArgs(['--version', '1.1.0']);
        expect(opts).toMatchObject({ version: '1.1.0', previous: null, dryRun: false });
        expect(typeof opts === 'string' ? '' : opts.date).toBe(todayUtc());
    });

    it('accepts explicit date, previous (with or without v) and --dry-run in either form', () => {
        expect(parseArgs(['--version=1.1.0', '--date=2026-11-01', '--previous=1.0.0', '--dry-run'])).toEqual({
            version: '1.1.0',
            date: '2026-11-01',
            previous: 'v1.0.0',
            dryRun: true,
        });
        expect(parseArgs(['--version', '1.1.0', '--previous', 'v1.0.0'])).toMatchObject({ previous: 'v1.0.0' });
    });

    it('rejects bad dates, bad tags and unknown flags', () => {
        expect(parseArgs(['--version', '1.1.0', '--date', '01/11/2026'])).toMatch(/not an ISO date/);
        expect(parseArgs(['--version', '1.1.0', '--previous', 'latest'])).toMatch(/not a tag/);
        expect(parseArgs(['--version', '1.1.0', '--force'])).toMatch(/unknown argument "--force"/);
    });
});

describe('release-prepare: main() over a sandbox tree', () => {
    let sandbox = '';
    beforeEach(() => {
        // main() reports every edit on stdout; the assertions read the files.
        vi.spyOn(console, 'log').mockImplementation(() => undefined);
        vi.spyOn(console, 'error').mockImplementation(() => undefined);
    });
    afterEach(() => {
        vi.restoreAllMocks();
        if (sandbox) rmSync(sandbox, { recursive: true, force: true });
        sandbox = '';
    });

    const TEMPLATE = '# T\n\n```markdown\n# pkinative-mcp vX.Y.Z\n\n_Released YYYY-MM-DD_ — after vX.Y.Z-1\n```\n';

    function seed(full: boolean): string {
        const root = mkdtempSync(join(tmpdir(), 'pkinative-mcp-release-'));
        const put = (rel: string, text: string): void => {
            mkdirSync(join(root, rel, '..'), { recursive: true });
            writeFileSync(join(root, rel), text);
        };
        put('package.json', '{\n    "name": "pkinative-mcp",\n    "version": "1.0.0",\n    "dependencies": {\n        "pkinative": "^1.0.0"\n    }\n}\n');
        put('package-lock.json', '{\n    "name": "pkinative-mcp",\n    "version": "1.0.0",\n    "packages": {\n        "": {\n            "version": "1.0.0"\n        }\n    }\n}\n');
        put('src/version.ts', "export const PKINATIVE_MCP_VERSION = '1.0.0';\nexport const TOOL_API_VERSION = '1.0.0';\n");
        put('server.json', '{\n  "version": "1.0.0",\n  "packages": [\n    {\n      "version": "1.0.0"\n    }\n  ]\n}\n');
        if (!full) return root;
        put('docs/assets/ecosystem.json', '{\n  "verifiedOn": "2026-10-13",\n  "packages": {\n    "pkinative-mcp": {\n      "version": "1.0.0"\n    }\n  }\n}\n');
        put('llms.txt', '# pkinative-mcp\n\nCurrent release: 1.0.0. Verified on 2026-10-13.\n');
        put('CITATION.cff', 'cff-version: 1.2.0\nversion: 1.0.0\ndate-released: "2026-10-13"\n');
        put('SECURITY.md', '| `1.0.x`  | :white_check_mark: |\n| `< 1.0`  | :x:                |\n');
        put('README.md', '[![pkinative](https://img.shields.io/badge/pkinative-1.0-0a7e8c.svg)](x)\n');
        put('release-notes/TEMPLATE.md', TEMPLATE);
        put('release-notes/PR_TEMPLATE.md', TEMPLATE.replace('# pkinative-mcp vX.Y.Z', '# release: vX.Y.Z'));
        return root;
    }

    it('applies every edit and scaffolds the note and the PR draft', () => {
        sandbox = seed(true);
        expect(main(['--version', '1.1.0', '--date', '2026-11-01', '--previous', 'v1.0.0'], sandbox)).toBe(0);
        const read = (rel: string): string => readFileSync(join(sandbox, rel), 'utf8');
        expect(read('package.json')).toContain('"version": "1.1.0"');
        expect(read('package-lock.json').match(/"version": "1\.1\.0"/g)).toHaveLength(2);
        expect(read('src/version.ts')).toContain("PKINATIVE_MCP_VERSION = '1.1.0'");
        expect(read('src/version.ts')).toContain("TOOL_API_VERSION = '1.0.0'");
        expect(read('server.json').match(/"version": "1\.1\.0"/g)).toHaveLength(2);
        expect(read('docs/assets/ecosystem.json')).toContain('"verifiedOn": "2026-11-01"');
        expect(read('llms.txt')).toContain('Verified on 2026-11-01');
        expect(read('llms.txt')).toContain('Current release: 1.1.0');
        expect(read('CITATION.cff')).toContain('version: 1.1.0\ndate-released: "2026-11-01"');
        expect(read('SECURITY.md')).toContain('`1.1.x`');
        expect(read('README.md')).toContain('badge/pkinative-1.0-');
        expect(read('release-notes/v1.1.0.md')).toBe('# pkinative-mcp v1.1.0\n\n_Released 2026-11-01_ — after v1.0.0\n');
        expect(read('.github/drafts/pr-v1.1.0.md')).toContain('# release: v1.1.0');
    });

    it('skips the files that are not present yet instead of failing', () => {
        sandbox = seed(false);
        const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
        expect(main(['--version', '1.1.0', '--date', '2026-11-01', '--previous', 'v1.0.0'], sandbox)).toBe(0);
        const lines = log.mock.calls.flat().join('\n');
        expect(lines).toContain('CITATION.cff — not present (skipped)');
        expect(lines).toContain('release-notes/TEMPLATE.md — not present (skipped)');
        expect(lines).toMatch(/\d+ files not present yet/);
        expect(existsSync(join(sandbox, 'release-notes'))).toBe(false);
        expect(readFileSync(join(sandbox, 'server.json'), 'utf8').match(/"version": "1\.1\.0"/g)).toHaveLength(2);
    });

    it('writes nothing under --dry-run, and is idempotent on a second real run', () => {
        sandbox = seed(true);
        const before = readFileSync(join(sandbox, 'package.json'), 'utf8');
        expect(main(['--version', '1.1.0', '--date', '2026-11-01', '--previous', 'v1.0.0', '--dry-run'], sandbox)).toBe(0);
        expect(readFileSync(join(sandbox, 'package.json'), 'utf8')).toBe(before);
        expect(main(['--version', '1.1.0', '--date', '2026-11-01', '--previous', 'v1.0.0'], sandbox)).toBe(0);
        const after = readFileSync(join(sandbox, 'server.json'), 'utf8');
        expect(main(['--version', '1.1.0', '--date', '2026-11-01', '--previous', 'v1.0.0'], sandbox)).toBe(0);
        expect(readFileSync(join(sandbox, 'server.json'), 'utf8')).toBe(after);
    });

    /** A checkout with its two neighbours beside it: `<tmp>/pkinative-mcp`, `<tmp>/pkinative`, `<tmp>/pkinative-cli`. */
    function seedWithSiblings(engineVersion: string | null, cli: boolean): string {
        const parent = mkdtempSync(join(tmpdir(), 'pkinative-family-'));
        sandbox = parent;
        const root = join(parent, 'pkinative-mcp');
        const put = (rel: string, text: string): void => {
            mkdirSync(join(parent, rel, '..'), { recursive: true });
            writeFileSync(join(parent, rel), text);
        };
        put('pkinative-mcp/package.json', '{\n    "name": "pkinative-mcp",\n    "version": "1.0.0",\n    "engines": {\n        "node": ">=22"\n    },\n    "dependencies": {\n        "pkinative": "^1.1.0"\n    }\n}\n');
        put('pkinative-mcp/src/version.ts', "export const PKINATIVE_MCP_VERSION = '1.0.0';\nexport const TOOL_API_VERSION = '1.1.0';\n");
        put('pkinative-mcp/server.json', '{\n  "name": "io.github.Nizoka/pkinative-mcp",\n  "version": "1.0.0",\n  "packages": [\n    {\n      "version": "1.0.0",\n      "transport": { "type": "stdio" },\n      "environmentVariables": [{ "name": "PKINATIVE_MCP_PORT" }]\n    }\n  ]\n}\n');
        put('pkinative-mcp/docs/assets/ecosystem.json', [
            '{', '  "verifiedOn": "2026-10-13",', '  "packages": {',
            '    "pkinative-mcp": {', '      "version": "1.0.0"', '    },',
            '    "pkinative": {', '      "version": "1.0.0",', '      "pinField": "dependencies",', '      "pin": "^1.0.0"', '    },',
            '    "pkinative-cli": {', '      "version": "1.0.0",', '      "pinField": null,', '      "pin": null', '    }',
            '  },', '  "declared": {', '    "cliCommandGroups": 18,', '    "cliInvocations": 53', '  },',
            '  "derived": {', '    "toolGroups": {', '      "Only": ["alpha", "beta"]', '    }', '  }', '}', '',
        ].join('\n'));
        put('pkinative-mcp/CHANGELOG.md', '# Changelog\n\n## [Unreleased]\n\n- **feat(tools):** `beta`.\n\n## [1.0.0] – 2026-10-17\n\n[Unreleased]: https://github.com/Nizoka/pkinative-mcp/compare/v1.0.0...HEAD\n[1.0.0]: https://github.com/Nizoka/pkinative-mcp/releases/tag/v1.0.0\n');
        const tool = (constant: string, name: string): string => `export const ${constant}_NAME = '${name}';\nexport const ${constant}_TOOL = defineTool({\n    name: ${constant}_NAME,\n    annotations: READ_ONLY,\n});\n`;
        put('pkinative-mcp/src/tools/alpha.ts', tool('ALPHA', 'alpha'));
        put('pkinative-mcp/src/tools/beta.ts', tool('BETA', 'beta'));
        put('pkinative-mcp/src/tools/_registry.ts', 'export const ONLY_TOOLS: readonly ToolDefinition[] = [ALPHA_TOOL, BETA_TOOL];\n\nexport const TOOLS: readonly ToolDefinition[] = [\n    ...ONLY_TOOLS,\n];\n');
        put('pkinative-mcp/tests/_fixtures/tool-shape.json', JSON.stringify([{ name: 'alpha', inputSchema: { properties: { input: {}, strict: {} } } }, { name: 'beta', inputSchema: { properties: { input: {} } } }]));
        put('pkinative-mcp/tests/_fixtures/tool-shape.v1.0.0.json', JSON.stringify([{ name: 'alpha', inputSchema: { properties: { input: {} } } }]));
        if (engineVersion !== null) put('pkinative/docs/assets/ecosystem.json', JSON.stringify({ packages: { pkinative: { version: engineVersion } } }));
        if (cli) put('pkinative-cli/docs/assets/surface.json', JSON.stringify({ package: 'pkinative-cli', version: '1.1.0', counts: { commands: 19, invocations: 57 } }));
        return root;
    }

    it('issue 29: stamps the CHANGELOG, refreshes the sibling rows from the checkouts beside it and writes the surface with its delta', () => {
        const root = seedWithSiblings('1.1.0', true);
        const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
        expect(main(['--version', '1.1.0', '--date', '2026-12-05', '--previous', 'v1.0.0'], root)).toBe(0);
        const read = (rel: string): string => readFileSync(join(root, rel), 'utf8');
        const lines = log.mock.calls.flat().join('\n');

        expect(read('CHANGELOG.md')).toContain('## [Unreleased]\n\n## [1.1.0] – 2026-12-05\n\n- **feat(tools):** `beta`.');
        expect(checkChangelogLadder(read('CHANGELOG.md'))).toEqual([]);

        const manifest = JSON.parse(read('docs/assets/ecosystem.json')) as { verifiedOn: string; packages: Record<string, { version: string; pin?: string | null }>; declared: Record<string, number> };
        expect(manifest.verifiedOn).toBe('2026-12-05');
        expect(manifest.packages['pkinative-mcp']!.version).toBe('1.1.0');
        expect(manifest.packages['pkinative']).toMatchObject({ version: '1.1.0', pin: '^1.1.0' });
        expect(manifest.packages['pkinative-cli']).toMatchObject({ version: '1.1.0', pin: null });
        expect(manifest.declared).toEqual({ cliCommandGroups: 19, cliInvocations: 57 });
        expect(lines).toContain('packages.pkinative 1.1.0 (pin ^1.1.0), from ../pkinative/docs/assets/ecosystem.json');
        expect(lines).toContain('packages.pkinative-cli 1.1.0, 19 command groups, 57 invocations, from ../pkinative-cli/docs/assets/surface.json');
        expect(lines).not.toContain('left as it was');

        const surface = JSON.parse(read('docs/assets/surface.json')) as { version: string; previous: string | null; releasedOn: string; lists: { tools: string[] }; delta: Record<string, unknown>; structured: { tools: Array<{ group: string | null }> } };
        expect(surface).toMatchObject({ version: '1.1.0', previous: '1.0.0', releasedOn: '2026-12-05' });
        expect(surface.lists.tools).toEqual(['alpha', 'beta']);
        expect(surface.structured.tools.map((t) => t.group)).toEqual(['Only', 'Only']);
        expect(surface.delta).toEqual({ tools: { added: ['beta'], removed: [] }, 'inputs:alpha': { added: ['strict'], removed: [] } });
        expect(surfaceSyncFindings(root)).toEqual([]);
        expect(lines).toContain('docs/assets/surface.json — releasedOn 2026-12-05, delta against v1.0.0');

        // A second run finds everything current, the surface included.
        log.mockClear();
        const before = read('docs/assets/surface.json');
        expect(main(['--version', '1.1.0', '--date', '2026-12-05', '--previous', 'v1.0.0'], root)).toBe(0);
        expect(read('docs/assets/surface.json')).toBe(before);
        expect(log.mock.calls.flat().join('\n')).toContain('docs/assets/surface.json — already current');
        expect(read('CHANGELOG.md').match(/^## \[1\.1\.0\]/gm)).toHaveLength(1);
    });

    it('issue 29: leaves a sibling row as it was, and names it, when the checkout is absent or is not the engine package.json pins', () => {
        const root = seedWithSiblings('1.2.0', false);
        const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
        expect(main(['--version', '1.1.0', '--date', '2026-12-05', '--previous', 'v1.0.0'], root)).toBe(0);
        const lines = log.mock.calls.flat().join('\n');
        expect(lines).toContain('packages.pkinative left as it was: ../pkinative is at 1.2.0 but package.json pins pkinative ^1.1.0');
        expect(lines).toContain('packages.pkinative-cli left as it was: ../pkinative-cli/docs/assets/surface.json is not present');
        const manifest = JSON.parse(readFileSync(join(root, 'docs/assets/ecosystem.json'), 'utf8')) as { packages: Record<string, { version: string; pin?: string | null }>; declared: Record<string, number> };
        expect(manifest.packages['pkinative']).toMatchObject({ version: '1.0.0', pin: '^1.0.0' });
        expect(manifest.packages['pkinative-cli']!.version).toBe('1.0.0');
        expect(manifest.declared).toEqual({ cliCommandGroups: 18, cliInvocations: 53 });
    });

    it('issue 29: a dry run names the surface and the CHANGELOG heading, and writes neither', () => {
        const root = seedWithSiblings(null, false);
        const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
        const changelog = readFileSync(join(root, 'CHANGELOG.md'), 'utf8');
        expect(main(['--version', '1.1.0', '--date', '2026-12-05', '--previous', 'v1.0.0', '--dry-run'], root)).toBe(0);
        const lines = log.mock.calls.flat().join('\n');
        expect(lines).toContain('~  CHANGELOG.md — ## [1.1.0] – 2026-12-05 and its compare link');
        expect(lines).toContain('~  docs/assets/surface.json — releasedOn 2026-12-05, delta against v1.0.0');
        expect(lines).toContain('packages.pkinative left as it was: ../pkinative/docs/assets/ecosystem.json is not present');
        expect(readFileSync(join(root, 'CHANGELOG.md'), 'utf8')).toBe(changelog);
        expect(existsSync(join(root, 'docs', 'assets', 'surface.json'))).toBe(false);
    });

    it('returns 1 when a present file lacks its pattern, and 2 on bad usage', () => {
        sandbox = seed(true);
        writeFileSync(join(sandbox, 'CITATION.cff'), 'cff-version: 1.2.0\ntitle: x\n');
        expect(main(['--version', '1.1.0', '--previous', 'v1.0.0'], sandbox)).toBe(1);
        expect(main(['--version', 'nope'], sandbox)).toBe(2);
    });
});
