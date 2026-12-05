import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

// ── Workflow, supply-chain and contributor invariants ─────────────────
//
// None of this is visible to the type checker or to the test suite proper:
// a floating action tag, a checkout that keeps the job token, a release job
// that quietly skips OpenSSL, an npm client that drifts between two publishes.
// Each is locked here as a plain-text assertion on the files that carry it.
// Ported from pdfnative-mcp 1.7.0 (tests/tools/workflows.test.ts), with the
// OpenSSL interoperability workflow this repository keeps instead of veraPDF;
// aligned in 1.1.0 with pkinative-cli's tests/tools/workflows.test.ts (the
// check names, the hardening rules, the guard → build → publish → attest
// release, workflow lint, compat-previous, OSV-Scanner and ClusterFuzzLite).

const ROOT = process.cwd();
const WORKFLOWS = join(ROOT, '.github', 'workflows');
const workflowFiles = readdirSync(WORKFLOWS).filter((f) => f.endsWith('.yml')).sort();
// Every tracked text blob is LF (.gitattributes eol=lf), but a working copy
// may still be CRLF on Windows; normalise so the regexes below see one line ending.
const readWorkflow = (f: string): string => readFileSync(join(WORKFLOWS, f), 'utf8').replace(/\r\n/g, '\n');
const readText = (...parts: string[]): string => readFileSync(join(ROOT, ...parts), 'utf8').replace(/\r\n/g, '\n');
/** Escape every regular-expression metacharacter, backslash included, of a literal. */
const escapeRegExp = (s: string): string => s.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');

const HARDEN_RUNNER = 'step-security/harden-runner@';

/** The eleven contexts the main ruleset requires, in ruleset order. */
const REQUIRED_CHECKS = [
    'ci (22)', 'ci (24)', 'ci (26)', 'windows', 'macos', 'compat-previous', 'workflow lint',
    'sample-regression', 'interop (ubuntu-24.04)', 'interop (windows-latest)', 'dependency-review',
];

/** Every `- name:`/`- uses:` step block of every job, in order, keyed by job id. */
function jobSteps(text: string): Map<string, string[]> {
    const jobs = new Map<string, string[]>();
    const jobsAt = text.search(/^jobs:\s*$/m);
    if (jobsAt < 0) return jobs;
    let job: string | null = null;
    let steps: string[] | null = null;
    for (const line of text.slice(jobsAt).split('\n').slice(1)) {
        const jobHead = /^  ([A-Za-z0-9_-]+):\s*$/.exec(line);
        if (jobHead) { job = jobHead[1]; steps = null; continue; }
        if (/^    steps:\s*$/.test(line) && job) { steps = []; jobs.set(job, steps); continue; }
        if (steps === null) continue;
        if (/^      - /.test(line)) steps.push(line);
        else if (/^ {8,}\S/.test(line) && steps.length > 0) steps[steps.length - 1] += `\n${line}`;
    }
    return jobs;
}

/** One job's text, from its head to the next job head. */
const jobBody = (text: string, job: string): string =>
    new RegExp(`^  ${job}:\\s*\\n([\\s\\S]*?)(?=^  [A-Za-z0-9_-]+:\\s*$|(?![\\s\\S]))`, 'm').exec(text)?.[1] ?? '';

/** Every check a workflow reports: the matrix `name:` values, else the job `name:`, else the job id. */
function reported(file: string): string[] {
    const text = readWorkflow(file);
    const out: string[] = [];
    for (const job of jobSteps(text).keys()) {
        const body = jobBody(text, job);
        const name = /^ {4}name:\s*(.+?)\s*$/m.exec(body)?.[1] ?? job;
        if (name === '${{ matrix.name }}') out.push(...[...body.matchAll(/^\s+- \{ name: '?([^,']+)'?,/gm)].map((m) => m[1] ?? ''));
        else out.push(name);
    }
    return out;
}

interface RequiredCheck { context: string; integration_id?: number }

function requiredChecks(): RequiredCheck[] {
    const ruleset = JSON.parse(readText('.github', 'rulesets', 'main.json')) as {
        rules: Array<{ type: string; parameters?: { required_status_checks?: RequiredCheck[] } }>;
    };
    return ruleset.rules.find((r) => r.type === 'required_status_checks')?.parameters?.required_status_checks ?? [];
}

const requiredContexts = (): string[] => requiredChecks().map((c) => c.context);

// ── Actions: pinned, hardened, credential-free ───────────────────────

describe('every workflow', () => {
    const allFiles = workflowFiles.map((f) => ({ label: f, text: readWorkflow(f) }));

    it('is the expected set of workflows', () => {
        // A new workflow is a new holder of tokens; it arrives with its own assertions here.
        expect(workflowFiles).toEqual([
            'audit.yml', 'ci.yml', 'codeql.yml', 'dependency-review.yml', 'docs.yml', 'fuzz.yml', 'interop.yml',
            'publish.yml', 'sample-regression.yml', 'scorecard.yml',
        ]);
    });

    it('pins every action to a 40-hex commit SHA with a version comment', () => {
        for (const { label, text } of allFiles) {
            const uses = [...text.matchAll(/^\s*(?:- )?uses:\s*(\S+)[^\n]*$/gm)];
            expect(uses.length, `${label} declares no action`).toBeGreaterThan(0);
            for (const m of uses) {
                const ref = m[1];
                expect(ref, `${label}: ${ref}`).toMatch(/^[^@\s]+@[0-9a-f]{40}$/);
                // `# v1` is what an action released on a moving major only carries (ClusterFuzzLite).
                expect(m[0], `${label}: ${ref} lacks a "# vX[.Y[.Z]]" comment`).toMatch(/#\s*v\d+(?:\.\d+){0,2}\s*$/);
                if (!ref.startsWith('google/clusterfuzzlite/')) expect(m[0], `${label}: ${ref} lacks a "# vX.Y.Z" comment`).toMatch(/#\s*v\d+\.\d+\.\d+\s*$/);
            }
        }
    });

    it('pins each action to ONE SHA across the tree (no version drift between workflows)', () => {
        const pins = new Map<string, Set<string>>();
        for (const { text } of allFiles) {
            for (const m of text.matchAll(/uses:\s*([^@\s]+)@([0-9a-f]{40})/g)) {
                // github/codeql-action/{init,autobuild,analyze,upload-sarif} share one release,
                // as do google/clusterfuzzlite/actions/{build_fuzzers,run_fuzzers}.
                const action = m[1].startsWith('github/codeql-action/') ? 'github/codeql-action'
                    : m[1].startsWith('google/clusterfuzzlite/') ? 'google/clusterfuzzlite' : m[1];
                const set = pins.get(action) ?? new Set<string>();
                set.add(m[2]);
                pins.set(action, set);
            }
        }
        for (const [action, shas] of pins) expect([...shas], action).toHaveLength(1);
    });


    it('every actions/checkout step disables persist-credentials', () => {
        for (const { label, text } of allFiles) {
            const re = /uses: actions\/checkout@[^\n]*\n((?:[ \t]+[^\n]*\n)*)/g;
            let m: RegExpExecArray | null;
            while ((m = re.exec(text)) !== null) {
                const block = m[1].split('\n').filter((l) => l.trim() !== '' && !/^\s+- /.test(l));
                expect(block.some((l) => /persist-credentials:\s*false/.test(l)), `${label}: checkout keeps credentials`).toBe(true);
            }
        }
    });

    it('grants contents: read and nothing else at workflow level; a job that needs more says so itself', () => {
        for (const { label, text } of allFiles) {
            expect(text, `${label}: permissions`).not.toMatch(/^permissions:\s*(?:read-all|write-all)\s*$/m);
            const top = /^permissions:[ \t]*\n((?:[ \t]+\S[^\n]*\n)*)/m.exec(text);
            expect(top, `${label}: no workflow-level permissions`).not.toBeNull();
            const grants = (top?.[1] ?? '').split('\n').map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'));
            expect(grants, `${label}: workflow-level grants`).toEqual(['contents: read']);
        }
    });

    it('puts no expression of the event payload or of a step inside a run: script', () => {
        // Template injection: event data and step outputs reach a script through env only.
        for (const { label, text } of allFiles) {
            for (const step of [...jobSteps(text).values()].flat()) {
                const run = /^\s+run: [|>]?([\s\S]*)$/m.exec(step)?.[1] ?? '';
                expect(run, label).not.toMatch(/\$\{\{\s*(?:github\.event\.|github\.head_ref|steps\.|matrix\.|needs\.|inputs\.)/);
            }
        }
    });
});

describe('every workflow job', () => {
    it('starts with harden-runner, unconditionally: block with an allow-list, or audit with a dated reason', () => {
        for (const f of workflowFiles) {
            const jobs = jobSteps(readWorkflow(f));
            expect(jobs.size, `${f}: no job with steps`).toBeGreaterThan(0);
            for (const [job, steps] of jobs) {
                const first = steps[0] ?? '';
                expect(first, `${f} › ${job}: first step`).toContain(HARDEN_RUNNER);
                // macOS included: the action runs there in audit mode, no leg goes without it.
                expect(first, `${f} › ${job}: harden-runner is conditional`).not.toMatch(/^\s+if:/m);
                if (/egress-policy:\s*block\s*$/m.test(first)) {
                    const list = /allowed-endpoints:\s*>\s*\n((?:[ \t]+[a-z0-9.-]+:\d+[ \t]*(?:\n|$))+)/.exec(first)?.[1] ?? '';
                    const endpoints = list.split('\n').map((l) => l.trim()).filter((l) => l !== '');
                    expect(endpoints.length, `${f} › ${job}`).toBeGreaterThan(0);
                    for (const e of endpoints) expect(e, `${f} › ${job}`).toMatch(/^[a-z0-9.-]+:443$/);
                } else {
                    expect(first, `${f} › ${job}`).toMatch(/egress-policy:\s*audit\s*#\s*\d{4}-\d{2}-\d{2}:\s*\S/);
                }
            }
        }
    });

    it('blocks egress on every job whose endpoints are known', () => {
        // ci.yml and interop.yml run on Windows and macOS too, where the vendor supports audit only.
        const blocking: Record<string, string[]> = {
            'publish.yml': ['guard', 'build', 'publish', 'attest'],
            'audit.yml': ['audit'],
            'sample-regression.yml': ['sample-regression'],
            'dependency-review.yml': ['dependency-review'],
            'docs.yml': ['verify', 'npm-drift'],
        };
        for (const [f, jobs] of Object.entries(blocking)) {
            const steps = jobSteps(readWorkflow(f));
            for (const job of jobs) expect(steps.get(job)?.[0], `${f} › ${job}`).toMatch(/egress-policy:\s*block\s*$/m);
        }
    });

    it('installs dependencies with --ignore-scripts', () => {
        for (const f of workflowFiles) {
            for (const m of readWorkflow(f).matchAll(/run: npm ci\b[^\n]*/g)) {
                expect(m[0], `${f}`).toContain('npm ci --ignore-scripts');
            }
        }
    });

    it('declares permissions, a timeout on every job and (except publish) a cancelling concurrency group', () => {
        for (const f of workflowFiles) {
            const text = readWorkflow(f);
            expect(text, `${f}: permissions`).toMatch(/^permissions:/m);
            for (const job of jobSteps(text).keys()) expect(jobBody(text, job), `${f} › ${job}: timeout`).toMatch(/^ {4}timeout-minutes:\s*\d+\s*$/m);
            if (f === 'publish.yml') continue; // one release at a time, never cancelled half-way (held in its own describe)
            expect(text, `${f}: concurrency`).toMatch(/concurrency:\s*\n\s*group:[^\n]+\n\s*cancel-in-progress:\s*true/);
        }
    });

    it('grants a job more than contents: read only with the reason on the line', () => {
        for (const f of workflowFiles) {
            const text = readWorkflow(f);
            for (const job of jobSteps(text).keys()) {
                const block = /^ {4}permissions:\s*\n((?: {6}[a-z-]+:[^\n]*\n)+)/m.exec(jobBody(text, job))?.[1] ?? '';
                for (const line of block.split('\n').filter((l) => l.trim() !== '')) {
                    if (/^\s+contents:\s*read\s*$/.test(line)) continue;
                    expect(line, `${f} › ${job}`).toMatch(/^\s+[a-z-]+:\s*(?:read|write)\s+#\s+\S/);
                }
            }
        }
    });

    it('requires the OpenSSL interoperability suite wherever the gate runs', () => {
        for (const f of workflowFiles) {
            const text = readWorkflow(f);
            if (!/scripts\/gate\.ts --(?:ci|publish) --require-all/.test(text)) continue;
            expect(text, `${f}: PKINATIVE_INTEROP_REQUIRED`).toMatch(/PKINATIVE_INTEROP_REQUIRED:\s*'1'/);
            expect(text, `${f}: openssl version recorded`).toMatch(/run: openssl version/);
        }
    });

    it('holds the legs whose judge is OpenSSL 3.5+ (Windows, macOS) to every floor of KNOWN_OPENSSL_GAPS, and lets the ubuntu legs skip with the reason', () => {
        // ci.yml: one job, the floor decided per leg — '0' on the ubuntu rows, '1' on the Windows and macOS rows.
        const ci = readWorkflow('ci.yml');
        const rows = [...jobBody(ci, 'ci').matchAll(/^\s+- \{ name: [^\n]*\bos: ([a-z0-9.-]+),[^\n]*\bfloors: '([01])' \}\s*$/gm)].map((m) => ({ os: m[1], floors: m[2] }));
        expect(rows).toHaveLength(5);
        for (const row of rows) expect(row.floors, row.os).toBe(row.os.startsWith('ubuntu') ? '0' : '1');
        expect(rows.filter((r) => r.floors === '1').map((r) => r.os).sort()).toEqual(['macos-latest', 'windows-latest']);
        expect((jobSteps(ci).get('ci') ?? []).join('\n')).toMatch(/PKINATIVE_INTEROP_REQUIRED:\s*'1'\s*\n(?:\s*#[^\n]*\n)*\s*PKINATIVE_INTEROP_FLOORS_REQUIRED:\s*\$\{\{ matrix\.floors \}\}\s*\n\s*run: npx tsx scripts\/gate\.ts --ci --require-all/);
        // interop.yml: one matrix, the floors required off ubuntu.
        const interop = readWorkflow('interop.yml');
        expect(interop).toMatch(/PKINATIVE_INTEROP_FLOORS_REQUIRED:\s*\$\{\{ startsWith\(matrix\.os, 'ubuntu'\) && '0' \|\| '1' \}\}/);
        expect(interop).toMatch(/3\) verdict='INFRA failure[^\n]*PKINATIVE_INTEROP_FLOORS_REQUIRED=1/);
    });

    it('analyses with the security-extended suite like pkinative and pkinative-cli, over the shipped code only', () => {
        const codeql = readWorkflow('codeql.yml');
        expect(codeql).toMatch(/queries:\s*security-extended/);
        expect(codeql).toMatch(/config-file:\s*\.\/\.github\/codeql\/codeql-config\.yml/);
        const config = readFileSync(join(ROOT, '.github', 'codeql', 'codeql-config.yml'), 'utf8');
        expect(config).toMatch(/^paths-ignore:\s*\n\s*- tests\s*$/m);
        expect(config).toMatch(/holdsSecret|isCacheable/); // the justification names the invariant it rests on
    });

    it('gives the two analysis jobs their write grants at job level, never at workflow level', () => {
        const grants = (file: string, job: string): string[] => {
            const block = /^ {4}permissions:\s*\n((?: {6}[a-z-]+:[^\n]*\n)+)/m.exec(jobBody(readWorkflow(file), job))?.[1] ?? '';
            return block.trim().split('\n').map((l) => l.replace(/#.*$/, '').trim()).sort();
        };
        expect(grants('codeql.yml', 'analyze')).toEqual(['actions: read', 'contents: read', 'security-events: write']);
        expect(grants('scorecard.yml', 'analysis')).toEqual(['actions: read', 'contents: read', 'id-token: write', 'security-events: write']);
    });
});

// ── The required checks ──────────────────────────────────────────────

describe('the main ruleset', () => {
    // Of the four interop images, the two whose OpenSSL build is the family's reference are required.
    const INTEROP_REQUIRED = ['interop (ubuntu-24.04)', 'interop (windows-latest)'];

    it('requires exactly the checks the blocking workflows report, all from GitHub Actions, none path-filtered', () => {
        // Both directions: a required context nothing reports blocks every
        // pull request; a blocking job nobody requires is advisory in fact.
        const blocking = [...['ci.yml', 'sample-regression.yml', 'dependency-review.yml'].flatMap(reported), ...INTEROP_REQUIRED];
        expect(requiredContexts()).toEqual(REQUIRED_CHECKS);
        expect([...requiredContexts()].sort()).toEqual([...blocking].sort());
        for (const c of requiredChecks()) expect(c.integration_id, c.context).toBe(15368);
        for (const f of ['ci.yml', 'interop.yml', 'sample-regression.yml', 'dependency-review.yml']) {
            expect(readWorkflow(f), f).not.toMatch(/^\s+paths(-ignore)?:/m);
        }
    });

    it('requires no check of the advisory workflows: fuzz, docs, audit, scorecard, codeql', () => {
        // Advisory by a ruleset that does not name them, never by a
        // continue-on-error that would paint a red run green.
        const contexts = new Set(requiredContexts());
        for (const f of ['fuzz.yml', 'docs.yml', 'audit.yml', 'scorecard.yml', 'codeql.yml']) {
            for (const name of reported(f)) expect(contexts.has(name), `${f} › ${name}`).toBe(false);
        }
        for (const f of workflowFiles) expect(readWorkflow(f), f).not.toMatch(/^\s+continue-on-error:/m);
        expect(requiredContexts().some((c) => /fuzz|node-current/i.test(c))).toBe(false);
    });
});

// ── The gate is the only definition of green ─────────────────────────

describe('ci.yml', () => {
    const ci = readWorkflow('ci.yml');
    const steps = jobSteps(ci).get('ci') ?? [];
    const index = (needle: string): number => steps.findIndex((s) => s.includes(needle));

    it('runs on every push and pull request, on three platforms and every LTS line engines.node names', () => {
        expect(ci).toMatch(/^on:\s*\n\s+push:\s*\n\s+branches: \[main, master\]\s*\n\s+pull_request:\s*\n\s+branches: \[main, master\]\s*$/m);
        expect(ci).not.toMatch(/^\s+paths(-ignore)?:/m);
        // One job, the check names decided by `name:` — the contexts the ruleset requires.
        expect(ci).toMatch(/^ {2}ci:\s*\n\s+name: \$\{\{ matrix\.name \}\}\s*\n\s+runs-on: \$\{\{ matrix\.os \}\}/m);
        expect([...reported('ci.yml')].sort()).toEqual(['ci (22)', 'ci (24)', 'ci (26)', 'compat-previous', 'macos', 'windows', 'workflow lint']);
        const pinned = readText('.nvmrc').trim();
        expect(ci).toMatch(new RegExp(`name: 'ci \\(${pinned}\\)', os: ubuntu-latest, node-version: ${pinned},`));
        // One Linux leg per even (LTS) line of engines.node, and no advisory Current-line workflow beside them.
        const engines = (JSON.parse(readText('package.json')) as { engines: { node: string } }).engines.node;
        const lts = engines.split('||').map((range) => Number(/\d+/.exec(range)?.[0])).filter((n) => n % 2 === 0);
        expect(lts).toEqual([22, 24, 26]);
        for (const line of lts) expect(ci, `Node.js ${String(line)}`).toMatch(new RegExp(`name: 'ci \\(${String(line)}\\)', os: ubuntu-latest, node-version: ${String(line)},`));
        expect(workflowFiles).not.toContain('node-current.yml');
        expect(existsSync(join(WORKFLOWS, 'node-current.yml'))).toBe(false);
    });

    it('runs the same gate on windows-latest and macos-latest from the pinned Node line, as required checks', () => {
        const pinned = readText('.nvmrc').trim();
        expect(ci).toMatch(new RegExp(`- \\{ name: windows, os: windows-latest, node-version: ${pinned},`));
        expect(ci).toMatch(new RegExp(`- \\{ name: macos, os: macos-latest, node-version: ${pinned},`));
        expect(ci).not.toMatch(/^ {2}os:\s*$/m); // the former `os` job: its contexts were `os (windows-latest)` and `os (macos-latest)`
        const contexts = requiredContexts();
        for (const context of ['windows', 'macos']) expect(contexts).toContain(context);
        for (const gone of ['os (windows-latest)', 'os (macos-latest)']) expect(contexts).not.toContain(gone);
        expect(steps[0]).toContain(HARDEN_RUNNER);
        expect(steps[0]).not.toMatch(/if:\s*runner\.os/); // macOS is hardened too, in audit mode
    });

    it('runs the gate once per leg with --require-all, audits once outside it, and lists no gate step by hand', () => {
        expect([...ci.matchAll(/run: npx tsx scripts\/gate\.ts --ci --require-all/g)]).toHaveLength(1);
        expect(index('run: npm ci --ignore-scripts')).toBeGreaterThanOrEqual(0);
        expect(index('run: npx tsx scripts/gate.ts --ci --require-all')).toBeGreaterThan(index('run: npm ci --ignore-scripts'));
        // `npm audit` on one leg: the advisory database does not depend on the runner.
        expect(ci).toMatch(/if: matrix\.audit\s*\n\s+run: npm audit --audit-level=high/);
        const audited = [...jobBody(ci, 'ci').matchAll(/^\s+- \{ name: ('?[^,']+'?),[^\n]*\baudit: (true|false),/gm)].filter((m) => m[2] === 'true').map((m) => m[1]);
        expect(audited).toEqual(["'ci (22)'"]);
        expect(steps.some((s) => /if: failure\(\)[\s\S]*upload-artifact[\s\S]*test-output\/\.gate\//.test(s)), 'gate logs uploaded on failure').toBe(true);
        const gated = steps.join('\n');
        for (const step of ['typecheck:all', 'test:coverage', 'validate:pki', 'corpus:pki', 'test:interop', 'verify:samples', 'verify:docs', 'npm run build', 'npm run lint', 'npm test', 'node dist/cli.js']) {
            expect(gated, step).not.toMatch(new RegExp(`run: (npm run )?${escapeRegExp(step)}\\s*$`, 'm'));
        }
    });

    it('exposes OpenSSL 3 before recording its version: Git for Windows on Windows, Homebrew on macOS', () => {
        const windows = steps.findIndex((s) => /if: runner\.os == 'Windows'/.test(s) && /GITHUB_PATH/.test(s));
        const macos = steps.findIndex((s) => /if: runner\.os == 'macOS'/.test(s) && /GITHUB_PATH/.test(s));
        expect(windows, 'Windows exposure step').toBeGreaterThanOrEqual(0);
        expect(macos, 'macOS exposure step').toBeGreaterThanOrEqual(0);
        expect(steps[windows]).toMatch(/shell: pwsh/);
        expect(steps[windows]).toContain('C:\\Program Files\\Git\\usr\\bin');
        expect(steps[macos]).toMatch(/shell: bash/);
        expect(steps[macos]).toMatch(/brew --prefix openssl@3/);
        const version = index('run: openssl version');
        expect(version).toBeGreaterThan(Math.max(windows, macos));
        expect(version).toBeLessThan(index('run: npx tsx scripts/gate.ts --ci --require-all'));
    });

    it('lints the workflows with zizmor, a checksum-verified actionlint, and reuse', () => {
        const job = jobBody(ci, 'workflow-lint');
        expect(job).toMatch(/^ {4}name: workflow lint\s*$/m);
        expect(job).toMatch(/uses: zizmorcore\/zizmor-action@[0-9a-f]{40} # v\d/);
        expect(job).toMatch(/^\s+version: \d+\.\d+\.\d+\s*$/m);
        expect(job).toMatch(/min-severity: medium/);
        expect(job).toMatch(/ACTIONLINT_VERSION: \d+\.\d+\.\d+\s*$/m);
        expect(job).toMatch(/ACTIONLINT_SHA256: [0-9a-f]{64}\s*$/m);
        expect(job).toMatch(/--proto '=https'/);
        expect(job.indexOf('sha256sum --check --strict')).toBeGreaterThan(0);
        expect(job.indexOf('sha256sum --check --strict')).toBeLessThan(job.indexOf('/actionlint" -color'));
        expect(job).not.toMatch(/continue-on-error/);
    });

    it('runs reuse lint from a requirements file pinned by hash, with nothing built and nothing resolved', () => {
        // As pkinative's workflow lint: a Python tool is not a dev dependency,
        // so it is installed with every file by digest, no dependency
        // resolution and no source build.
        const job = jobBody(ci, 'workflow-lint');
        expect(job).toMatch(/pip install --require-hashes --no-deps --only-binary :all: -r scripts\/data\/reuse-requirements\.txt/);
        expect(job.indexOf('pip install --require-hashes')).toBeLessThan(job.indexOf('/reuse" lint'));
        expect(job).not.toMatch(/pipx|pip install reuse|REUSE_VERSION/);
        const requirements = readText('scripts', 'data', 'reuse-requirements.txt');
        const blocks = requirements.split('\n').filter((l) => /^[a-z]/.test(l));
        expect(blocks.some((l) => /^reuse==\d+\.\d+\.\d+ \\$/.test(l))).toBe(true);
        for (const block of blocks) expect(block, block).toMatch(/^[a-z0-9.-]+==[0-9][0-9a-z.]* \\$/);
        const pins = requirements.split('\n').filter((l) => l.trim() !== '' && !l.startsWith('#') && !/^[a-z]/.test(l));
        expect(pins.length).toBeGreaterThanOrEqual(blocks.length);
        for (const pin of pins) expect(pin, pin).toMatch(/^ {4}--hash=sha256:[0-9a-f]{64}(?: \\)?$/);
        // What `reuse lint` reads: one aggregate annotation under the package's own licence text.
        const reuse = readText('REUSE.toml');
        expect(reuse).toMatch(/^version = 1$/m);
        expect(reuse).toMatch(/^SPDX-PackageName = "pkinative-mcp"$/m);
        expect(reuse).toMatch(/^path = "\*\*"$/m);
        expect(reuse).toMatch(/^SPDX-License-Identifier = "MIT"$/m);
        expect(existsSync(join(ROOT, 'LICENSES', 'MIT.txt'))).toBe(true);
        // Every licence an expression names has its text: `Apache-2.0 AND MIT` asks for both files.
        for (const expression of [...reuse.matchAll(/^SPDX-License-Identifier = "([^"]+)"$/gm)].map((m) => m[1]!)) {
            for (const id of expression.split(/ (?:AND|OR) /)) expect(existsSync(join(ROOT, 'LICENSES', `${id}.txt`)), id).toBe(true);
        }
    });

    it("runs the previous release's suite against the current sources and build, with the tag fetched anonymously", () => {
        const job = jobBody(ci, 'compat-previous');
        expect(job).toMatch(/^ {4}name: compat-previous\s*$/m);
        expect(job).toMatch(/persist-credentials: false/);
        const fetch = job.indexOf('TAG=$(npx tsx scripts/run-compat.ts --print-tag)');
        const build = job.indexOf('run: npm run build');
        const run = job.indexOf('run: npm run compat:previous');
        expect(fetch).toBeGreaterThan(job.indexOf('npm ci --ignore-scripts'));
        expect(job).toContain('git fetch --no-tags --depth=1 origin "+refs/tags/${TAG}:refs/tags/${TAG}"');
        // The archived suites that drive the built server need dist/: built before the run.
        expect(build).toBeGreaterThan(fetch);
        expect(run).toBeGreaterThan(build);
        // The archived interoperability suite is held to OpenSSL like the current one.
        expect(job).toMatch(/PKINATIVE_INTEROP_REQUIRED:\s*'1'\s*\n\s+run: npm run compat:previous/);
        expect(job).not.toMatch(/continue-on-error/);
        expect(requiredContexts()).toContain('compat-previous');
        expect((JSON.parse(readText('package.json')) as { scripts: Record<string, string> }).scripts['compat:previous']).toBe('npx tsx scripts/run-compat.ts');
        expect(existsSync(join(ROOT, 'scripts', 'run-compat.ts'))).toBe(true);
    });
});

// ── OpenSSL: the external judge, on four images ──────────────────────

describe('interop.yml', () => {
    const wf = readWorkflow('interop.yml');
    const steps = jobSteps(wf).get('interop') ?? [];
    const index = (needle: string | RegExp): number => steps.findIndex((s) => (typeof needle === 'string' ? s.includes(needle) : needle.test(s)));

    it('runs on push, pull request, a weekly schedule and on demand, with no paths filter', () => {
        expect(wf).toMatch(/^on:\s*\n\s*push:\s*\n\s*branches:[^\n]*\n\s*pull_request:/m);
        expect(wf).toMatch(/schedule:\s*\n\s*- cron:/);
        expect(wf).toMatch(/workflow_dispatch:/);
        expect(wf).not.toMatch(/^\s*paths(-ignore)?:/m);
    });

    it('is the `interop` job over four images, two of which are required checks', () => {
        expect(wf).toMatch(/^  interop:\s*\n\s*runs-on:\s*\$\{\{ matrix\.os \}\}/m);
        expect(wf).toMatch(/os:\s*\[ubuntu-22\.04, ubuntu-24\.04, windows-latest, macos-latest\]/);
        expect(wf).not.toMatch(/^    name:/m); // the default `interop (<os>)` context names
        const contexts = requiredContexts();
        expect(contexts).toContain('interop (ubuntu-24.04)');
        expect(contexts).toContain('interop (windows-latest)');
        expect(contexts).not.toContain('interop (ubuntu-22.04)');
        expect(contexts).not.toContain('interop (macos-latest)');
    });

    it('exposes OpenSSL, records the versions, builds, generates the corpus, validates and runs the suite in order', () => {
        const order = [
            index(/if: runner\.os == 'Windows'[\s\S]*GITHUB_PATH/),
            index(/if: runner\.os == 'macOS'[\s\S]*GITHUB_PATH/),
            index('Record tool versions'),
            index('run: npm ci --ignore-scripts'),
            index('run: npm run build'),
            index('run: npm run corpus:pki'),
            index('npm run validate:pki'),
            index('run: npm run test:interop'),
        ];
        expect(order.every((i) => i >= 0), `steps: ${order.join(',')}`).toBe(true);
        for (let i = 1; i < order.length; i++) expect(order[i], `step ${i}`).toBeGreaterThan(order[i - 1]);
        expect(wf).toMatch(/PKINATIVE_INTEROP_REQUIRED:\s*'1'/);
        expect(steps[index('Record tool versions')]).toMatch(/openssl version/);
        expect(steps[index('Record tool versions')]).toMatch(/GITHUB_STEP_SUMMARY/);
    });

    it('uploads the manifest and the reports always, and writes a verdict summary', () => {
        const upload = steps[index('upload-artifact')];
        expect(upload).toMatch(/if: always\(\)/);
        expect(upload).toContain('test-output/pki/manifest.json');
        expect(upload).toContain('test-output/pki/reports/');
        const summary = steps[index('Job summary')];
        expect(summary).toMatch(/if: always\(\)/);
        expect(summary).toMatch(/GITHUB_STEP_SUMMARY/);
        expect(summary).toMatch(/INFRA/);
        expect(wf).not.toMatch(/^\s*continue-on-error:/m);
    });
});

/** Whether a setup-node step restores the npm cache, as the action decides it. */
function npmCacheEnabled(step: string, pkg: { packageManager?: string }): boolean {
    if (/^\s+cache:\s*['"]?npm['"]?\s*$/m.test(step)) return true;
    return (pkg.packageManager ?? '').startsWith('npm@') && !/^\s+package-manager-cache:\s*false\s*$/m.test(step);
}

describe('publish.yml', () => {
    const publish = readWorkflow('publish.yml');
    const jobs = jobSteps(publish);
    const pkg = JSON.parse(readText('package.json')) as { packageManager?: string };
    const grants = (job: string): string[] => {
        const block = /^ {4}permissions:\s*\n((?: {6}[a-z-]+:[^\n]*\n)+)/m.exec(jobBody(publish, job))?.[1] ?? '';
        return block.trim().split('\n').map((l) => l.replace(/#.*$/, '').trim()).sort();
    };
    const stepIndex = (job: string, needle: string | RegExp): number =>
        (jobs.get(job) ?? []).findIndex((s) => (typeof needle === 'string' ? s.includes(needle) : needle.test(s)));

    it('starts from a published release or a manual run, never from a tag push, without an NPM_TOKEN', () => {
        expect(publish).toMatch(/^on:\s*\n\s+release:\s*\n\s+types: \[published\]\s*\n\s+workflow_dispatch:\s*$/m);
        expect(publish).not.toMatch(/^\s+push:\s*$/m);
        expect(publish).not.toMatch(/secrets\.NPM_TOKEN/);
        expect(publish).toContain('SLSA Build L2');
    });

    it('runs guard → build → publish → attest, the npm-publish environment on one job, one release at a time', () => {
        expect([...jobs.keys()]).toEqual(['guard', 'build', 'publish', 'attest']);
        expect(jobBody(publish, 'build')).toMatch(/^ {4}needs:\s*guard\s*$/m);
        expect(jobBody(publish, 'publish')).toMatch(/^ {4}needs:\s*build\s*$/m);
        expect(jobBody(publish, 'attest')).toMatch(/^ {4}needs:\s*\[build, publish\]\s*$/m);
        expect([...publish.matchAll(/^\s*environment:/gm)]).toHaveLength(1);
        expect(jobBody(publish, 'publish')).toMatch(/^ {4}environment:\s*npm-publish\s*$/m);
        expect(publish).toMatch(/concurrency:\s*\n\s*group:\s*publish\s*\n\s*cancel-in-progress:\s*false/);
    });

    it('holds id-token: write only where nothing from the dev toolchain runs', () => {
        expect(grants('guard')).toEqual(['contents: read']);
        expect(grants('build')).toEqual(['contents: read']);
        expect(grants('publish')).toEqual(['contents: read', 'id-token: write']);
        expect(grants('attest')).toEqual(['attestations: write', 'contents: write', 'id-token: write']);
        const body = jobBody(publish, 'publish');
        expect(body).not.toMatch(/npm ci|npm run |npx |scripts\/|npm install/);
        const checkouts = (jobs.get('publish') ?? []).filter((s) => s.includes('actions/checkout@'));
        expect(checkouts).toHaveLength(1);
        expect(checkouts[0]).toMatch(/sparse-checkout: \.nvmrc\s*$/m);
    });

    it('refuses a branch, a mismatched tag and a 0.x version before any approval', () => {
        const guard = jobBody(publish, 'guard');
        expect(guard).not.toMatch(/(?:^\s*environment:|npm (?:ci|install|publish)|id-token)/m);
        expect(guard).toMatch(/if \[ "\$\{GITHUB_REF_TYPE\}" != "tag" \]; then[\s\S]*exit 1/);
        expect(guard).toContain('does not match package.json version');
        expect(guard).toMatch(/\[ "\$\{VERSION%%\.\*\}" = "0" \][\s\S]*no version below 1\.0\.0 is released/);
        const confirm = stepIndex('build', 'Confirm the guarded version');
        expect(confirm).toBeGreaterThanOrEqual(0);
        expect(confirm).toBeLessThan(stepIndex('build', 'run: npm ci --ignore-scripts'));
    });

    it('restores no dependency cache in a release job, and builds on the .nvmrc line', () => {
        const setups = [...jobs.values()].flat().filter((s) => s.includes('actions/setup-node@'));
        expect(setups).toHaveLength(3);
        for (const step of setups) {
            expect(npmCacheEnabled(step, pkg), step.split('\n')[0]).toBe(false);
            expect(step).toMatch(/node-version-file:\s*\.nvmrc/);
        }
        expect(publish).not.toMatch(/node-version:\s*'>=/);
        expect(npmCacheEnabled('      - uses: actions/setup-node@x\n        with:\n          node-version-file: .nvmrc', pkg)).toBe(true);
    });

    it('runs the publish gate with --require-all after OpenSSL and the linters, packs once and hands the tarball on with its digests', () => {
        const order = [
            'run: openssl version', 'Install zlint', 'Install pkilint', 'run: npx tsx scripts/gate.ts --publish --require-all',
            'run: npm pack --dry-run', 'Pack the tarball and record its digests', 'name: release-tarball',
        ].map((n) => stepIndex('build', n));
        expect(order.every((i) => i >= 0), String(order)).toBe(true);
        expect([...order].sort((a, b) => a - b)).toEqual(order);
        const gate = (jobs.get('build') ?? [])[order[3]] ?? '';
        expect(gate).toMatch(/PKINATIVE_INTEROP_REQUIRED:\s*'1'/);
        const pack = (jobs.get('build') ?? [])[order[5]] ?? '';
        expect(pack).toContain('TARBALL="pkinative-mcp-${VERSION}.tgz"');
        expect(pack).toMatch(/SHA256=\$\(sha256sum /);
        expect(pack).toMatch(/INTEGRITY="sha512-\$\(openssl dgst -sha512 -binary/);
        for (const output of ['tarball', 'sha256', 'integrity']) expect(jobBody(publish, 'build')).toMatch(new RegExp(`^ {6}${output}: \\$\\{\\{ steps\\.pack\\.outputs\\.${output} \\}\\}\\s*$`, 'm'));
        for (const hand of ['npm run validate:pki', 'npm run corpus:pki', 'npm run test:interop', 'npm run verify:samples', 'npm run test:coverage', 'npm run typecheck:all', 'npm run verify:tool-shape']) {
            expect(publish, hand).not.toContain(`run: ${hand}`);
        }
    });

    it('pins zlint by archive SHA-256 and pkilint by --require-hashes, both conditional on the requirements file, as is REQUIRE_LINT', () => {
        const steps = jobs.get('build') ?? [];
        const zlint = steps.find((s) => s.includes('Install zlint')) ?? '';
        expect(zlint).toMatch(/ZLINT_SHA256:\s*[0-9a-f]{64}/);
        expect(zlint).toMatch(/sha256sum --check --strict/);
        expect(zlint).toMatch(/--proto '=https'/);
        expect(zlint).toMatch(/if: steps\.lint\.outputs\.available == 'true'/);
        const pkilint = steps.find((s) => s.includes('Install pkilint')) ?? '';
        expect(pkilint).toMatch(/--require-hashes --no-deps --only-binary :all:/);
        expect(pkilint).toContain('scripts/data/lint-python-requirements.txt');
        expect(pkilint).toMatch(/if: steps\.lint\.outputs\.available == 'true'/);
        const gate = steps.find((s) => s.includes('scripts/gate.ts --publish')) ?? '';
        expect(gate).toMatch(/REQUIRE_LINT:\s*\$\{\{ steps\.lint\.outputs\.available == 'true' && '1' \|\| '' \}\}/);
        // The linters run in the job that holds no token: nothing of them is installed where npm is published from.
        for (const job of ['guard', 'publish', 'attest']) expect(jobBody(publish, job), job).not.toMatch(/zlint|pkilint/i);
    });

    it('uploads exactly the handed-on tarball, after both digests and its version, with a client pinned by content', () => {
        const steps = jobs.get('publish') ?? [];
        const verify = stepIndex('publish', 'Verify the tarball against the build job');
        const client = stepIndex('publish', 'Fetch and verify the pinned npm client');
        const upload = stepIndex('publish', /publish "\.\/\$\{TARBALL\}"/);
        expect(verify).toBeGreaterThanOrEqual(0);
        expect(client).toBeGreaterThanOrEqual(0);
        expect(verify).toBeLessThan(upload);
        expect(client).toBeLessThan(upload);
        expect(steps[verify]).toContain('sha256sum --check --strict');
        expect(steps[verify]).toContain('test "${TARBALL}" = "pkinative-mcp-${VERSION}.tgz"');
        expect(steps[client]).toContain('test "sha512-$(openssl dgst -sha512 -binary npm-client.tgz | base64 -w0)" = "${NPM_CLIENT_INTEGRITY}"');
        expect(steps[client]).toContain('test "$(node npm-client/package/bin/npm-cli.js --version)" = "${NPM_CLIENT_VERSION}"');
        expect(steps[upload]).toMatch(/publish "\.\/\$\{TARBALL\}" --provenance --access public\s*$/m);
        // One exact 11.x release, at least 11.5.1 (Trusted Publishing), pinned by content and never installed globally.
        const body = jobBody(publish, 'publish');
        const version = /^ {6}NPM_CLIENT_VERSION: (\d+)\.(\d+)\.(\d+)\s*$/m.exec(body);
        const [major, minor, patch] = (version ?? []).slice(1).map(Number);
        expect(major === 11 && ((minor ?? 0) > 5 || (minor === 5 && (patch ?? 0) >= 1))).toBe(true);
        expect(body).toMatch(/^ {6}NPM_CLIENT_INTEGRITY: sha512-[A-Za-z0-9+/]{86}==\s*$/m);
        expect(publish).not.toMatch(/npm install -g/);
        expect(publish).not.toMatch(/run: npm publish/);
    });

    it('attests the bytes npm serves, with the SBOMs and the Sigstore bundle attached to the release', () => {
        const attest = jobBody(publish, 'attest');
        const fetch = stepIndex('attest', 'Fetch the published tarball and check it against the build');
        expect(fetch).toBeGreaterThanOrEqual(0);
        expect(fetch).toBeLessThan(stepIndex('attest', 'npm audit signatures'));
        expect(stepIndex('attest', 'npm audit signatures')).toBeLessThan(stepIndex('attest', 'actions/attest-build-provenance@'));
        expect(attest).toContain('npm pack "pkinative-mcp@${VERSION}"');
        expect(attest).toContain('npm sbom --sbom-format cyclonedx --omit dev --package-lock-only > "pkinative-mcp-${VERSION}.cdx.json"');
        expect(attest).toContain('npm sbom --sbom-format spdx --omit dev --package-lock-only > "pkinative-mcp-${VERSION}.spdx.json"');
        expect(attest).toContain('npm sbom --sbom-format cyclonedx --package-lock-only > "pkinative-mcp-${VERSION}.toolchain.cdx.json"');
        expect(attest).not.toMatch(/cyclonedx-npm/);
        for (const f of ['.tgz', '.cdx.json', '.spdx.json', '.toolchain.cdx.json', '.sigstore.json']) expect(attest).toContain(`"pkinative-mcp-\${VERSION}${f}"`);
        const subjects = (jobs.get('attest') ?? []).find((s) => s.includes('actions/attest-build-provenance@')) ?? '';
        expect([...subjects.matchAll(/pkinative-mcp-\$\{\{ env\.VERSION \}\}(\.[a-z.]+)$/gm)].map((m) => m[1])).toEqual(['.tgz', '.cdx.json', '.spdx.json', '.toolchain.cdx.json']);
        expect(publish).not.toMatch(/gh release (create|edit|delete)/);
    });

    const attach = (): string => (jobs.get('attest') ?? []).find((s) => s.includes('gh release upload')) ?? '';
    const SIX = [...['.tgz', '.cdx.json', '.spdx.json', '.toolchain.cdx.json', '.sigstore.json'].map((f) => `"pkinative-mcp-\${VERSION}${f}"`), '"SHA256SUMS"'];

    it('attaches the five attested files and a SHA256SUMS of them, written after the bundle', () => {
        const step = attach();
        expect(step).toMatch(/sha256sum \\\n(?:\s+"pkinative-mcp-\$\{VERSION\}[^"]+" \\\n){4}\s+"pkinative-mcp-\$\{VERSION\}\.sigstore\.json" > SHA256SUMS/);
        expect(step.indexOf('cp "${BUNDLE}"')).toBeLessThan(step.indexOf('> SHA256SUMS'));
        const upload = step.slice(step.indexOf('gh release upload'));
        expect([...upload.matchAll(/"(?:pkinative-mcp-\$\{VERSION\}\.[a-z.]+|SHA256SUMS)"/g)].map((m) => m[0])).toEqual(SIX);
        expect(upload).toContain('--clobber --repo "${GITHUB_REPOSITORY}"');
    });

    it('fails the run when the release cannot be read, and never skips the upload in silence (pkinative #14)', () => {
        const step = attach();
        expect(step).toMatch(/if ! gh release view "v\$\{VERSION\}" --repo "\$\{GITHUB_REPOSITORY\}" --json tagName --jq \.tagName; then\s*\n\s+echo "::error::[^\n]+\n\s+exit 1\s*\n\s+fi/);
        expect(step).not.toMatch(/::notice::|::warning::/);
        expect(step).not.toMatch(/gh release view[^\n]*(?:>\s*\/dev\/null|2>&1)/);
        expect(step).not.toMatch(/\belse\b/);
        expect(step.indexOf('exit 1')).toBeLessThan(step.indexOf('gh release upload'));
    });

    it('reads the six names back from the release and holds the served files to the build digest and to SHA256SUMS', () => {
        const steps = jobs.get('attest') ?? [];
        const upload = steps.findIndex((s) => s.includes('gh release upload'));
        const check = steps.findIndex((s) => s.includes('name: Check the files the release carries'));
        expect(upload).toBeGreaterThan(-1);
        expect(check).toBe(upload + 1);
        const body = steps[check] ?? '';
        // EXPECTED names the same six as the upload, then the loop fetches the tarball and SHA256SUMS.
        expect([...body.matchAll(/"(?:pkinative-mcp-\$\{VERSION\}\.[a-z.]+|SHA256SUMS)"/g)].map((m) => m[0])).toEqual([...SIX, SIX[0], '"SHA256SUMS"']);
        expect(body).toContain("--json assets --jq '.assets[].name'");
        expect(body).toMatch(/if \[ "\$\{ATTACHED\}" != "\$\{EXPECTED\}" \]; then\s*\n\s+echo "::error::[^\n]+\n[^\n]+\n\s+exit 1/);
        expect(body).toContain('"https://github.com/${GITHUB_REPOSITORY}/releases/download/v${VERSION}/${FILE}"');
        expect(body).toMatch(/curl --fail [^\n]*--proto '=https'/);
        expect(body).not.toMatch(/curl[^\n]*(?:GH_TOKEN|Authorization)/);
        expect(body).toContain('echo "${SHA256}  ${RUNNER_TEMP}/served/pkinative-mcp-${VERSION}.tgz" | sha256sum --check --strict');
        expect(body).toContain('cmp "${RUNNER_TEMP}/served/SHA256SUMS" SHA256SUMS');
    });

    it('allows each job the endpoints it reaches, and no more than the job needs', () => {
        const endpoints = (job: string): string[] => [...((jobs.get(job) ?? [])[0] ?? '').matchAll(/^\s+([a-z0-9.-]+):443\s*$/gm)].map((m) => m[1]);
        expect(endpoints('guard')).toEqual(['github.com', 'api.github.com']);
        for (const host of ['registry.npmjs.org', 'release-assets.githubusercontent.com', 'pypi.org', 'files.pythonhosted.org']) expect(endpoints('build'), host).toContain(host);
        for (const host of ['registry.npmjs.org', 'fulcio.sigstore.dev', 'rekor.sigstore.dev', 'tuf-repo-cdn.sigstore.dev']) expect(endpoints('publish'), host).toContain(host);
        // The publishing job reaches neither PyPI nor the release download hosts.
        for (const host of ['pypi.org', 'files.pythonhosted.org', 'uploads.github.com']) expect(endpoints('publish'), host).not.toContain(host);
        // The download hosts the release URL redirects to, and the Sigstore instance of the attestation.
        for (const host of ['release-assets.githubusercontent.com', 'objects.githubusercontent.com', 'uploads.github.com', 'fulcio.sigstore.dev', 'rekor.sigstore.dev', 'tuf-repo-cdn.sigstore.dev']) expect(endpoints('attest'), host).toContain(host);
    });
});

// ── Certificate linters: one version, pinned in every place that names it ──

describe('certificate linters pinned in lock-step (publish.yml, SECURITY-INSIGHTS.yml, CONTRIBUTING.md, the requirements file)', () => {
    const publish = readWorkflow('publish.yml');
    const zlintStep = (jobSteps(publish).get('build') ?? []).find((s) => s.includes('Install zlint')) ?? '';
    const zlintVersion = /ZLINT_VERSION:\s*(\d+\.\d+\.\d+)\s*$/m.exec(zlintStep)?.[1];
    const zlintSha = /ZLINT_SHA256:\s*([0-9a-f]{64})\s*$/m.exec(zlintStep)?.[1];

    it('A2-012: publish.yml pins zlint to one exact version and verifies the archive against a 64-hex SHA-256', () => {
        expect(zlintVersion, 'ZLINT_VERSION').toMatch(/^\d+\.\d+\.\d+$/);
        expect(zlintSha, 'ZLINT_SHA256').toMatch(/^[0-9a-f]{64}$/);
        // The archive name derives from the version, the checksum is checked strictly, and the binary path the
        // gate receives names the same version — a bump that forgets one of the three fails here.
        expect(zlintStep).toContain('zlint_${ZLINT_VERSION}_Linux_x86_64.tar.gz');
        expect(zlintStep).toContain('releases/download/v${ZLINT_VERSION}/${ARCHIVE}');
        expect(zlintStep).toMatch(/echo "\$\{ZLINT_SHA256\}  \$\{RUNNER_TEMP\}\/\$\{ARCHIVE\}" \| sha256sum --check --strict/);
        expect(publish).toContain(`zlint_${zlintVersion}_Linux_x86_64/zlint`);
        expect((publish.match(/zlint_\d+\.\d+\.\d+_Linux_x86_64/g) ?? []).every((m) => m === `zlint_${zlintVersion}_Linux_x86_64`)).toBe(true);
    });

    it('A2-012: SECURITY-INSIGHTS.yml names the same zlint version, pinned by archive hash, under the publish gate', () => {
        const insights = readText('.github', 'SECURITY-INSIGHTS.yml');
        const entry = /- name: zlint\s*\n([\s\S]*?)(?=\n\s*- name: )/.exec(insights)?.[1];
        expect(entry, 'a zlint tool entry').toBeDefined();
        expect(entry).toContain(`v${zlintVersion}`);
        expect(entry).toMatch(/archive hash/);
        expect(entry).toMatch(/release:\s*true/);
        // No other version is quoted in the zlint entry.
        const quoted = [...(entry ?? '').matchAll(/\bv(\d+\.\d+\.\d+)\b/g)].map((m) => m[1]);
        expect(quoted.length).toBeGreaterThan(0);
        expect(new Set(quoted)).toEqual(new Set([zlintVersion]));
        const pkilint = /- name: pkilint\s*\n([\s\S]*?)(?=\n\s*- name: )/.exec(insights)?.[1];
        expect(pkilint, 'a pkilint tool entry').toBeDefined();
        expect(pkilint).toContain('scripts/data/lint-python-requirements.txt');
        expect(pkilint).toMatch(/release:\s*true/);
    });

    it('A2-012: CONTRIBUTING.md documents the same zlint version', () => {
        const contributing = readText('CONTRIBUTING.md');
        expect(contributing).toMatch(new RegExp(`zlint \\(v${escapeRegExp(zlintVersion ?? '')}\\b`));
        const quoted = [...contributing.matchAll(/zlint \(v(\d+\.\d+\.\d+)/g)].map((m) => m[1]);
        expect(new Set(quoted)).toEqual(new Set([zlintVersion]));
    });

    it('A2-012: pkilint is installed with --require-hashes from a requirements file where every requirement carries a sha256 hash', () => {
        const pkilintStep = (jobSteps(publish).get('build') ?? []).find((s) => s.includes('Install pkilint')) ?? '';
        expect(pkilintStep).toMatch(/pip install --require-hashes --no-deps --only-binary :all: -r scripts\/data\/lint-python-requirements\.txt/);
        const requirements = readText('scripts', 'data', 'lint-python-requirements.txt');
        const lines = requirements.split('\n').map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'));
        expect(lines.length).toBeGreaterThan(10);
        const packages: Array<{ name: string; version: string; hashes: number }> = [];
        for (const line of lines) {
            const requirement = /^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.!+-]+)\s*\\$/.exec(line);
            const hash = /^--hash=sha256:[0-9a-f]{64}\s*(\\)?$/.exec(line);
            expect(requirement !== null || hash !== null, `unexpected requirements line: ${line}`).toBe(true);
            if (requirement) packages.push({ name: requirement[1], version: requirement[2], hashes: 0 });
            else packages[packages.length - 1]!.hashes += 1;
        }
        for (const p of packages) expect(p.hashes, `${p.name}==${p.version} has no --hash=sha256:`).toBeGreaterThan(0);
        // pkilint itself is there, as a wheel (sdist builds are refused by --only-binary) with its hash.
        const pkilint = packages.find((p) => p.name === 'pkilint');
        expect(pkilint).toBeDefined();
        expect(pkilint!.version).toMatch(/^\d+\.\d+\.\d+$/);
        // The header documents the install line the workflow runs — the two cannot drift silently.
        expect(requirements).toContain('pip install --require-hashes --no-deps --only-binary :all: -r');
    });
});

describe('package.json publish settings', () => {
    const pkg = JSON.parse(readText('package.json')) as {
        publishConfig?: Record<string, unknown>;
        scripts: Record<string, string>;
        dependencies: Record<string, string>;
    };

    it('declares public access with provenance', () => {
        expect(pkg.publishConfig).toEqual({ access: 'public', provenance: true });
    });

    it('keeps exactly three runtime dependencies', () => {
        expect(Object.keys(pkg.dependencies).sort()).toEqual(['@modelcontextprotocol/server', 'pkinative', 'zod']);
    });

    it('does not rely on lifecycle scripts that .npmrc disables', () => {
        // ignore-scripts=true: `prepare` would never run, so the build is a gate step.
        expect(pkg.scripts['prepare']).toBeUndefined();
        expect(pkg.scripts['prepublishOnly']).toBe('npm run build');
    });

    it('exposes the opt-in git hooks', () => {
        expect(pkg.scripts['hooks:install']).toBe('node scripts/install-git-hooks.mjs');
        expect(pkg.scripts['hooks:uninstall']).toBe('node scripts/install-git-hooks.mjs --uninstall');
        expect(existsSync(join(ROOT, '.githooks', 'pre-commit'))).toBe(true);
        expect(existsSync(join(ROOT, '.githooks', 'pre-push'))).toBe(true);
        expect(readText('.githooks', 'pre-push')).toContain('scripts/gate.ts --fast');
        expect(readText('.githooks', 'pre-commit')).toMatch(/npm run lint/);
    });

    it('names every script the workflows call', () => {
        for (const script of ['build', 'test:generate', 'test:interop', 'corpus:pki', 'validate:pki', 'verify:docs', 'typecheck:scripts', 'agents:rules', 'compat:previous']) {
            expect(pkg.scripts[script], script).toBeDefined();
        }
        // Every `npm run <script>` of every workflow names a script of package.json.
        for (const f of workflowFiles) {
            for (const m of readWorkflow(f).matchAll(/\bnpm run ([a-z][a-z0-9:-]*)/g)) expect(pkg.scripts[m[1]], `${f}: npm run ${m[1]}`).toBeDefined();
        }
    });
});

// ── Sample regression: a required check with no paths filter ─────────

describe('sample-regression.yml', () => {
    const wf = readWorkflow('sample-regression.yml');

    it('runs on every push and pull request, with no paths filter, deciding the scope inside', () => {
        expect(wf).toMatch(/^on:\s*\n\s*push:\s*\n\s*branches:[^\n]*\n\s*pull_request:/m);
        expect(wf).not.toMatch(/^\s*paths(-ignore)?:/m);
        expect(wf).toMatch(/package-lock\\\.json/);
        expect(wf).toMatch(/tests\/fixtures\//); // the OpenSSL fixtures the samples sign with
        expect(reported('sample-regression.yml')).toEqual(['sample-regression']);
        // The base commit reaches the scope script through the environment, never as text pasted into it.
        const scope = (jobSteps(wf).get('sample-regression') ?? []).find((s) => s.includes('id: scope')) ?? '';
        expect(scope).toMatch(/BASE: \$\{\{ github\.event\.pull_request\.base\.sha \}\}/);
        expect(scope).toContain('git diff --name-only "${BASE}...HEAD"');
    });

    it('builds the server before generating and verifying strictly', () => {
        const steps = jobSteps(wf).get('sample-regression') ?? [];
        const index = (needle: string): number => steps.findIndex((s) => s.includes(needle));
        expect(index('run: npm run build')).toBeGreaterThan(index('run: npm ci --ignore-scripts'));
        expect(index('run: npm run test:generate')).toBeGreaterThan(index('run: npm run build'));
        expect(index('run: npx tsx scripts/verify-samples.ts --strict')).toBeGreaterThan(index('run: npm run test:generate'));
    });
});

// ── Dependency hygiene ───────────────────────────────────────────────

describe('dependency review and audit', () => {
    it('reviews every pull request for high vulnerabilities and licences, every exception named package by package', () => {
        const review = readWorkflow('dependency-review.yml');
        expect(review).toMatch(/^on:\s*\n\s*pull_request:/m);
        expect(review).toMatch(/uses: actions\/dependency-review-action@[0-9a-f]{40}/);
        // Blocking: the job is a required check, and a high advisory or a licence off the list fails it.
        expect(review).toMatch(/fail-on-severity:\s*high/);
        expect(reported('dependency-review.yml')).toEqual(['dependency-review']);
        expect(requiredContexts()).toContain('dependency-review');
        expect(review).toMatch(/allow-licenses:\s*MIT, ISC, BSD-2-Clause, BSD-3-Clause, Apache-2.0, 0BSD, CC0-1.0, Unlicense, BlueOak-1.0.0, Python-2.0\s*$/m);
        expect(review).not.toMatch(/^\s*deny-licenses:/m);
        expect(review).not.toMatch(/allow-licenses:.*(MPL|MIT-0|LicenseRef|GPL)/);
        expect(review).toMatch(/comment-summary-in-pr:\s*on-failure/);
        // Every per-package exemption is Vitest's bundler (npm), a pinned line of a CI-only Python tool (pypi) —
        // the certificate linters, or reuse and its GPL dependency (workflow lint) — or caniuse-lite, which is in
        // the lockfile of the fuzzing engine only. Nothing that ships, and never a licence allowed wholesale.
        const exempted = [...review.matchAll(/pkg:(npm|pypi)\/([a-z0-9-]+)/g)].map((m) => ({ type: m[1], name: m[2], purl: m[0] }));
        expect(exempted.length).toBeGreaterThan(0);
        expect(new Set(exempted.map((e) => e.purl)).size).toBe(exempted.length);
        const pinned = `${readText('scripts', 'data', 'lint-python-requirements.txt')}\n${readText('scripts', 'data', 'reuse-requirements.txt')}`;
        const engineLock = readText('.clusterfuzzlite', 'engine', 'package-lock.json');
        const manifest = JSON.parse(readText('package.json')) as { dependencies: Record<string, string>; devDependencies?: Record<string, string> };
        const declared = [...Object.keys(manifest.dependencies), ...Object.keys(manifest.devDependencies ?? {})];
        for (const e of exempted) {
            expect(declared, e.purl).not.toContain(e.name);
            if (e.type === 'npm' && e.name === 'caniuse-lite') expect(engineLock).toContain('"node_modules/caniuse-lite"');
            else if (e.type === 'npm') expect(e.name, e.purl).toMatch(/^lightningcss(?:-[a-z0-9-]+)?$/);
            else expect(pinned, e.purl).toMatch(new RegExp(`^${escapeRegExp(e.name)}==`, 'mi'));
        }
        for (const name of ['pkilint', 'cffi', 'iso4217', 'publicsuffixlist', 'reuse', 'python-debian']) expect(review).toContain(`pkg:pypi/${name}`);
    });

    it('audits the lockfile weekly with npm audit and a pinned OSV-Scanner', () => {
        const audit = readWorkflow('audit.yml');
        expect(audit).toMatch(/schedule:\s*\n\s*- cron:/);
        expect(audit).toMatch(/workflow_dispatch:/);
        expect([...jobSteps(audit).keys()]).toEqual(['audit', 'osv']);
        expect(audit).toMatch(/run: npm ci --ignore-scripts/);
        expect(audit).toMatch(/run: npm audit --audit-level=high/);
        const osv = jobBody(audit, 'osv');
        expect(osv).toMatch(/uses: actions\/setup-go@[0-9a-f]{40} # v\d+\.\d+\.\d+/);
        expect(osv).toMatch(/go install github\.com\/google\/osv-scanner\/v2\/cmd\/osv-scanner@v\d+\.\d+\.\d+\n/);
        expect(osv).toMatch(/run: osv-scanner scan source --lockfile package-lock\.json\s*$/m);
        expect(osv).not.toMatch(/npm (?:ci|install)/); // the scanner reads the lockfile; nothing of the tree is installed beside it
    });

    it('.npmrc, .nvmrc and .node-version carry the contributor defaults', () => {
        expect(readText('.npmrc')).toBe('ignore-scripts=true\nfund=false\naudit-level=high\n');
        expect(readText('.node-version')).toBe('22\n');
        expect(readText('.nvmrc')).toBe('22\n');
    });

    it('keeps dependabot on npm, github-actions, pip (the hash-pinned tool files), the fuzzing engine and its base image, weekly, seven days behind', () => {
        const bot = readText('.github', 'dependabot.yml');
        const blocks = bot.split(/^ {2}- package-ecosystem: /m).slice(1);
        // npm twice: the package, and the fuzzing engine pinned under .clusterfuzzlite/engine; docker: its base image.
        expect(blocks.map((b) => b.split('\n')[0]?.trim()).sort()).toEqual(['docker', 'github-actions', 'npm', 'npm', 'pip']);
        expect((bot.match(/interval:\s*weekly/g) ?? []).length).toBe(blocks.length);
        // A release younger than a week is not proposed: a compromised one is usually withdrawn within days.
        for (const block of blocks) expect(Number(/cooldown:\s*\n\s+default-days: (\d+)/.exec(block)?.[1]), block.split('\n')[0]).toBeGreaterThanOrEqual(7);
        expect(blocks.find((b) => b.startsWith('pip'))).toMatch(/directory: \/scripts\/data\s*$/m);
        expect(blocks.find((b) => b.startsWith('docker'))).toMatch(/directory: \/\.clusterfuzzlite\s*$/m);
        expect(blocks.some((b) => b.startsWith('npm') && /directory: \/\.clusterfuzzlite\/engine\s*$/m.test(b))).toBe(true);
        for (const name of ['typescript', 'eslint', 'vitest']) expect(bot).toMatch(new RegExp(`dependency-name:\\s*"${name}"\\s*\\n\\s*update-types:\\s*\\["version-update:semver-major"\\]`));
        // The engine is never swept into the grouped dev-dependency pull request: a pkinative bump is
        // reviewed alone, with its release note (AGENTS.md §Never touch).
        const root = blocks.find((b) => b.startsWith('npm') && /directory: \/\s*$/m.test(b)) ?? '';
        expect(root).toMatch(/dev-dependencies:\s*\n\s+patterns:\s*\n\s+- "\*"\s*\n\s+exclude-patterns:\s*\n\s+- "pkinative"\s*$/m);
    });

    it('protects release tags with a ruleset the maintainer creates tags under', () => {
        const tags = JSON.parse(readText('.github', 'rulesets', 'tags.json')) as {
            target: string; conditions: { ref_name: { include: string[] } }; rules: Array<{ type: string }>;
        };
        expect(tags.target).toBe('tag');
        expect(tags.conditions.ref_name.include).toEqual(['refs/tags/v*']);
        expect(tags.rules.map((r) => r.type).sort()).toEqual(['deletion', 'non_fast_forward', 'update']);
    });

    it('main ruleset: no deletion, no force push, pull request required with threads resolved', () => {
        const main = JSON.parse(readText('.github', 'rulesets', 'main.json')) as {
            target: string; rules: Array<{ type: string; parameters?: Record<string, unknown> }>;
        };
        expect(main.target).toBe('branch');
        const types = main.rules.map((r) => r.type);
        expect(types).toEqual(expect.arrayContaining(['deletion', 'non_fast_forward', 'pull_request', 'required_status_checks']));
        const pr = main.rules.find((r) => r.type === 'pull_request')?.parameters ?? {};
        expect(pr['required_review_thread_resolution']).toBe(true);
    });
});

// ── Fuzzing: advisory, coverage-guided, outside the manifest ─────────

describe('fuzz.yml and .clusterfuzzlite/', () => {
    const fuzz = readWorkflow('fuzz.yml');

    it('builds and runs the targets with ClusterFuzzLite: five minutes a pull request, thirty a week', () => {
        expect([...jobSteps(fuzz).keys()]).toEqual(['code-change', 'batch']);
        expect(jobBody(fuzz, 'code-change')).toMatch(/if: github\.event_name == 'pull_request'/);
        expect(jobBody(fuzz, 'batch')).toMatch(/if: github\.event_name != 'pull_request'/);
        expect(jobBody(fuzz, 'code-change')).toMatch(/fuzz-seconds: 300\s*\n\s+mode: code-change/);
        expect(jobBody(fuzz, 'batch')).toMatch(/fuzz-seconds: 1800\s*\n\s+mode: batch/);
        expect(fuzz).toMatch(/schedule:\s*\n(?:\s*#[^\n]*\n)*\s*- cron:/);
        const actions = [...fuzz.matchAll(/uses: (google\/clusterfuzzlite\/actions\/[a-z_]+)@[0-9a-f]{40} # v1$/gm)].map((m) => m[1]);
        expect(actions).toEqual(['google/clusterfuzzlite/actions/build_fuzzers', 'google/clusterfuzzlite/actions/run_fuzzers', 'google/clusterfuzzlite/actions/build_fuzzers', 'google/clusterfuzzlite/actions/run_fuzzers']);
        // security-events: write on the one job that uploads a SARIF, nowhere else.
        expect([...fuzz.matchAll(/security-events: write/g)]).toHaveLength(1);
        expect(jobBody(fuzz, 'code-change')).toMatch(/output-sarif: true/);
        // Non-blocking: never a required check, and never painted green by continue-on-error.
        for (const name of reported('fuzz.yml')) expect(requiredContexts()).not.toContain(name);
        expect(fuzz).not.toMatch(/^\s+continue-on-error:/m);
        expect(fuzz).not.toMatch(/secrets\.(?!GITHUB_TOKEN\b)/);
    });

    it('keeps Jazzer.js out of the manifest: an isolated package with one exact version and its own lockfile, a base image pinned by digest', () => {
        const engine = JSON.parse(readText('.clusterfuzzlite', 'engine', 'package.json')) as { private?: boolean; dependencies?: Record<string, string>; devDependencies?: Record<string, string>; overrides?: Record<string, string> };
        expect(engine.private).toBe(true);
        expect(Object.entries(engine.dependencies ?? {})).toEqual([['@jazzer.js/core', expect.stringMatching(/^\d+\.\d+\.\d+$/)]]);
        expect(engine.devDependencies).toBeUndefined();
        // An override (a patched transitive package, e.g. tar for dependency-review) names one exact version too.
        for (const [name, version] of Object.entries(engine.overrides ?? {})) expect(version, name).toMatch(/^\d+\.\d+\.\d+$/);
        expect(existsSync(join(ROOT, '.clusterfuzzlite', 'engine', 'package-lock.json'))).toBe(true);
        const manifest = JSON.parse(readText('package.json')) as { dependencies: Record<string, string>; devDependencies?: Record<string, string> };
        for (const name of [...Object.keys(manifest.dependencies), ...Object.keys(manifest.devDependencies ?? {})]) {
            expect(name, name).not.toMatch(/^@jazzer\.js\/|^esbuild$/);
        }
        expect(readText('.clusterfuzzlite', 'Dockerfile')).toMatch(/^FROM gcr\.io\/oss-fuzz-base\/base-builder-javascript:ubuntu-24-04@sha256:[0-9a-f]{64}$/m);
        expect(readText('.clusterfuzzlite', 'project.yaml')).toMatch(/^language: javascript$[\s\S]*^base_os_version: ubuntu-24-04$/m);
    });

    it('builds every target from the locked tree, then swaps in the engine and keeps the manifest src/engine.ts reads', () => {
        const build = readText('.clusterfuzzlite', 'build.sh');
        const order = [
            '\nnpm ci --ignore-scripts\n',
            "target: 'node20'",
            'cp node_modules/pkinative/package.json "$manifest/package.json"',
            '(cd .clusterfuzzlite/engine && npm ci --ignore-scripts)',
            'cp "$manifest/package.json" node_modules/pkinative/package.json',
            'compile_javascript_fuzzer pkinative-mcp "dist/fuzz/${target}.js"',
        ].map((needle) => build.indexOf(needle));
        expect(order.every((i) => i >= 0), String(order)).toBe(true);
        expect([...order].sort((a, b) => a - b)).toEqual(order);
        // .npmrc does not set engine-strict, so nothing lifts it: not the image's install, not a workflow.
        expect(readText('.npmrc')).not.toContain('engine-strict');
        expect(build).not.toMatch(/--engine-strict/);
        for (const f of workflowFiles) expect(readWorkflow(f), f).not.toContain('engine-strict');
        // Every install of the image is `npm ci --ignore-scripts`: no lifecycle script, nothing resolved.
        for (const m of build.matchAll(/^[^#\n]*\bnpm (?:ci|install|i)\b[^\n]*$/gm)) expect(m[0]).toContain('npm ci --ignore-scripts');
        expect(build).not.toMatch(/^[^#\n]*\bnpm (?:install|i)\b/m);
    });
});

// ── Contributor checklist parity ─────────────────────────────────────

describe('pull request template', () => {
    const template = readText('.github', 'pull_request_template.md');
    const contributing = join(ROOT, 'CONTRIBUTING.md');

    it('lists the gate, the release flow and the PKI-specific checks', () => {
        expect(template).toMatch(/`npm run gate` passes/);
        for (const mention of ['ROADMAP.md', 'release-notes/vX.Y.Z.md', 'rebaseline', 'AGENT_RULES.md', 'TOOL_API_VERSION', 'corpus:pki', 'test:interop', 'No secret in the diff', 'assertResultClean']) {
            expect(template).toContain(mention);
        }
    });

    it.skipIf(!existsSync(contributing))('mirrors CONTRIBUTING.md §Pull Request Checklist word for word', () => {
        const section = /## Pull Request Checklist\s*\n([\s\S]*?)\n## /.exec(readText('CONTRIBUTING.md'));
        expect(section).not.toBeNull();
        const items = section![1].split('\n').filter((l) => l.startsWith('- [ ]'));
        expect(items.length).toBeGreaterThan(5);
        // Links are rewritten to reach CONTRIBUTING.md from .github/; the wording is identical.
        const normalise = (s: string): string => s.replace(/\]\((?:\.\.\/CONTRIBUTING\.md)?#/g, '](#');
        for (const item of items) expect(normalise(template), item.slice(0, 60)).toContain(normalise(item));
        const templateItems = template.split('\n').filter((l) => l.startsWith('- [ ]'));
        expect(templateItems.map(normalise).sort()).toEqual(items.map(normalise).sort());
    });
});
