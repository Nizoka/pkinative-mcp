// The assets rule of verify-docs (scripts/lib/assets.ts, ported from
// pkinative-cli): the README demo is shown and in budget, and the site and the
// two addresses are the project's. Each condition is perturbed once.
import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { BUDGET, highlightJson, outputLine } from '../../scripts/build-demo-gif.js';
import { checkAssets, pngSize, textSha256, type AssetsInputs, type AssetsManifest } from '../../scripts/lib/assets.js';

const manifest = JSON.parse(readFileSync('docs/data/assets.json', 'utf8')) as AssetsManifest;
const disk = (path: string): Uint8Array | undefined => (existsSync(path) ? new Uint8Array(readFileSync(path)) : undefined);
const repo = (): AssetsInputs => ({
    manifest,
    file: disk,
    readme: readFileSync('README.md', 'utf8'),
    citation: readFileSync('CITATION.cff', 'utf8'),
    security: readFileSync('SECURITY.md', 'utf8'),
    securityTxt: readFileSync('docs/.well-known/security.txt', 'utf8'),
    securityInsights: readFileSync('.github/SECURITY-INSIGHTS.yml', 'utf8'),
});
/** The repository with one file replaced. */
const withFile = (path: string, bytes: Uint8Array | undefined): AssetsInputs => ({ ...repo(), file: (p) => (p === path ? bytes : disk(p)) });

/** The first 24 bytes of a PNG of that size: the signature and the head of IHDR. */
function pngHead(width: number, height: number): Buffer {
    const b = Buffer.alloc(24);
    b.writeUInt32BE(0x89504e47, 0);
    b.writeUInt32BE(0x0d0a1a0a, 4);
    b.writeUInt32BE(13, 8);
    b.write('IHDR', 12, 'latin1');
    b.writeUInt32BE(width, 16);
    b.writeUInt32BE(height, 20);
    return b;
}

describe('assets rule', () => {
    it('holds for the repository', () => {
        expect(checkAssets(repo())).toEqual([]);
        expect(manifest.demo.budget).toBe(BUDGET);
        // 800 x 330 CSS pixels at twice the density, as the demo of pkinative-cli.
        expect(pngSize(disk(manifest.demo.png) ?? new Uint8Array())).toEqual({ width: 1600, height: 660 });
    });

    it('catches a demo that is missing, not a GIF89a, over budget or not shown', () => {
        expect(checkAssets(withFile(manifest.demo.gif, undefined))).toEqual([expect.stringContaining('docs/assets/demo.gif is missing or not a GIF89a')]);
        expect(checkAssets(withFile(manifest.demo.gif, Buffer.from('GIF87a....')))).toEqual([expect.stringContaining('not a GIF89a')]);
        expect(checkAssets(withFile(manifest.demo.gif, Buffer.concat([Buffer.from('GIF89a'), Buffer.alloc(manifest.demo.budget)])))).toEqual([expect.stringContaining('over its 1048576-byte budget')]);
        expect(checkAssets(withFile(manifest.demo.png, undefined))).toEqual([expect.stringContaining('docs/assets/demo.png is missing')]);
        expect(checkAssets(withFile(manifest.demo.png, Buffer.from('GIF89a')))).toEqual([expect.stringContaining('docs/assets/demo.png is missing or not a PNG')]);
        const readme = repo().readme;
        expect(checkAssets({ ...repo(), readme: readme.replace(/ alt="[^"]+"/, '') })).toEqual([expect.stringContaining('with a text alternative')]);
        expect(checkAssets({ ...repo(), readme: readme.replace('<img src="docs/assets/demo.gif"', '<img src="docs/assets/other.gif"') })).toEqual([expect.stringContaining('does not show docs/assets/demo.gif')]);
    });

    it('checks a social preview when the manifest declares one: a stale SVG, a PNG of the wrong size or kind, a missing file', () => {
        const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg">\n<text>pkinative-mcp</text>\n</svg>\n');
        const declared: AssetsManifest = { ...manifest, socialPreview: { svg: 'docs/assets/social-preview.svg', png: 'docs/assets/social-preview.png', width: 1280, height: 640, svgSha256: textSha256(svg) } };
        const files = (over: Readonly<Record<string, Uint8Array | undefined>>): AssetsInputs => ({
            ...repo(),
            manifest: declared,
            file: (p) => (p in over ? over[p] : p === 'docs/assets/social-preview.svg' ? svg : p === 'docs/assets/social-preview.png' ? pngHead(1280, 640) : disk(p)),
        });
        expect(checkAssets(files({}))).toEqual([]);
        expect(pngSize(pngHead(1280, 640))).toEqual({ width: 1280, height: 640 });
        // Line endings alone do not make it stale: git stores LF.
        expect(textSha256(Buffer.from(svg.toString('utf8').replace(/\n/g, '\r\n')))).toBe(declared.socialPreview?.svgSha256);
        expect(checkAssets(files({ 'docs/assets/social-preview.svg': Buffer.from(svg.toString('utf8').replace('pkinative-mcp', 'pkinative-mcp 2')) }))).toEqual([expect.stringContaining('changed since docs/assets/social-preview.png was rasterised')]);
        expect(checkAssets(files({ 'docs/assets/social-preview.png': pngHead(1200, 640) }))).toEqual(['docs/assets/social-preview.png is 1200x640, not 1280x640']);
        expect(checkAssets(files({ 'docs/assets/social-preview.png': Buffer.from('GIF89a') }))).toEqual([expect.stringContaining('missing or not a PNG')]);
        expect(checkAssets(files({ 'docs/assets/social-preview.svg': undefined }))).toEqual(['docs/assets/social-preview.svg is missing']);
    });

    it('catches a sibling site, and a missing hello@ or security@ address', () => {
        const r = repo();
        expect(checkAssets({ ...r, citation: r.citation.replace('https://pkinative.dev', 'https://pdfnative.dev') })).toEqual([
            'CITATION.cff does not give the website https://pkinative.dev',
            'CITATION.cff names pdfnative.dev, a sibling project\'s site',
        ]);
        expect(checkAssets({ ...r, citation: r.citation.replace('hello@pkinative.dev', 'hello@example.test') })).toEqual(['CITATION.cff does not give the address hello@pkinative.dev']);
        expect(checkAssets({ ...r, security: r.security.split('security@pkinative.dev').join('x') })).toEqual(['SECURITY.md does not give the reporting address security@pkinative.dev']);
        expect(checkAssets({ ...r, securityTxt: r.securityTxt.replace(/Contact: mailto:security@pkinative\.dev\r?\n/, '') })).toEqual([
            'docs/.well-known/security.txt does not give the reporting address security@pkinative.dev',
            'docs/.well-known/security.txt has no Contact: mailto:security@pkinative.dev line (RFC 9116 §2.5.3)',
        ]);
        expect(checkAssets({ ...r, securityInsights: r.securityInsights.split('security@pkinative.dev').join('x') })).toEqual(['.github/SECURITY-INSIGHTS.yml does not give the reporting address security@pkinative.dev']);
    });
});

describe('demo colouring', () => {
    it('colours a verdict, a reason code and a JSON member as the demo of pkinative-cli does', () => {
        expect(outputLine('verify_certificate_chain: NOT OK — PKI_REASON_NAME_MISMATCH (x <y>).')).toBe(
            '<span class="dim">verify_certificate_chain: </span><span class="ko">NOT OK</span><span class="dim"> — </span><span class="code">PKI_REASON_NAME_MISMATCH</span><span class="dim"> (x &lt;y&gt;).</span>',
        );
        expect(outputLine('verify_certificate_chain: OK — chain valid')).toContain('<span class="ok">OK</span>');
        expect(outputLine('  PKI_REASON_NAME_MISMATCH  RFC 6125')).toBe('<span class="dim">  </span><span class="code">PKI_REASON_NAME_MISMATCH</span><span class="dim">  RFC 6125</span>');
        // An ISO instant stays on one line.
        expect(outputLine('at 2027-01-01T00:00:00.000Z;')).toBe('<span class="dim">at <span class="nb">2027-01-01T00:00:00.000Z</span>;</span>');
        expect(highlightJson('{"valid":false,"reasonCodes":["PKI_REASON_NAME_MISMATCH"],"n":2}')).toBe(
            '{<span class="kw">"valid":</span><span class="fn">false</span>,<wbr><span class="kw">"reasonCodes":</span>[<span class="code">"PKI_REASON_NAME_MISMATCH"</span>],<wbr><span class="kw">"n":</span><span class="fn">2</span>}',
        );
    });
});
