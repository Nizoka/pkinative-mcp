// The assets rule of verify-docs (ported from pkinative-cli): the picture a
// reader sees before reading, and the addresses a reader or a tool writes to.
//
//   docs/assets/demo.gif, demo.png   the README demo (scripts/build-demo-gif.ts),
//                                    a GIF89a under its byte budget
//   README.md                        shows the demo, with a text alternative
//   CITATION.cff, SECURITY.md,       the project's site and its two addresses:
//   security.txt, SECURITY-INSIGHTS  hello@ for people, security@ for reports
//
// A social preview is optional here: when docs/data/assets.json declares one
// (as pkinative-cli does), its SVG source is pinned by its LF-normalised
// SHA-256, so an edit without re-rasterising the PNG fails, and the PNG has the
// declared size.

import { createHash } from 'node:crypto';

export const SITE = 'https://pkinative.dev';
export const HELLO = 'hello@pkinative.dev';
export const SECURITY_MAIL = 'security@pkinative.dev';

export interface AssetsManifest {
    readonly socialPreview?: { readonly svg: string; readonly png: string; readonly width: number; readonly height: number; readonly svgSha256: string };
    readonly demo: { readonly gif: string; readonly png: string; readonly budget: number };
}

export interface AssetsInputs {
    readonly manifest: AssetsManifest;
    /** Bytes of each file the manifest names; undefined when it is missing. */
    readonly file: (path: string) => Uint8Array | undefined;
    readonly readme: string;
    readonly citation: string;
    readonly security: string;
    readonly securityTxt: string;
    readonly securityInsights: string;
}

/** The SHA-256 of a text file with its line endings normalised to LF, as git stores it. */
export const textSha256 = (bytes: Uint8Array): string => createHash('sha256').update(Buffer.from(bytes).toString('utf8').replace(/\r\n/g, '\n')).digest('hex');

/** The width and height of a PNG, from its IHDR chunk; undefined for anything else. */
export function pngSize(bytes: Uint8Array): { width: number; height: number } | undefined {
    const b = Buffer.from(bytes);
    if (b.length < 24 || b.readUInt32BE(0) !== 0x89504e47 || b.toString('latin1', 12, 16) !== 'IHDR') return undefined;
    return { width: b.readUInt32BE(16), height: b.readUInt32BE(20) };
}

export function checkAssets(input: AssetsInputs): string[] {
    const out: string[] = [];
    const { socialPreview: sp, demo } = input.manifest;

    if (sp !== undefined) {
        const svg = input.file(sp.svg);
        if (svg === undefined) out.push(`${sp.svg} is missing`);
        else if (textSha256(svg) !== sp.svgSha256) out.push(`${sp.svg} changed since ${sp.png} was rasterised: re-rasterise it (the command is in its header comment) and update svgSha256 in docs/data/assets.json`);
        const png = input.file(sp.png);
        const size = png === undefined ? undefined : pngSize(png);
        if (size === undefined) out.push(`${sp.png} is missing or not a PNG`);
        else if (size.width !== sp.width || size.height !== sp.height) out.push(`${sp.png} is ${String(size.width)}x${String(size.height)}, not ${String(sp.width)}x${String(sp.height)}`);
    }

    const gif = input.file(demo.gif);
    if (gif === undefined || Buffer.from(gif).toString('latin1', 0, 6) !== 'GIF89a') out.push(`${demo.gif} is missing or not a GIF89a: run npm run build && npm run demo:gif`);
    else if (gif.length > demo.budget) out.push(`${demo.gif} is ${String(gif.length)} bytes, over its ${String(demo.budget)}-byte budget`);
    if (pngSize(input.file(demo.png) ?? new Uint8Array()) === undefined) out.push(`${demo.png} is missing or not a PNG: run npm run demo:gif`);
    // The path is compared as a string, never spliced into a pattern.
    const shown = [...input.readme.matchAll(/<img\b[^>]*>/g)].some(([tag]) => tag.startsWith(`<img src="${demo.gif}"`) && /\balt="[^"]+"/.test(tag));
    if (!shown) out.push(`README.md does not show ${demo.gif} with a text alternative (alt)`);

    if (!input.citation.includes(`website: "${SITE}"`)) out.push(`CITATION.cff does not give the website ${SITE}`);
    if (!input.citation.includes(`email: "${HELLO}"`)) out.push(`CITATION.cff does not give the address ${HELLO}`);
    for (const [file, text] of [['SECURITY.md', input.security], ['docs/.well-known/security.txt', input.securityTxt], ['.github/SECURITY-INSIGHTS.yml', input.securityInsights]] as const) {
        if (!text.includes(SECURITY_MAIL)) out.push(`${file} does not give the reporting address ${SECURITY_MAIL}`);
    }
    if (!input.securityTxt.includes(`Contact: mailto:${SECURITY_MAIL}`)) out.push(`docs/.well-known/security.txt has no Contact: mailto:${SECURITY_MAIL} line (RFC 9116 §2.5.3)`);
    for (const [file, text] of [['CITATION.cff', input.citation], ['SECURITY.md', input.security]] as const) {
        const foreign = /\b(?:pdfnative|zipnative)\.dev\b/.exec(text);
        if (foreign !== null) out.push(`${file} names ${foreign[0]}, a sibling project's site`);
    }
    return out;
}
