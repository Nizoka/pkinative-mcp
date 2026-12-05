// The funding rule of verify-docs: the ways to fund the project agree in the
// five places a reader or a tool looks (issue #22, as pkinative-cli does), and
// the one Bitcoin address is the same everywhere and passes its bech32 checksum.
//
//   .github/FUNDING.yml   GitHub's Sponsor button
//   package.json funding  npm fund, and the npm package page
//   README.md             the repository's front page and the npm page
//   SUPPORT.md            "### Bitcoin": the address, its BIP-21 link
//   funding.json          the fundingjson.org manifest

import { decodeSegwitAddress } from './bech32.js';

export const SPONSORS = 'https://github.com/sponsors/Nizoka';
export const PLIKA = 'https://plika.app';
export const BITCOIN_ANCHOR = 'https://github.com/Nizoka/pkinative-mcp/blob/main/SUPPORT.md#bitcoin';

export interface FundingInputs {
    readonly fundingYml: string;
    readonly packageFunding: unknown;
    readonly readme: string;
    readonly support: string;
    readonly fundingJson: string;
}

const ADDRESS = /\b(?:bc|tb)1[02-9ac-hj-np-z]{6,87}\b/gi;

export function checkFunding(input: FundingInputs): string[] {
    const out: string[] = [];
    const found = new Map<string, string[]>();
    for (const [file, text] of [['README.md', input.readme], ['SUPPORT.md', input.support], ['funding.json', input.fundingJson]] as const) {
        const addresses = new Set(text.match(ADDRESS) ?? []);
        if (addresses.size === 0) out.push(`${file} names no Bitcoin address`);
        for (const a of addresses) found.set(a, [...(found.get(a) ?? []), file]);
    }
    if (found.size > 1) out.push(`the Bitcoin address differs between files: ${[...found].map(([a, f]) => `${a} (${f.join(', ')})`).join('; ')}`);
    for (const address of found.keys()) {
        const decoded = decodeSegwitAddress(address);
        if (typeof decoded === 'string') out.push(`${address}: not a valid SegWit address (${decoded})`);
        else if (decoded.hrp !== 'bc') out.push(`${address}: not a mainnet address`);
        if (!input.support.includes(`bitcoin:${address}`)) out.push(`SUPPORT.md gives no BIP-21 URI bitcoin:${address}`);
    }
    if (!/^### Bitcoin$/m.test(input.support)) out.push('SUPPORT.md has no "### Bitcoin" section, the anchor FUNDING.yml and package.json link to');
    for (const url of [SPONSORS.replace('https://github.com/sponsors/', 'github: '), PLIKA, BITCOIN_ANCHOR]) {
        if (!input.fundingYml.includes(url)) out.push(`.github/FUNDING.yml does not name ${url}`);
    }
    const urls = Array.isArray(input.packageFunding) ? input.packageFunding.map((f: { url?: unknown }) => f.url) : [];
    for (const url of [SPONSORS, PLIKA, BITCOIN_ANCHOR]) {
        if (!urls.includes(url)) out.push(`package.json funding does not list ${url}`);
        if (url !== BITCOIN_ANCHOR && !input.readme.includes(url)) out.push(`README.md does not link ${url}`);
    }
    return out;
}
