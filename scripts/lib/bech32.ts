// BIP-173 (bech32) and BIP-350 (bech32m) checksum of a SegWit address, written
// out so the funding rule of verify-docs needs no dependency: a single wrong
// character in a published Bitcoin address sends a donation nowhere, and the
// checksum is what catches it.

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3] as const;
const BECH32 = 1;
const BECH32M = 0x2bc830a3;

function polymod(values: readonly number[]): number {
    let chk = 1;
    for (const v of values) {
        const top = chk >>> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        GENERATORS.forEach((g, i) => {
            if (((top >>> i) & 1) === 1) chk ^= g;
        });
    }
    return chk >>> 0;
}

const expand = (hrp: string): number[] => [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];

export interface SegwitAddress {
    readonly hrp: string;
    readonly witnessVersion: number;
    /** The witness program length in bytes: 20 (P2WPKH) or 32 (P2WSH, P2TR). */
    readonly programLength: number;
}

/** Decode a mainnet (`bc`) or testnet (`tb`) SegWit address, or return why it is not one. */
export function decodeSegwitAddress(address: string): SegwitAddress | string {
    if (address !== address.toLowerCase() && address !== address.toUpperCase()) return 'mixed case';
    const a = address.toLowerCase();
    const sep = a.lastIndexOf('1');
    if (sep < 1 || sep + 7 > a.length || a.length > 90) return 'no separator or a wrong length';
    const hrp = a.slice(0, sep);
    if (hrp !== 'bc' && hrp !== 'tb') return `unknown prefix ${hrp}`;
    const data: number[] = [];
    for (const c of a.slice(sep + 1)) {
        const v = CHARSET.indexOf(c);
        if (v === -1) return `character ${c} is not in the bech32 alphabet`;
        data.push(v);
    }
    const version = data[0] as number;
    const constant = polymod([...expand(hrp), ...data]);
    if (constant !== (version === 0 ? BECH32 : BECH32M)) return 'checksum mismatch';
    const words = data.slice(1, -6);
    let acc = 0;
    let bits = 0;
    const program: number[] = [];
    for (const w of words) {
        acc = (acc << 5) | w;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            program.push((acc >> bits) & 0xff);
        }
    }
    if (bits >= 5 || (acc & ((1 << bits) - 1)) !== 0) return 'non-zero padding';
    if (version > 16 || program.length < 2 || program.length > 40) return 'invalid witness program';
    if (version === 0 && program.length !== 20 && program.length !== 32) return 'a v0 program is 20 or 32 bytes';
    return { hrp, witnessVersion: version, programLength: program.length };
}
