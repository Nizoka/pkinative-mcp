/**
 * The PKI object input every tool shares: exactly one of `pem` (RFC 7468
 * text), `derBase64` (the DER bytes as base64, exactly once) or `path` (a
 * relative path inside the sandbox, PEM or DER sniffed by its first bytes).
 *
 * pkinative does no I/O and has no PEM-to-object shortcut by design, so the
 * wrapper owns the sniffing and the label discipline (vendored from
 * pkinative-cli `src/utils/pki-input.ts`): an input whose first non-blank
 * bytes are `-----BEGIN ` is PEM text, decoded with `decodePem` in the call's
 * `pemMode`; anything else is DER. A PEM text holding several matching
 * blocks where ONE object is expected is refused rather than silently
 * reduced to its first block; a bundle input takes every block of every item.
 */
import { decodeAsn1, decodePem, DEFAULT_PKI_LIMITS, OID_REGISTRY, parseEncryptedPrivateKeyInfo, parsePkcs12, parsePrivateKeyInfo, type PkiLimits, type PkiParseOptions } from 'pkinative';
import { z } from 'zod';

import { decodeDerBase64 } from './base64.js';
import { assertInputWithin, MAX_BUNDLE_ITEMS } from './caps.js';
import { SecurityError, ToolError } from './errors.js';
import type { ParseContext } from './parse-context.js';
import { engineData, guard } from './pki-errors.js';
import { PKI_INPUT_EXTENSIONS, readInputFile } from './sandbox.js';

/** PEM labels by object kind (RFC 7468 §5–§13, plus the common legacy forms). */
export const LABELS = {
    certificate: ['CERTIFICATE', 'X509 CERTIFICATE', 'TRUSTED CERTIFICATE'],
    csr: ['CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST'],
    crl: ['X509 CRL'],
    attributeCertificate: ['ATTRIBUTE CERTIFICATE'],
    cms: ['CMS', 'PKCS7'],
    privateKey: ['PRIVATE KEY'],
    encryptedPrivateKey: ['ENCRYPTED PRIVATE KEY'],
    publicKey: ['PUBLIC KEY'],
    any: [] as readonly string[],
} as const;

/** PEM labels that carry secret material; never extracted, dumped or served. */
export const SECRET_LABELS: readonly string[] = [
    'PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY', 'PGP PRIVATE KEY BLOCK',
];

export interface PkiInputFields {
    readonly pem?: string | undefined;
    readonly derBase64?: string | undefined;
    readonly path?: string | undefined;
}

/** JSON Schema for one PKI input (an object with exactly one of the three members). */
export function pkiInputSchema(what: string, extra = ''): Record<string, unknown> {
    return {
        type: 'object',
        additionalProperties: false,
        description: `${what}: exactly one of pem / derBase64 / path.${extra}`,
        properties: {
            pem: { type: 'string', minLength: 20, description: 'RFC 7468 PEM text (starts with -----BEGIN).' },
            derBase64: { type: 'string', minLength: 4, description: 'DER bytes as base64, exactly once (not PEM text).' },
            path: { type: 'string', minLength: 1, description: 'Relative path of a PEM / DER file inside the PKINATIVE_MCP_OUTPUT_DIR sandbox (never cached).' },
        },
    };
}

/** JSON Schema for a bundle of PKI inputs (trust anchors, candidates, CRLs, …). */
export function pkiBundleSchema(what: string, extra = ''): Record<string, unknown> {
    return { type: 'array', minItems: 1, maxItems: MAX_BUNDLE_ITEMS, description: `${what} (every PEM block of every item is taken).${extra}`, items: pkiInputSchema(what) };
}

function refineOne(value: PkiInputFields, ctx: z.RefinementCtx): void {
    const n = (value.pem !== undefined ? 1 : 0) + (value.derBase64 !== undefined ? 1 : 0) + (value.path !== undefined ? 1 : 0);
    if (n !== 1) ctx.addIssue({ code: 'custom', message: 'pass exactly one of pem / derBase64 / path', path: ['pem'] });
    if (value.pem !== undefined && !looksLikePem(new TextEncoder().encode(value.pem))) {
        ctx.addIssue({ code: 'custom', message: 'pem must be RFC 7468 text starting with -----BEGIN (base64 DER belongs in derBase64)', path: ['pem'] });
    }
}

/** Zod twin of {@link pkiInputSchema}. */
export const PkiInputSchema = z.strictObject({
    pem: z.string().min(20).optional(),
    derBase64: z.string().min(4).optional(),
    path: z.string().min(1).optional(),
}).superRefine(refineOne);

/** Zod twin of {@link pkiBundleSchema}. */
export const PkiBundleSchema = z.array(PkiInputSchema).min(1).max(MAX_BUNDLE_ITEMS);

export type PkiInput = z.infer<typeof PkiInputSchema>;

const BEGIN = new TextEncoder().encode('-----BEGIN ');

/** True when the bytes are PEM text: optional UTF-8 BOM and whitespace, then `-----BEGIN `. */
export function looksLikePem(bytes: Uint8Array): boolean {
    let i = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0;
    while (bytes[i] === 0x20 || bytes[i] === 0x09 || bytes[i] === 0x0a || bytes[i] === 0x0d) i++;
    return BEGIN.every((b, k) => bytes[i + k] === b);
}

export interface PkiObject {
    readonly der: Uint8Array;
    /** The PEM label, or undefined for a DER input. */
    readonly label: string | undefined;
    /** The source, for messages (`pem`, `derBase64`, or the relative path). */
    readonly source: string;
}

/** True when a raw input object references a sandbox file anywhere (deep walk) — such a call is never cached. */
export function isPathInput(input: unknown, depth = 0): boolean {
    if (input === null || typeof input !== 'object' || depth > 8) return false;
    if (Array.isArray(input)) return input.some((e) => isPathInput(e, depth + 1));
    const o = input as Record<string, unknown>;
    if (typeof o['path'] === 'string') return true;
    return Object.values(o).some((v) => isPathInput(v, depth + 1));
}

async function readBytes(input: PkiInputFields, what: string, ctx: ParseContext): Promise<{ bytes: Uint8Array; source: string }> {
    if (input.pem !== undefined) {
        const bytes = new TextEncoder().encode(input.pem);
        assertInputWithin(bytes.byteLength, ctx.maxInputBytes, `${what} (pem)`);
        ctx.charge(bytes.byteLength, what);
        return { bytes, source: 'pem' };
    }
    if (input.derBase64 !== undefined) {
        const bytes = decodeDerBase64(input.derBase64, `${what}.derBase64`);
        assertInputWithin(bytes.byteLength, ctx.maxInputBytes, `${what} (derBase64, decoded)`);
        ctx.charge(bytes.byteLength, what);
        return { bytes, source: 'derBase64' };
    }
    if (input.path === undefined) {
        throw new ToolError('VALIDATION_ERROR', `${what}: pass exactly one of pem / derBase64 / path`, { path: what });
    }
    const { bytes } = await readInputFile(input.path, PKI_INPUT_EXTENSIONS, `${what}.path`, (size) => assertInputWithin(size, ctx.maxInputBytes, `${what}.path '${input.path}'`));
    return { bytes, source: input.path };
}

/** Decode every PEM block of a text, under the call's PEM mode and limits. */
export function decodePemBlocks(text: string, what: string, ctx: ParseContext): ReturnType<typeof decodePem> {
    return guard(`Cannot decode ${what} as PEM`, () => decodePem(text, { ...ctx.options, mode: ctx.pemMode }));
}

/** The tool that reads each PEM label a caller may hand to the wrong input (B-003). */
const READER_BY_LABEL: ReadonlyMap<string, string> = new Map([
    ['CERTIFICATE', 'inspect_certificate'], ['X509 CERTIFICATE', 'inspect_certificate'], ['TRUSTED CERTIFICATE', 'inspect_certificate'],
    ['CERTIFICATE REQUEST', 'inspect_csr'], ['NEW CERTIFICATE REQUEST', 'inspect_csr'],
    ['ATTRIBUTE CERTIFICATE', 'inspect_attribute_certificate'], ['X509 CRL', 'inspect_crl'],
    ['CMS', 'inspect_cms'], ['PKCS7', 'inspect_cms'],
    ['PRIVATE KEY', 'inspect_private_key'], ['ENCRYPTED PRIVATE KEY', 'inspect_private_key'],
]);

/** The remedy of a PEM text without the expected label: the reader of each label present, then the listing. */
function labelRemedy(present: readonly string[]): string {
    const readers = [...new Set(present)].flatMap((label) => {
        const tool = READER_BY_LABEL.get(label);
        return tool === undefined ? [] : [`${tool} reads the ${label} block`];
    });
    return [...readers, "convert_pem mode:'decode' (lists the labels present)"].join('; ');
}

/**
 * The DER objects of an input: the matching PEM blocks, or the DER bytes as
 * one object. `labels` lists the acceptable PEM labels; an empty list accepts
 * every block.
 */
export async function loadPkiObjects(input: PkiInputFields, what: string, labels: readonly string[], ctx: ParseContext): Promise<readonly PkiObject[]> {
    const { bytes, source } = await readBytes(input, what, ctx);
    if (!looksLikePem(bytes)) return [{ der: bytes, label: undefined, source }];
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    const blocks = decodePemBlocks(text, what, ctx);
    const matching = labels.length === 0 ? blocks : blocks.filter((b) => (labels as readonly string[]).includes(b.label));
    if (matching.length === 0) {
        const present = [...new Set(blocks.map((b) => b.label))].join(', ');
        throw new ToolError('PKI_PEM_UNEXPECTED_LABEL', `${what} (${source}) holds no ${labels.join(' or ')} PEM block (labels present: ${present}).`, { ...engineData('PKI_PEM_UNEXPECTED_LABEL'), path: what, remedy: labelRemedy(blocks.map((b) => b.label)) });
    }
    return matching.map((b) => ({ der: b.bytes, label: b.label, source }));
}

/**
 * Exactly one DER object. A PEM file holding several matching blocks is
 * refused rather than silently reduced to its first block.
 */
export async function loadPkiObject(input: PkiInputFields, what: string, labels: readonly string[], ctx: ParseContext): Promise<PkiObject> {
    const objects = await loadPkiObjects(input, what, labels, ctx);
    const first = objects[0] as PkiObject;
    if (objects.length > 1) {
        throw new ToolError('VALIDATION_ERROR', `${what} (${first.source}) holds ${objects.length} ${labels.length === 0 ? '' : `${labels.join('/')} `}blocks where one object is expected.`, { path: what, remedy: 'convert_pem extractIndex' });
    }
    return first;
}

/** Every object of every item of a bundle (trust anchors, candidates, CRLs, OCSP responses, a path). */
export async function loadPkiBundle(inputs: readonly PkiInputFields[] | undefined, what: string, labels: readonly string[], ctx: ParseContext): Promise<readonly PkiObject[]> {
    const out: PkiObject[] = [];
    for (const [i, input] of (inputs ?? []).entries()) out.push(...await loadPkiObjects(input, `${what}[${i}]`, labels, ctx));
    return out;
}

/** True when a PEM label (or an undefined one for DER) names secret material. */
export function isSecretLabel(label: string | undefined): boolean {
    return label !== undefined && SECRET_LABELS.includes(label);
}


// ── Key material, found by content ───────────────────────────────────

const parses = (fn: () => unknown): boolean => {
    try {
        fn();
        return true;
    } catch {
        return false;
    }
};

/**
 * The limits of a secret probe: FIXED, never the caller's (V-003). A probe
 * that trips a limit reads as "not a key", so a per-call `limits` that
 * reached it would disarm every refusal. The three bounds that keep one
 * probe's work and memory finite — maxInputBytes, maxDepth, maxNodes — stay
 * the engine's defaults; every bound a key reader applies after the decode is
 * lifted (V-002: a key encrypted with 20,000,000 PBKDF2 iterations is still a
 * key — a probe never derives and never decrypts).
 */
const PROBE_LIMITS: Partial<PkiLimits> = Object.freeze({
    ...Object.fromEntries(Object.keys(DEFAULT_PKI_LIMITS).map((key) => [key, Infinity])),
    maxInputBytes: DEFAULT_PKI_LIMITS.maxInputBytes,
    maxDepth: DEFAULT_PKI_LIMITS.maxDepth,
    maxNodes: DEFAULT_PKI_LIMITS.maxNodes,
});

/** A throwaway probe: BER-tolerant, non-strict, fixed limits, diagnostics discarded (they are not the caller's). */
const PROBE: PkiParseOptions = Object.freeze({ encodingRules: 'ber', strict: false, limits: PROBE_LIMITS, onDiagnostic: (): void => undefined });

/**
 * The digest algorithms of the engine's OID registry (D-001).
 * `SEQUENCE { AlgorithmIdentifier, OCTET STRING }` is an EncryptedPrivateKeyInfo
 * only when the algorithm encrypts: headed by a digest it is a messageImprint
 * (RFC 3161), a DigestInfo (RFC 8017) or an ESSCertIDv2 (RFC 5035) — never a
 * key. Any other algorithm, registered or not, stays key material (the safe side).
 */
const DIGEST_ALGORITHM_NAMES: readonly string[] = [
    'md2', 'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512-224', 'sha512-256',
    'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'shake128', 'shake256',
];
export const DIGEST_ALGORITHM_OIDS: ReadonlySet<string> = new Set(OID_REGISTRY.filter((e) => DIGEST_ALGORITHM_NAMES.includes(e.name)).map((e) => e.oid));

/** True when the DER is an EncryptedPrivateKeyInfo whose algorithm is not a digest. */
function isEncryptedPrivateKey(der: Uint8Array): boolean {
    try {
        return !DIGEST_ALGORITHM_OIDS.has(parseEncryptedPrivateKeyInfo(der, PROBE).encryption.algorithm.oid);
    } catch {
        return false;
    }
}

/** 'pkcs8' when the DER parses as a PKCS#8 private key (plain, or encrypted under an algorithm that is not a digest), 'pkcs12' for a PKCS#12 file, else null. */
function secretKindOfDer(der: Uint8Array): 'pkcs8' | 'pkcs12' | null {
    if (parses(() => parsePrivateKeyInfo(der, PROBE)) || isEncryptedPrivateKey(der)) return 'pkcs8';
    if (parses(() => parsePkcs12(der, PROBE))) return 'pkcs12';
    return null;
}

export type SecretKind = 'pkcs8' | 'pkcs12' | 'private-key-pem';

/** One TLV header at `offset`: its first octet, where its content starts and ends (`null` for an indefinite length), or null when the bytes cannot hold it. */
interface Header {
    readonly tag: number;
    readonly contentStart: number;
    readonly end: number | null;
}

function headerAt(bytes: Uint8Array, offset: number): Header | null {
    const tag = bytes[offset];
    const first = bytes[offset + 1];
    if (tag === undefined || first === undefined) return null;
    if (first === 0x80) return { tag, contentStart: offset + 2, end: null };
    if (first === 0xff) return null;
    let length = first;
    let header = 2;
    if (first > 0x80) {
        // Any count of length octets, leading zeros included: BER allows them and the engine's probes read BER.
        const octets = first & 0x7f;
        length = 0;
        for (let i = 0; i < octets; i++) {
            const b = bytes[offset + 2 + i];
            if (b === undefined) return null;
            length = length * 256 + b;
            if (length > bytes.length) return null;
        }
        header = 2 + octets;
    }
    const end = offset + header + length;
    return end > bytes.length ? null : { tag, contentStart: offset + header, end };
}

/**
 * What a key reader could accept at a SEQUENCE whose content starts at
 * `start`, judged from its first members only: an INTEGER then
 * `SEQUENCE { OID … }` (the version and algorithm of a PrivateKeyInfo /
 * OneAsymmetricKey, or the version and authSafe of a PFX), or
 * `SEQUENCE { OID … }` first (the algorithm of an EncryptedPrivateKeyInfo).
 * Every structure those readers accept has one of the two shapes; anything
 * else is skipped without a parse, which is what keeps the scan linear.
 */
function keyShapeAt(bytes: Uint8Array, start: number): 'versioned' | 'encrypted' | null {
    const first = headerAt(bytes, start);
    if (first === null) return null;
    if (first.tag === 0x30) return bytes[first.contentStart] === 0x06 ? 'encrypted' : null;
    if (first.tag !== 0x02 || first.end === null) return null;
    const second = headerAt(bytes, first.end);
    return second !== null && second.tag === 0x30 && bytes[second.contentStart] === 0x06 ? 'versioned' : null;
}

/** The smallest DER a key can take (an Ed25519 PKCS#8 is 48 bytes). */
const MIN_KEY_DER_BYTES = 32;
/** Engine work one content scan may spend, in bytes handed to the probes: this much per byte scanned, plus a fixed allowance. */
const PROBE_BUDGET_PER_BYTE = 8;
const PROBE_BUDGET_FIXED = 1024 * 1024;

interface ProbeBudget {
    left: number;
}

/** Charge `bytes` of engine work; false once the scan's budget is spent. */
function charge(budget: ProbeBudget, bytes: number): boolean {
    budget.left -= bytes;
    return budget.left >= 0;
}

/**
 * Key material at ANY offset of DER-ish bytes (A-018, V-001): every byte
 * 0x30 starts a candidate; a candidate with a key's shape is handed to the
 * engine readers, its exact extent from its own length (or, for an
 * indefinite length, from the engine's decoder). A key at offset 0 followed
 * by other bytes, a key behind a prefix of any length, a key or a BER PKCS#12
 * inside an uncompressed archive are all found. Linear: one pass, an O(1)
 * shape test per candidate, and the engine's work charged to `budget`. Only a
 * crafted buffer can spend the budget; it is then refused as key material
 * rather than scanned slowly (the safe side), and named 'pkcs8' because every
 * value that spent it had a key's shape.
 */
function scanForKeys(bytes: Uint8Array, budget: ProbeBudget): 'pkcs8' | 'pkcs12' | null {
    const view = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    for (let i = view.indexOf(0x30); i >= 0; i = view.indexOf(0x30, i + 1)) {
        const header = headerAt(bytes, i);
        if (header === null) continue;
        const shape = keyShapeAt(bytes, header.contentStart);
        if (shape === null) continue;
        let value: Uint8Array;
        if (header.end !== null) {
            value = bytes.subarray(i, header.end);
        } else {
            if (!charge(budget, bytes.length - i)) return 'pkcs8';
            try {
                value = decodeAsn1(bytes.subarray(i), { ...PROBE, allowTrailingData: true }).bytes;
            } catch {
                continue;
            }
        }
        if (value.length < MIN_KEY_DER_BYTES) continue;
        if (shape === 'encrypted') {
            if (!charge(budget, value.length)) return 'pkcs8';
            if (isEncryptedPrivateKey(value)) return 'pkcs8';
            continue;
        }
        if (!charge(budget, 2 * value.length)) return 'pkcs8';
        if (parses(() => parsePrivateKeyInfo(value, PROBE))) return 'pkcs8';
        if (parses(() => parsePkcs12(value, PROBE))) return 'pkcs12';
    }
    return null;
}

/**
 * Key material in DER bytes: the bytes as one object, then every key-shaped
 * value inside them. The three readers start with a SEQUENCE, and the engine
 * encodes tag 16 in one octet only (the high-tag form is refused below 31):
 * bytes that do not start with 0x30 cannot be one.
 */
function derSecretKind(der: Uint8Array, budget: ProbeBudget): 'pkcs8' | 'pkcs12' | null {
    return (der[0] === 0x30 ? secretKindOfDer(der) : null) ?? scanForKeys(der, budget);
}

// The text side works on the bytes (no regular expression, no string of the
// whole input): a regex over an 8 MB base64 run overflows the stack, a lazy
// `BEGIN x … END x` match is quadratic in unterminated headers, and a latin1
// string stops at 512 MiB, under the 1 GiB content cap.

const BEGIN_MARK = Buffer.from('-----BEGIN ', 'latin1');
const END_MARK = Buffer.from('-----END ', 'latin1');
/** The base64 alphabet (RFC 4648 §4), by byte. */
const BASE64_ALPHABET = ((): Uint8Array => {
    const table = new Uint8Array(256);
    for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/') table[c.charCodeAt(0)] = 1;
    return table;
})();
/** The shortest unarmoured base64 run looked at (one PEM line). */
const MIN_BASE64_RUN = 64;
/** Base64 is decoded this many characters at a time (a multiple of 4). */
const BASE64_CHUNK = 4 * 1024 * 1024;

interface ArmourMarker {
    readonly start: number;
    readonly end: number;
    readonly label: string;
}

/** Every `-----BEGIN <label>-----` (or END) marker, label `[A-Z0-9 ]+`, in order. */
function armourMarkers(view: Buffer, mark: Buffer): ArmourMarker[] {
    const out: ArmourMarker[] = [];
    for (let at = view.indexOf(mark); at >= 0; at = view.indexOf(mark, at + 1)) {
        let i = at + mark.length;
        while (i < view.length) {
            const c = view[i] as number;
            if (!((c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x20)) break;
            i++;
        }
        if (i === at + mark.length || view.toString('latin1', i, i + 5) !== '-----') continue;
        out.push({ start: at, end: i + 5, label: view.toString('latin1', at + mark.length, i) });
    }
    return out;
}

/**
 * The body of every armoured block, paired as a left-to-right
 * `BEGIN x … END x` match pairs them (the first END of the same label, the
 * search resuming after it), in one pass: per label, END markers are
 * consumed in order.
 */
function armouredBodies(view: Buffer, begins: readonly ArmourMarker[]): Array<[number, number]> {
    const ends = new Map<string, number[]>();
    for (const m of armourMarkers(view, END_MARK)) {
        const list = ends.get(m.label) ?? [];
        list.push(m.start, m.end);
        ends.set(m.label, list);
    }
    const next = new Map<string, number>();
    const bodies: Array<[number, number]> = [];
    let cursor = 0;
    for (const b of begins) {
        if (b.start < cursor) continue;
        const list = ends.get(b.label);
        if (list === undefined) continue;
        let k = next.get(b.label) ?? 0;
        while (k < list.length && (list[k] as number) < b.end) k += 2;
        next.set(b.label, k);
        if (k >= list.length) continue;
        bodies.push([b.end, list[k] as number]);
        cursor = list[k + 1] as number;
    }
    return bodies;
}

/** Decode base64 characters (anything outside the alphabet and `=` is dropped first), a chunk at a time. */
function decodeBase64Bytes(chars: Uint8Array): Uint8Array {
    const kept = Buffer.allocUnsafe(chars.length);
    let n = 0;
    for (const c of chars) if (BASE64_ALPHABET[c] === 1 || c === 0x3d) kept[n++] = c;
    const parts: Buffer[] = [];
    for (let i = 0; i < n; i += BASE64_CHUNK) parts.push(Buffer.from(kept.toString('latin1', i, Math.min(n, i + BASE64_CHUNK)), 'base64'));
    return new Uint8Array(Buffer.concat(parts));
}

/**
 * Key material anywhere in raw bytes, found by CONTENT (A2-040 / A2-042 /
 * A2-043, A-018, V-001): an armoured block at any position (not only at
 * byte 0, any number of blocks, no engine limit) with a private-key label;
 * then, in the bytes themselves, in the body of every armoured block and in
 * every unarmoured base64 run, a PKCS#8 key (plain or encrypted) or a
 * PKCS#12 file as the whole value or at any offset inside it (see
 * {@link scanForKeys}). Bounded by the read caps of the callers and linear in
 * the size. Returns the kind found, or null. Used wherever bytes are served,
 * wrapped, extracted, dumped or embedded.
 */
export function findSecretMaterial(bytes: Uint8Array): SecretKind | null {
    const budget: ProbeBudget = { left: PROBE_BUDGET_PER_BYTE * bytes.length + PROBE_BUDGET_FIXED };
    const view = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (view.indexOf(BEGIN_MARK) >= 0) {
        const begins = armourMarkers(view, BEGIN_MARK);
        if (begins.some((m) => isSecretLabel(m.label))) return 'private-key-pem';
        for (const [from, to] of armouredBodies(view, begins)) {
            const body = decodeBase64Bytes(view.subarray(from, to));
            if (body.length > 16) {
                const kind = derSecretKind(body, budget);
                if (kind !== null) return kind;
            }
        }
    }
    const kind = derSecretKind(bytes, budget);
    if (kind !== null) return kind;
    let start = -1;
    for (let i = 0; i <= view.length; i++) {
        if (i < view.length && BASE64_ALPHABET[view[i] as number] === 1) {
            if (start < 0) start = i;
            continue;
        }
        if (start >= 0 && i - start >= MIN_BASE64_RUN) {
            const decoded = derSecretKind(decodeBase64Bytes(view.subarray(start, i)), budget);
            if (decoded !== null) return decoded;
        }
        start = -1;
    }
    return null;
}

/** True when raw bytes hold key material in any form (see {@link findSecretMaterial}). */
export function isSecretMaterial(bytes: Uint8Array): boolean {
    return findSecretMaterial(bytes) !== null;
}

/**
 * Refuse DER that IS a PKCS#8 private key (plain or encrypted) or a PKCS#12
 * file, wherever a tool would re-emit or wrap it: convert_pem encode (a PEM
 * block under any label), encode_asn1 (the value produced). The probe's
 * limits are fixed: the caller's `limits` never reach it (V-003).
 *
 * @throws {SecurityError} SECURITY_VIOLATION naming the remedy tool.
 */
export function refuseSecretDer(der: Uint8Array, source: string, consequence: string): void {
    const kind = secretKindOfDer(der);
    if (kind === 'pkcs8') {
        throw new SecurityError(`${source} parses as a PKCS#8 private key: ${consequence}; describe it with inspect_private_key instead.`, { remedy: 'inspect_private_key' });
    }
    if (kind === 'pkcs12') {
        throw new SecurityError(`${source} parses as a PKCS#12 file: ${consequence}; describe it with inspect_pkcs12 instead.`, { remedy: 'inspect_pkcs12' });
    }
}

/**
 * {@link refuseSecretDer}, then key material ANYWHERE in the bytes
 * ({@link findSecretMaterial}): for a tool that can hand back any part of
 * its input — decode_asn1 (a node, a reader value, a re-encoding, trailing
 * values) and the block convert_pem extracts (V-004, V-005).
 *
 * @throws {SecurityError} SECURITY_VIOLATION naming the remedy tool.
 */
export function refuseSecretContent(der: Uint8Array, source: string, consequence: string): void {
    refuseSecretDer(der, source, consequence);
    const kind = findSecretMaterial(der);
    if (kind !== null) {
        const remedy = kind === 'pkcs12' ? 'inspect_pkcs12' : 'inspect_private_key';
        throw new SecurityError(`${source} holds private-key material (${kind}): ${consequence}; describe it with ${remedy} instead.`, { kind, remedy });
    }
}

/** {@link refuseSecretContent} for a loaded object: its PEM label is checked first. */
export function refuseSecretObject(obj: PkiObject, consequence: string): void {
    if (isSecretLabel(obj.label)) {
        throw new SecurityError(`input (${obj.source}) is a ${obj.label ?? ''} block: ${consequence}; describe it with inspect_private_key instead.`, { label: obj.label, remedy: 'inspect_private_key' });
    }
    refuseSecretContent(obj.der, `input (${obj.source})`, consequence);
}
