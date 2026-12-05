/**
 * Native MCP resources — expose sandboxed files as re-referenceable resource URIs.
 *
 * When the host enables the sandbox (`PKINATIVE_MCP_OUTPUT_DIR`), every
 * regular file under it (certificates and requests the tools wrote, objects
 * the operator dropped in for `path` inputs) becomes an addressable MCP
 * resource under the `pkinative://output/<relative-path>` scheme,
 * discoverable via `resources/list` and fetchable via `resources/read`.
 * File-producing tools additionally emit a `resource_link` to what they wrote.
 *
 * Key material never crosses this layer: a `.key` / `.p8` / `.p12` / `.pfx`
 * file is not listed, and a read of one — or of a PEM text holding a private
 * key — is `SECURITY_VIOLATION`. The engine's non-extractable import is the
 * only door a private key has.
 *
 * State is intentionally minimal and bounded: the server holds no in-memory
 * registry — `resources/list` reflects the live contents of the sandbox
 * directory, and every read is re-validated to stay inside it. When the
 * sandbox is disabled, there are simply no resources.
 */
import { promises as fs, type Dirent } from 'node:fs';
import path from 'node:path';

import { MAX_LISTED_RESOURCES, MAX_RESOURCE_READ_BYTES, MAX_RESOURCE_WALK_DEPTH as MAX_WALK_DEPTH } from './caps.js';
import { SecurityError, ToolError } from './errors.js';
import { findSecretMaterial, isSecretMaterial } from './pki-input.js';
import { getOutputSandbox, isSecretPath, openSandboxFile, readExactly, resolveSandboxPath } from './sandbox.js';

/** URI scheme + authority for sandboxed resources. */
export const RESOURCE_URI_PREFIX = 'pkinative://output/';

const MIME_BY_EXTENSION: Readonly<Record<string, string>> = {
    '.pem': 'application/x-pem-file',
    '.crt': 'application/pkix-cert',
    '.cer': 'application/pkix-cert',
    '.der': 'application/pkix-cert',
    '.csr': 'application/pkcs10',
    '.p10': 'application/pkcs10',
    '.crl': 'application/pkix-crl',
    '.p7s': 'application/pkcs7-signature',
    '.p7b': 'application/pkcs7-mime',
    '.p7c': 'application/pkcs7-mime',
    '.p7m': 'application/pkcs7-mime',
    '.cms': 'application/pkcs7-mime',
    '.pub': 'application/x-pem-file',
    '.orq': 'application/ocsp-request',
    '.ocsp': 'application/ocsp-response',
    '.ors': 'application/ocsp-response',
    '.tsq': 'application/timestamp-query',
    '.tsr': 'application/timestamp-reply',
    '.tst': 'application/vnd.etsi.timestamp-token',
    '.bin': 'application/octet-stream',
    '.asn1': 'application/octet-stream',
    '.md': 'text/markdown',
    '.txt': 'text/plain',
    '.json': 'application/json',
};

/** MIME types delivered as `text` (not `blob`) by `resources/read`. */
const TEXT_MIME: ReadonlySet<string> = new Set(['application/x-pem-file', 'text/markdown', 'text/plain', 'application/json']);

/** MIME type by extension (`application/octet-stream` when unknown). */
export function mimeTypeFor(filePath: string): string {
    return MIME_BY_EXTENSION[path.extname(filePath).toLowerCase()] ?? 'application/octet-stream';
}

export interface ResourceDescriptor {
    readonly uri: string;
    readonly name: string;
    readonly title: string;
    readonly description: string;
    readonly mimeType: string;
    readonly size: number;
}

export interface ResourceContents {
    readonly uri: string;
    readonly mimeType: string;
    readonly blob?: string;
    readonly text?: string;
}

function uriForRelative(relative: string): string {
    return RESOURCE_URI_PREFIX + relative.split(path.sep).join('/');
}

/** Build the resource URI for an absolute file path if it lives inside the sandbox; otherwise `null`. */
export function resourceUriForPath(absPath: string): string | null {
    const sandbox = getOutputSandbox();
    if (sandbox === null) return null;
    const relative = path.relative(sandbox, absPath);
    if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) return null;
    return uriForRelative(relative);
}

/** Build a `resource_link` descriptor for an absolute sandbox path, or `null` when outside the sandbox. */
export function resourceLinkForPath(absPath: string): { uri: string; name: string; title: string; mimeType: string } | null {
    const uri = resourceUriForPath(absPath);
    if (uri === null) return null;
    const relative = uri.slice(RESOURCE_URI_PREFIX.length);
    return { uri, name: relative, title: relative.split('/').pop() ?? relative, mimeType: mimeTypeFor(absPath) };
}

/**
 * A file this small is sniffed by content before it is listed (A-019): a
 * PKCS#8 key or a PKCS#12 file under a harmless extension (`leaf.key.der`,
 * `bundle.bin`) is as secret as one named `.key`. Larger files cannot be a
 * single key and are listed by name.
 */
const SECRET_SNIFF_MAX_BYTES = 4 * 1024 * 1024;

/** Files of one directory sniffed at once by `resources/list` (A3-006): bounded parallel reads. */
const SNIFF_CONCURRENCY = 8;

/** `null` when the file holds key material (or vanished); its size otherwise — from the handle that was sniffed. */
async function listableSize(file: string): Promise<number | null> {
    // One open file: its size and its bytes come from the same handle (a file
    // swapped or grown between a stat and a read cannot slip a key past the sniff).
    let handle: fs.FileHandle | undefined;
    try {
        handle = await fs.open(file, 'r');
        const stat = await handle.stat();
        if (!stat.isFile()) return null;
        if (stat.size === 0 || stat.size > SECRET_SNIFF_MAX_BYTES) return stat.size;
        return isSecretMaterial(await readExactly(handle, stat.size, 'resource')) ? null : stat.size;
        /* v8 ignore next 3 -- a file racing deletion or a write between readdir and read is not listed. */
    } catch {
        return null;
    } finally {
        await handle?.close();
    }
}

interface ListedFile {
    readonly relative: string;
    readonly size: number;
}

async function walkFiles(sandbox: string, dir: string, depth: number, out: ListedFile[]): Promise<void> {
    if (depth > MAX_WALK_DEPTH || out.length >= MAX_LISTED_RESOURCES) return;
    let entries: Dirent[];
    try {
        entries = await fs.readdir(dir, { withFileTypes: true });
        /* v8 ignore next 3 -- unreadable directory is skipped defensively. */
    } catch {
        return;
    }
    // Files first, sniffed SNIFF_CONCURRENCY at a time in readdir order (A3-006); then the subdirectories.
    const files = entries.filter((e) => e.isFile() && !isSecretPath(e.name)).map((e) => path.join(dir, e.name));
    for (let i = 0; i < files.length && out.length < MAX_LISTED_RESOURCES; i += SNIFF_CONCURRENCY) {
        const batch = files.slice(i, i + SNIFF_CONCURRENCY);
        const sizes = await Promise.all(batch.map((full) => listableSize(full)));
        for (const [j, size] of sizes.entries()) {
            if (size === null) continue;
            if (out.length >= MAX_LISTED_RESOURCES) return;
            out.push({ relative: path.relative(sandbox, batch[j] as string), size });
        }
    }
    for (const entry of entries) {
        if (out.length >= MAX_LISTED_RESOURCES) return;
        if (entry.isDirectory()) await walkFiles(sandbox, path.join(dir, entry.name), depth + 1, out);
    }
}

/** List every sandboxed regular file (key-bearing files excluded) as an MCP resource. Empty when the sandbox is disabled. */
export async function listResources(): Promise<ResourceDescriptor[]> {
    const sandbox = getOutputSandbox();
    if (sandbox === null) return [];
    const listed: ListedFile[] = [];
    await walkFiles(sandbox, sandbox, 0, listed);
    listed.sort((a, b) => (a.relative < b.relative ? -1 : a.relative > b.relative ? 1 : 0));

    const descriptors: ResourceDescriptor[] = [];
    for (const { relative, size } of listed) {
        const posix = relative.split(path.sep).join('/');
        descriptors.push({
            uri: uriForRelative(relative),
            name: posix,
            title: path.basename(relative),
            description: `File at ${posix} (${size} bytes) in the pkinative-mcp sandbox.`,
            mimeType: mimeTypeFor(relative),
            size,
        });
    }
    return descriptors;
}

/**
 * Read a `pkinative://output/<relative>` resource. PEM / Markdown / JSON /
 * text come back as `text`, everything else as a base64 `blob`. Re-validates
 * the path against the sandbox before reading and refuses key material.
 *
 * @throws {ToolError} `UNKNOWN_RESOURCE` for a bad scheme or a missing file;
 *         `SECURITY_VIOLATION` when the path escapes the sandbox or names
 *         key material; `OUTPUT_TOO_LARGE` when the file exceeds the read cap.
 */
export async function readResource(uri: string): Promise<ResourceContents> {
    if (!uri.startsWith(RESOURCE_URI_PREFIX)) {
        throw new ToolError('UNKNOWN_RESOURCE', `Unsupported resource URI: ${uri}`);
    }
    let relative: string;
    try {
        relative = decodeURIComponent(uri.slice(RESOURCE_URI_PREFIX.length));
    } catch {
        // A3-003: a malformed percent-encoding names no resource (-32602), it is not an internal error.
        throw new ToolError('UNKNOWN_RESOURCE', 'Resource URI has a malformed percent-encoding.');
    }
    if (relative.length === 0) {
        throw new ToolError('UNKNOWN_RESOURCE', 'Resource URI is missing a path.');
    }
    const resolved = resolveSandboxPath(relative, 'resource path');
    if (isSecretPath(resolved)) {
        throw new SecurityError('Key-bearing files (.key .p8 .p12 .pfx) are never served as resources — open them with inspect_private_key / inspect_pkcs12 / open_pkcs12 instead.', { remedy: 'inspect_private_key' });
    }
    // One open file: the kind, the size, the real location (a pre-planted junction / symlink inside
    // the sandbox must not redirect a read outside it) and the bytes are those of the same handle.
    const opened = await openSandboxFile(resolved, 'resource path');
    if (opened === 'absent' || opened === 'not-a-file') {
        throw new ToolError('UNKNOWN_RESOURCE', `No resource found at ${uri}.`);
    }
    let bytes: Buffer;
    try {
        if (opened.size > MAX_RESOURCE_READ_BYTES) {
            throw new ToolError('OUTPUT_TOO_LARGE', `Resource ${uri} (${opened.size} bytes) exceeds the maximum read size (${MAX_RESOURCE_READ_BYTES} bytes).`);
        }
        const view = await readExactly(opened.handle, opened.size, `resource ${uri}`);
        bytes = Buffer.from(view.buffer, view.byteOffset, view.byteLength);
    } finally {
        await opened.handle.close();
    }
    const mimeType = mimeTypeFor(resolved);
    // A-019 / A2-040: the content decides, not the name — key material anywhere in the file (an armoured
    // block at any position, a DER key behind a prefix, a base64 run) is never served.
    const secret = findSecretMaterial(new Uint8Array(bytes));
    if (secret !== null) {
        throw new SecurityError(`The resource holds private-key material (${secret}) and is never served — describe it with inspect_private_key / inspect_pkcs12 instead.`, { kind: secret, remedy: 'inspect_private_key' });
    }
    if (TEXT_MIME.has(mimeType)) {
        return { uri, mimeType, text: bytes.toString('utf8') };
    }
    return { uri, mimeType, blob: bytes.toString('base64') };
}

/** MCP resource template describing the sandbox address space (`resources/templates/list`). */
export interface ResourceTemplate {
    readonly uriTemplate: string;
    readonly name: string;
    readonly title: string;
    readonly description: string;
    readonly mimeType: string;
}

/** Static resource-template list (RFC 6570 reserved expansion). Empty when the sandbox is disabled. */
export function listResourceTemplates(): ResourceTemplate[] {
    if (getOutputSandbox() === null) return [];
    return [
        {
            uriTemplate: `${RESOURCE_URI_PREFIX}{+path}`,
            name: 'sandbox-file',
            title: 'Sandbox file (certificates, requests, signatures, revocation data)',
            description:
                'A certificate, request, CMS signature, CRL, OCSP or time-stamp object written by a tool or placed in the sandbox for a path input, addressed by its path relative to PKINATIVE_MCP_OUTPUT_DIR. Key-bearing files (.key .p8 .p12 .pfx) are never listed or served. Enumerate concrete URIs with resources/list.',
            mimeType: 'application/pkix-cert',
        },
    ];
}
