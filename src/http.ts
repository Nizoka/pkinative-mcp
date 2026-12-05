/**
 * Minimal bridge between `node:http` and the web-standard `Request` /
 * `Response` pair consumed by the MCP SDK v2 HTTP handler
 * (`createMcpHandler(...).fetch`). Deliberately dependency-free: the
 * `@modelcontextprotocol/node` adapter would pull in an HTTP framework, which
 * this project's zero-dependency policy forbids.
 *
 * Also hosts the loopback guard (DNS-rebinding protection): the endpoint binds
 * to 127.0.0.1 only, so Host and Origin are pinned to loopback authorities and
 * any foreign value is answered with 403 before the request reaches MCP.
 */
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { Readable } from 'node:stream';
import type { ReadableStream as NodeReadableStream } from 'node:stream/web';

import {
    hostHeaderValidationResponse,
    localhostAllowedHostnames,
    localhostAllowedOrigins,
    originValidationResponse,
    type McpHttpHandler,
} from '@modelcontextprotocol/server';

import { guardBearer } from './auth.js';

/** Methods that carry a body per RFC 9110 (GET/HEAD/DELETE must not pass one to `Request`). */
const BODY_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH']);

/** Largest request body accepted (256 MiB — the same envelope as the stdio frame cap). */
export const MAX_REQUEST_BODY_BYTES = 256 * 1024 * 1024;

/** Largest total of request bodies held at once across all requests (two full-size bodies); past it a request gets 503 (A3-001). */
export const MAX_INFLIGHT_BODY_BYTES = 2 * MAX_REQUEST_BODY_BYTES;

/** Explicit `node:http` timeouts (A3-001): headers within 15 s, a whole request within 120 s, an idle keep-alive socket closed after 5 s. */
export const HTTP_TIMEOUTS = { headersTimeout: 15_000, requestTimeout: 120_000, keepAliveTimeout: 5_000, maxHeadersCount: 100 } as const;

/** How long a shutdown waits for in-flight requests before it closes every connection (A3-004). */
export const SHUTDOWN_GRACE_MS = 5_000;

/** Thrown by {@link toWebRequest} when the body exceeds {@link MAX_REQUEST_BODY_BYTES}. */
export class RequestTooLargeError extends Error {
    constructor(limit: number) {
        super(`request body exceeds ${limit} bytes`);
        this.name = 'RequestTooLargeError';
    }
}

/** Thrown by {@link toWebRequest} when buffering the body would pass the in-flight budget. */
export class ServerBusyError extends Error {
    constructor(limit: number) {
        super(`request bodies in flight exceed ${limit} bytes`);
        this.name = 'ServerBusyError';
    }
}

/** The bytes one request holds against the shared in-flight budget; `release` gives them all back. */
export interface BodyLease {
    take(bytes: number): boolean;
    release(): void;
}

/** A budget of buffered request-body bytes shared by every request of one listener. */
export interface BodyBudget {
    lease(): BodyLease;
    readonly used: number;
}

export function createBodyBudget(limit: number): BodyBudget {
    let used = 0;
    return {
        get used() {
            return used;
        },
        lease() {
            let held = 0;
            return {
                take(bytes: number): boolean {
                    if (used + bytes > limit) return false;
                    used += bytes;
                    held += bytes;
                    return true;
                },
                release(): void {
                    used -= held;
                    held = 0;
                },
            };
        },
    };
}

/** The Node request headers as web `Headers` (array values joined with `, `). */
export function toHeaders(req: IncomingMessage): Headers {
    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
        if (value === undefined) continue;
        headers.set(key, Array.isArray(value) ? value.join(', ') : value);
    }
    return headers;
}

/**
 * Convert a Node request into a web-standard `Request`. The body is buffered
 * (MCP JSON-RPC bodies are bounded) so the SDK can clone it for era detection;
 * headers are copied verbatim (array values joined with `, `), and the
 * request is aborted when the client connection closes so long-lived
 * `subscriptions/listen` streams are torn down promptly.
 */
export interface ToWebRequestOptions {
    /** Body cap in bytes (default {@link MAX_REQUEST_BODY_BYTES}); exposed so tests can exercise the 413 path cheaply. */
    readonly maxBodyBytes?: number;
    /** Headers already built by {@link toHeaders} (the guards ran on them). */
    readonly headers?: Headers;
    /** The request URL, already parsed. */
    readonly url?: URL;
    /** The in-flight budget lease every buffered chunk is taken from. */
    readonly lease?: BodyLease;
}

export async function toWebRequest(req: IncomingMessage, origin: string, res?: ServerResponse, opts?: ToWebRequestOptions): Promise<Request> {
    const maxBodyBytes = opts?.maxBodyBytes ?? MAX_REQUEST_BODY_BYTES;
    const headers = opts?.headers ?? toHeaders(req);
    const method = (req.method ?? 'GET').toUpperCase();
    const controller = new AbortController();
    // Abort the in-flight MCP request when the client goes away. For POST the
    // request side is fully consumed before the handler runs, so the reliable
    // signal is the *response* closing before it finished — observed on the
    // per-request response object, never on the (keep-alive, shared) socket,
    // so listeners cannot accumulate across requests on one connection.
    const onGone = (): void => {
        if (!controller.signal.aborted) controller.abort();
    };
    req.once('close', () => {
        if (!req.readableEnded || !req.complete) onGone();
    });
    res?.once('close', () => {
        if (!res.writableFinished) onGone();
    });
    const init: RequestInit = { method, headers, signal: controller.signal };
    if (BODY_METHODS.has(method)) {
        const chunks: Buffer[] = [];
        let total = 0;
        for await (const chunk of req) {
            const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
            total += buf.byteLength;
            if (total > maxBodyBytes) throw new RequestTooLargeError(maxBodyBytes);
            if (opts?.lease !== undefined && !opts.lease.take(buf.byteLength)) throw new ServerBusyError(MAX_INFLIGHT_BODY_BYTES);
            chunks.push(buf);
        }
        // One copy (A3-001): the concatenation itself, handed over as a view rather than copied again.
        const body = Buffer.concat(chunks, total);
        chunks.length = 0;
        init.body = new Uint8Array(body.buffer as ArrayBuffer, body.byteOffset, body.byteLength);
    }
    return new Request(opts?.url ?? new URL(req.url ?? '/', origin), init);
}

export interface McpRequestListenerOptions {
    /** The MCP handler (`createMcpHandler(...)`). */
    readonly handler: Pick<McpHttpHandler, 'fetch'>;
    /** `http://127.0.0.1:<port>`: the base of every request URL. */
    readonly origin: string;
    /** `PKINATIVE_MCP_HTTP_TOKEN`, or null when no token is configured. */
    readonly httpToken: string | null;
    /** Transport errors (stderr in src/cli.ts). */
    readonly onerror: (err: Error) => void;
    /** Body cap (default {@link MAX_REQUEST_BODY_BYTES}). */
    readonly maxBodyBytes?: number;
    /** In-flight budget (default {@link MAX_INFLIGHT_BODY_BYTES}). */
    readonly maxInflightBodyBytes?: number;
}

function sendPlain(res: ServerResponse, status: number, text: string, headers: Record<string, string> = {}): void {
    if (!res.headersSent) res.writeHead(status, { 'Content-Type': 'text/plain', ...headers });
    res.end(text);
}

/**
 * The one request listener of the HTTP transport, shared by src/cli.ts and the
 * test fixture. The order is the defence (A3-001): the request target is
 * parsed (400), the path checked (404), Host / Origin and the bearer token
 * judged on the headers alone (403 / 401, the body never read, the connection
 * closed), a declared `Content-Length` over the cap refused (413) — and only
 * then is the body buffered, under the per-request cap and the in-flight
 * budget (503 + `Retry-After`).
 */
export function createMcpRequestListener(opts: McpRequestListenerOptions): (req: IncomingMessage, res: ServerResponse) => void {
    const maxBodyBytes = opts.maxBodyBytes ?? MAX_REQUEST_BODY_BYTES;
    const budget = createBodyBudget(opts.maxInflightBodyBytes ?? MAX_INFLIGHT_BODY_BYTES);
    return (req, res) => {
        void (async () => {
            const lease = budget.lease();
            try {
                let url: URL;
                try {
                    url = new URL(req.url ?? '/', opts.origin);
                } catch {
                    // A3-003: a request target no URL parser accepts is the client's error, not ours.
                    sendPlain(res, 400, 'Bad Request: malformed request target', { Connection: 'close' });
                    return;
                }
                if (url.pathname !== '/mcp') {
                    sendPlain(res, 404, 'Not Found. MCP endpoint is POST /mcp');
                    return;
                }
                const headers = toHeaders(req);
                const probe = new Request(url, { headers });
                const denied = guardLoopback(probe) ?? guardBearer(probe, opts.httpToken);
                if (denied !== undefined) {
                    res.setHeader('Connection', 'close');
                    await sendWebResponse(res, denied);
                    return;
                }
                const declared = Number(req.headers['content-length']);
                if (Number.isFinite(declared) && declared > maxBodyBytes) {
                    sendPlain(res, 413, 'Payload Too Large', { Connection: 'close' });
                    return;
                }
                const request = await toWebRequest(req, opts.origin, res, { maxBodyBytes, headers, url, lease });
                await sendWebResponse(res, await opts.handler.fetch(request));
            } catch (err) {
                if (err instanceof RequestTooLargeError) {
                    sendPlain(res, 413, 'Payload Too Large', { Connection: 'close' });
                    return;
                }
                if (err instanceof ServerBusyError) {
                    sendPlain(res, 503, 'Service Unavailable: too many request bodies in flight', { Connection: 'close', 'Retry-After': '1' });
                    return;
                }
                opts.onerror(err instanceof Error ? err : new Error(String(err)));
                sendPlain(res, 500, '');
            } finally {
                lease.release();
            }
        })();
    };
}

/** Apply {@link HTTP_TIMEOUTS} to a `node:http` server (A3-001). */
export function hardenHttpServer(server: Server): void {
    server.headersTimeout = HTTP_TIMEOUTS.headersTimeout;
    server.requestTimeout = HTTP_TIMEOUTS.requestTimeout;
    server.keepAliveTimeout = HTTP_TIMEOUTS.keepAliveTimeout;
    server.maxHeadersCount = HTTP_TIMEOUTS.maxHeadersCount;
}

/**
 * Stop accepting connections and let the requests in flight finish (A3-004):
 * resolves once every server has closed, or after `graceMs`, when every
 * connection still open is closed.
 */
export async function closeHttpServers(servers: readonly Server[], graceMs = SHUTDOWN_GRACE_MS): Promise<void> {
    const closing = servers.map((s) => new Promise<void>((resolve) => s.close(() => resolve())));
    const timer = setTimeout(() => {
        for (const s of servers) s.closeAllConnections();
    }, graceMs);
    timer.unref();
    try {
        await Promise.all(closing);
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Write a web-standard `Response` to a Node response. Streams (SSE) are piped
 * chunk by chunk; the Node side closing cancels the web stream.
 */
export async function sendWebResponse(res: ServerResponse, response: Response): Promise<void> {
    const headers: Record<string, string> = {};
    response.headers.forEach((value, key) => {
        headers[key] = value;
    });
    res.writeHead(response.status, headers);
    if (response.body === null) {
        res.end();
        return;
    }
    const body = response.body;
    const nodeStream = Readable.fromWeb(body as unknown as NodeReadableStream);
    res.once('close', () => {
        if (!res.writableFinished) nodeStream.destroy();
    });
    await new Promise<void>((resolve, reject) => {
        nodeStream.once('error', reject);
        res.once('finish', resolve);
        res.once('close', resolve);
        nodeStream.pipe(res);
    });
}

/**
 * DNS-rebinding / Origin protection. Returns a 403 `Response` when the Host or
 * Origin header names anything other than a loopback authority, `undefined`
 * when the request may proceed. Missing Origin (non-browser clients) passes.
 */
export function guardLoopback(request: Request): Response | undefined {
    return (
        hostHeaderValidationResponse(request, localhostAllowedHostnames()) ??
        originValidationResponse(request, localhostAllowedOrigins()) ??
        originPortResponse(request)
    );
}

/**
 * The SDK's Origin check is port-agnostic (any `http://localhost:<n>` passes).
 * A local web page served on another port is still a cross-site caller, so
 * additionally require the Origin port to be this server's own port.
 */
function originPortResponse(request: Request): Response | undefined {
    const origin = request.headers.get('origin');
    if (origin === null || origin === '') return undefined;
    let originPort: string;
    try {
        originPort = new URL(origin).port;
    } catch {
        return forbidden('Invalid Origin header');
    }
    const ownPort = new URL(request.url).port;
    if (originPort === ownPort) return undefined;
    return forbidden(`Origin port ${originPort === '' ? '(default)' : originPort} does not match the server port ${ownPort}`);
}

function forbidden(message: string): Response {
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message } }), {
        status: 403,
        headers: { 'content-type': 'application/json' },
    });
}
