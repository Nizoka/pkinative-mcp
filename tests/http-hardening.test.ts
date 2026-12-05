import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { Agent, createServer as createPlainServer, request as httpRequest, type Server } from 'node:http';
import type { AddressInfo, Socket } from 'node:net';

import { ensureEngineReady } from '../src/server.js';
import { closeHttpServers, createBodyBudget, HTTP_TIMEOUTS, MAX_INFLIGHT_BODY_BYTES, MAX_REQUEST_BODY_BYTES } from '../src/http.js';
import { startHttpFixture, send, modernRequest, JSON_HEADERS, type HttpFixture } from './_http-fixture.js';

/**
 * HTTP transport hardening regressions:
 *   - the request-body cap (413 path) — exercised through an injected
 *     cap so the test does not have to push 256 MiB over loopback.
 *   - keep-alive connections must not accumulate socket listeners
 *     (the disconnect guard is observed on the per-request response object).
 *   - 2026-07-28 `subscriptions/listen`: what this stateless server answers
 *     when nothing is subscribable, and that a client hang-up tears it down.
 */
describe('HTTP transport — request-body cap', () => {
    const CAP = 4096;
    let fx: HttpFixture;

    beforeAll(async () => {
        await ensureEngineReady();
        fx = await startHttpFixture({ maxBodyBytes: CAP });
    });
    afterAll(async () => {
        await fx.close();
    });

    it('keeps the production default at 256 MiB', () => {
        expect(MAX_REQUEST_BODY_BYTES).toBe(256 * 1024 * 1024);
    });

    it('answers 413 Payload Too Large (the src/cli.ts contract) when the body exceeds the cap', async () => {
        // A syntactically valid JSON-RPC body padded past the cap — the cap must win before parsing.
        const padding = 'x'.repeat(CAP);
        const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { note: padding } } });
        expect(Buffer.byteLength(body)).toBeGreaterThan(CAP);
        const r = await send(fx.port, { headers: JSON_HEADERS, body });
        expect(r.status).toBe(413);
        expect(r.headers['content-type']).toBe('text/plain');
        expect(r.text).toBe('Payload Too Large');
        // Not an internal error: nothing reached the onerror sink.
        expect(fx.errors).toEqual([]);
    });

    it('serves a body just under the cap normally', async () => {
        const { headers, body } = modernRequest('tools/list');
        expect(Buffer.byteLength(body)).toBeLessThanOrEqual(CAP);
        const r = await send(fx.port, { headers, body });
        expect(r.status).toBe(200);
        const result = r.json?.['result'] as Record<string, unknown>;
        expect(Array.isArray(result['tools'])).toBe(true);
    });

    it('still serves the next request on the same server after a 413', async () => {
        const over = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { note: 'y'.repeat(CAP) } } });
        expect((await send(fx.port, { headers: JSON_HEADERS, body: over })).status).toBe(413);
        const { headers, body } = modernRequest('server/discover');
        expect((await send(fx.port, { headers, body })).status).toBe(200);
    });
});

describe('A2-045: the SDK body bound follows the documented 256 MiB envelope', () => {
    let fx: HttpFixture;
    beforeAll(async () => {
        await ensureEngineReady();
        fx = await startHttpFixture();
    });
    afterAll(async () => {
        await fx.close();
    });

    it('A2-045: a 5 MiB body (above the SDK default of 4 MiB) reaches the server instead of a 413', async () => {
        const padding = 'x'.repeat(5 * 1024 * 1024);
        const { headers, body } = modernRequest('tools/call', { name: 'describe_engine', arguments: { padding } });
        expect(Buffer.byteLength(body)).toBeGreaterThan(4 * 1024 * 1024);
        const r = await send(fx.port, { headers, body });
        expect(r.status).toBe(200);
        // The call itself is refused by the schema (unknown key), proving the body was parsed and dispatched.
        const result = r.json?.['result'] as { isError?: boolean; _meta?: { error?: { code?: string } } };
        expect(result.isError).toBe(true);
        expect(result._meta?.error?.code).toBe('VALIDATION_ERROR');
    });
});

describe('HTTP transport — keep-alive listener hygiene', () => {
    let fx: HttpFixture;
    const sockets = new Set<Socket>();
    const warnings: Error[] = [];
    const onWarning = (w: Error): void => {
        warnings.push(w);
    };

    beforeAll(async () => {
        await ensureEngineReady();
        fx = await startHttpFixture();
        fx.httpServer.on('connection', (socket) => sockets.add(socket));
        process.on('warning', onWarning);
    });
    afterAll(async () => {
        process.off('warning', onWarning);
        await fx.close();
    });

    it('serves 30 requests over one keep-alive socket without MaxListenersExceededWarning and with bounded socket listeners', async () => {
        const agent = new Agent({ keepAlive: true, maxSockets: 1 });
        try {
            const { headers, body } = modernRequest('server/discover');
            for (let i = 0; i < 30; i++) {
                const r = await send(fx.port, { headers, body, agent });
                expect(r.status, `request #${i}`).toBe(200);
            }
        } finally {
            agent.destroy();
        }
        // One connection carried every request (the premise of the regression).
        expect(sockets.size).toBe(1);
        const socket = [...sockets][0]!;
        // The per-request guard lives on the response, so the shared socket must
        // not grow a 'close' listener per request (Node warns at > 10).
        expect(socket.listenerCount('close')).toBeLessThanOrEqual(10);
        expect(warnings.filter((w) => w.name === 'MaxListenersExceededWarning')).toEqual([]);
    });
});

describe('HTTP transport — subscriptions/listen on a stateless server', () => {
    let fx: HttpFixture;

    beforeAll(async () => {
        await ensureEngineReady();
        fx = await startHttpFixture();
    });
    afterAll(async () => {
        await fx.close();
    });
    afterEach(() => {
        expect(fx.errors).toEqual([]);
    });

    /** Open a listen stream, resolve with the first SSE frame, then hang up like a vanished client. */
    function listenFirstFrame(params: Record<string, unknown>): Promise<{ status: number; contentType: string; first: Record<string, unknown>; closed: Promise<void> }> {
        const { headers, body } = modernRequest('subscriptions/listen', params);
        return new Promise((resolve, reject) => {
            const req = httpRequest(
                { host: '127.0.0.1', port: fx.port, path: '/mcp', method: 'POST', headers: { ...headers, 'content-length': Buffer.byteLength(body) } },
                (res) => {
                    let buffer = '';
                    const closed = new Promise<void>((done) => res.once('close', () => done()));
                    res.on('data', (chunk: Buffer) => {
                        buffer += chunk.toString('utf8');
                        const line = buffer.split('\n').find((l) => l.startsWith('data:'));
                        if (line === undefined) return;
                        res.removeAllListeners('data');
                        req.destroy(); // client goes away mid-stream
                        resolve({ status: res.statusCode ?? 0, contentType: String(res.headers['content-type']), first: JSON.parse(line.slice(5).trim()) as Record<string, unknown>, closed });
                    });
                },
            );
            req.on('error', (err: NodeJS.ErrnoException) => {
                // ECONNRESET after our own destroy() is the expected outcome.
                if (err.code !== 'ECONNRESET' && err.message !== 'socket hang up') reject(err);
            });
            req.end(body);
        });
    }

    it('acknowledges with an empty filter (nothing is subscribable) and keeps an SSE stream open', async () => {
        const { status, contentType, first, closed } = await listenFirstFrame({ notifications: { toolsListChanged: true } });
        expect(status).toBe(200);
        expect(contentType).toContain('text/event-stream');
        expect(first['method']).toBe('notifications/subscriptions/acknowledged');
        const params = first['params'] as Record<string, unknown>;
        // Stateless serving: no list-changed or resource subscription is honoured.
        expect(params['notifications']).toEqual({});
        expect((params['_meta'] as Record<string, unknown>)['io.modelcontextprotocol/subscriptionId']).toBeDefined();
        await closed;
    });

    it('rejects a listen request without a notifications filter with -32602', async () => {
        const { headers, body } = modernRequest('subscriptions/listen', {});
        const r = await send(fx.port, { headers, body });
        expect(r.status).toBe(200);
        expect((r.json?.['error'] as { code: number }).code).toBe(-32602);
    });

    it('tears the stream down when the client hangs up and keeps serving afterwards', async () => {
        const { closed } = await listenFirstFrame({ notifications: { resourcesListChanged: true } });
        await closed;
        const { headers, body } = modernRequest('server/discover');
        const r = await send(fx.port, { headers, body });
        expect(r.status).toBe(200);
        expect((r.json?.['result'] as Record<string, unknown>)['resultType']).toBe('complete');
    });
});

/** Open a POST that declares `declared` bytes, write `sent` of them, and resolve with the first response — the upload never ends. */
function partialUpload(port: number, headers: Record<string, string>, declared: number, sent: number): Promise<{ status: number; headers: Record<string, unknown>; text: string }> {
    return new Promise((resolve, reject) => {
        const req = httpRequest({ host: '127.0.0.1', port, path: '/mcp', method: 'POST', headers: { ...JSON_HEADERS, ...headers, 'content-length': String(declared) } }, (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => {
                resolve({ status: res.statusCode ?? 0, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') });
                req.destroy();
            });
        });
        req.on('error', (err) => {
            // The server closes the connection after its answer: a reset after the response is expected.
            if (!req.destroyed) reject(err);
        });
        req.flushHeaders();
        if (sent > 0) req.write(Buffer.alloc(sent, 0x20));
    });
}

describe('A3-001: the guards run on the headers, before any body byte is buffered', () => {
    const TOKEN = 'a3-001-test-token-0123456789';
    let fx: HttpFixture;

    beforeAll(async () => {
        await ensureEngineReady();
        fx = await startHttpFixture({ httpToken: TOKEN, maxBodyBytes: 1024 * 1024 });
    });
    afterAll(async () => {
        await fx.close();
    });

    it('A3-001: answers 401 to an unauthenticated upload that has not finished, and closes the connection', async () => {
        const r = await partialUpload(fx.port, {}, 64 * 1024 * 1024, 64 * 1024);
        expect(r.status).toBe(401);
        expect(r.headers['connection']).toBe('close');
        expect(r.headers['www-authenticate']).toMatch(/^Bearer realm=/);
    });

    it('A3-001: answers 403 to a foreign Host before the body, even with the right token', async () => {
        const r = await partialUpload(fx.port, { host: 'evil.example', authorization: `Bearer ${TOKEN}` }, 64 * 1024 * 1024, 64 * 1024);
        expect(r.status).toBe(403);
        expect(r.headers['connection']).toBe('close');
    });

    it('A3-001: refuses a declared Content-Length over the cap with 413 before reading it', async () => {
        const r = await partialUpload(fx.port, { authorization: `Bearer ${TOKEN}` }, 2 * 1024 * 1024, 0);
        expect(r.status).toBe(413);
        expect(r.text).toBe('Payload Too Large');
        expect(fx.errors).toEqual([]);
    });

    it('A3-001: an authenticated request is still served', async () => {
        const { headers, body } = modernRequest('server/discover');
        const r = await send(fx.port, { headers: { ...headers, authorization: `Bearer ${TOKEN}` }, body });
        expect(r.status).toBe(200);
    });
});

describe('A3-001: the in-flight body budget', () => {
    let fx: HttpFixture;

    beforeAll(async () => {
        await ensureEngineReady();
        fx = await startHttpFixture({ maxInflightBodyBytes: 1000 });
    });
    afterAll(async () => {
        await fx.close();
    });

    it('A3-001: answers 503 with Retry-After when a body would pass the budget, then serves the next request', async () => {
        const over = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { note: 'z'.repeat(2000) } } });
        const r = await send(fx.port, { headers: JSON_HEADERS, body: over });
        expect(r.status).toBe(503);
        expect(r.headers['retry-after']).toBe('1');
        const { headers, body } = modernRequest('server/discover');
        expect(Buffer.byteLength(body)).toBeLessThan(1000);
        expect((await send(fx.port, { headers, body })).status).toBe(200);
        expect(fx.errors).toEqual([]);
    });

    it('A3-001: a lease gives back every byte it took', () => {
        const budget = createBodyBudget(10);
        const a = budget.lease();
        const b = budget.lease();
        expect(a.take(6)).toBe(true);
        expect(b.take(5)).toBe(false);
        expect(b.take(4)).toBe(true);
        expect(budget.used).toBe(10);
        a.release();
        a.release();
        expect(budget.used).toBe(4);
        b.release();
        expect(budget.used).toBe(0);
    });

    it('A3-001: the node:http timeouts are explicit', () => {
        expect(fx.httpServer.headersTimeout).toBe(HTTP_TIMEOUTS.headersTimeout);
        expect(fx.httpServer.requestTimeout).toBe(HTTP_TIMEOUTS.requestTimeout);
        expect(fx.httpServer.keepAliveTimeout).toBe(HTTP_TIMEOUTS.keepAliveTimeout);
        expect(fx.httpServer.maxHeadersCount).toBe(HTTP_TIMEOUTS.maxHeadersCount);
        expect(MAX_INFLIGHT_BODY_BYTES).toBe(2 * MAX_REQUEST_BODY_BYTES);
    });
});

describe('A3-003: a malformed request target', () => {
    let fx: HttpFixture;

    beforeAll(async () => {
        await ensureEngineReady();
        fx = await startHttpFixture();
    });
    afterAll(async () => {
        await fx.close();
    });

    it('A3-003: answers 400, not 500, and reports no transport error', async () => {
        const r = await send(fx.port, { path: '//[', headers: JSON_HEADERS, body: '{}' });
        expect(r.status).toBe(400);
        expect(fx.errors).toEqual([]);
    });
});

describe('A3-004: closeHttpServers lets requests in flight finish', () => {
    async function slowServer(delayMs: number | null): Promise<{ server: Server; port: number; received: Promise<void> }> {
        let onReceived: () => void = () => undefined;
        const received = new Promise<void>((resolve) => {
            onReceived = resolve;
        });
        const server = createPlainServer((_req, res) => {
            onReceived();
            if (delayMs !== null) setTimeout(() => res.end('done'), delayMs);
        });
        await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
        return { server, port: (server.address() as AddressInfo).port, received };
    }

    function get(port: number): Promise<string> {
        return new Promise((resolve, reject) => {
            const req = httpRequest({ host: '127.0.0.1', port, path: '/', method: 'GET' }, (res) => {
                const chunks: Buffer[] = [];
                res.on('data', (c: Buffer) => chunks.push(c));
                res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
            });
            req.on('error', reject);
            req.end();
        });
    }

    it('A3-004: a request in flight gets its whole answer before the server closes', async () => {
        const { server, port, received } = await slowServer(200);
        const answer = get(port);
        await received;
        await closeHttpServers([server], 5_000);
        await expect(answer).resolves.toBe('done');
        expect(server.listening).toBe(false);
    });

    it('A3-004: a request that never ends is cut once the grace period is over', async () => {
        const { server, port, received } = await slowServer(null);
        const answer = get(port);
        await received;
        const started = Date.now();
        await closeHttpServers([server], 100);
        expect(Date.now() - started).toBeLessThan(3_000);
        await expect(answer).rejects.toThrow();
    });
});
