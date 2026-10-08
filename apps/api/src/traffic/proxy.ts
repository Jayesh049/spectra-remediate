/**
 * The observing reverse proxy (Phase 2), written on Node's `http` and `https` modules alone.
 *
 * It sits in front of an application in the authorised scope, forwards every request unchanged
 * (all methods, streaming bodies of any size, redirects left for the client to follow), and hands
 * the engine one `RawExchange` per request with a bounded slice of each body for analysis. It never
 * buffers a whole upload, never rewrites a response, and never forwards to a host that is not on
 * the allow-list: that is checked once when the proxy is created and again on every request.
 *
 * HTTPS listening takes a key and certificate and is otherwise the same code path; it has not been
 * exercised by an automated test here and is MANUAL VERIFICATION REQUIRED.
 */
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { assertAuthorizedUrl } from './authorizedScope';
import type { RawExchange } from './normalizer';

export interface ProxyOptions {
  /** Where requests go, e.g. http://localhost:5001. Must be inside the authorised scope. */
  upstream: string;
  onExchange: (raw: RawExchange) => void | Promise<void>;
  /** Most bytes of each body kept for analysis. The rest streams through uncounted. */
  captureBytes?: number;
  /** How long to wait for the upstream before answering 504. */
  timeoutMs?: number;
  /** Send the client's Host header to the upstream instead of the upstream's own. */
  preserveHost?: boolean;
  /** Listen over TLS. MANUAL VERIFICATION REQUIRED: not covered by the automated tests. */
  tls?: { key: string | Buffer; cert: string | Buffer };
  /** Accept an upstream certificate the machine does not trust (a development certificate). */
  allowSelfSignedUpstream?: boolean;
  /**
   * Rewrite a Location header that points at the upstream's own origin so it points at this proxy
   * (7 October 2026). Off by default: the observers in routes/traffic.ts pass responses through
   * untouched. On for a running copy opened in the browser, because IIS Express refuses a foreign
   * Host header (so preserveHost cannot be used) and its absolute redirects would otherwise leave
   * the proxy.
   */
  rewriteLocation?: boolean;
}

/**
 * `location` as the browser should see it: when it names the upstream's origin (by the upstream's
 * host name or any loopback name on the same port), the proxy's origin takes its place. Relative
 * and foreign addresses are returned as they are.
 */
export function rewriteLocation(location: string, upstream: URL, proxyOrigin: string): string {
  let target: URL;
  try {
    target = new URL(location);
  } catch {
    return location;
  }
  const upstreamPort = upstream.port || (upstream.protocol === 'https:' ? '443' : '80');
  const targetPort = target.port || (target.protocol === 'https:' ? '443' : '80');
  const loopback = new Set(['localhost', '127.0.0.1', '[::1]', '::1', '0.0.0.0']);
  const sameHost = target.hostname.toLowerCase() === upstream.hostname.toLowerCase() || (loopback.has(target.hostname.toLowerCase()) && loopback.has(upstream.hostname.toLowerCase()));
  if (!sameHost || targetPort !== upstreamPort) return location;
  return `${proxyOrigin}${target.pathname}${target.search}${target.hash}`;
}

export interface ProxyStats {
  requests: number;
  inflight: number;
  errors: number;
  refusedUpgrades: number;
  bytesIn: number;
  bytesOut: number;
  startedAt: string;
}

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-connection']);

export class ReverseProxy {
  readonly upstream: URL;
  readonly server: http.Server | https.Server;
  readonly stats: ProxyStats = { requests: 0, inflight: 0, errors: 0, refusedUpgrades: 0, bytesIn: 0, bytesOut: 0, startedAt: new Date().toISOString() };
  private readonly captureBytes: number;
  private readonly timeoutMs: number;
  private readonly agent: http.Agent | https.Agent;

  constructor(private readonly options: ProxyOptions) {
    this.upstream = assertAuthorizedUrl(options.upstream);
    this.captureBytes = options.captureBytes ?? 256 * 1024;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.agent =
      this.upstream.protocol === 'https:'
        ? new https.Agent({ keepAlive: true, maxSockets: 64, rejectUnauthorized: !options.allowSelfSignedUpstream })
        : new http.Agent({ keepAlive: true, maxSockets: 64 });
    const handler = (req: http.IncomingMessage, res: http.ServerResponse) => void this.handle(req, res);
    this.server = options.tls ? https.createServer({ key: options.tls.key, cert: options.tls.cert }, handler) : http.createServer(handler);
    this.server.on('upgrade', (req, socket) => {
      // WebSockets are not observed in this phase; refusing is safer than forwarding blind.
      this.stats.refusedUpgrades += 1;
      socket.end('HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    });
    this.server.keepAliveTimeout = 5_000;
  }

  listen(port = 0, host = '127.0.0.1'): Promise<{ host: string; port: number }> {
    return new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, host, () => {
        this.server.off('error', reject);
        const address = this.server.address() as AddressInfo;
        resolve({ host: address.address, port: address.port });
      });
    });
  }

  address(): { host: string; port: number } | null {
    const address = this.server.address();
    return address && typeof address === 'object' ? { host: address.address, port: address.port } : null;
  }

  close(): Promise<void> {
    return new Promise((resolve) => {
      this.agent.destroy();
      this.server.closeAllConnections?.();
      this.server.close(() => resolve());
    });
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const started = Date.now();
    this.stats.requests += 1;
    this.stats.inflight += 1;
    const method = (req.method ?? 'GET').toUpperCase();
    const requestSlice: Buffer[] = [];
    let requestSliceBytes = 0;
    let requestBytes = 0;
    const responseSlice: Buffer[] = [];
    let responseSliceBytes = 0;
    let responseBytes = 0;
    let finished = false;

    const finish = (statusCode: number, headers: http.IncomingHttpHeaders, extra: Record<string, string> = {}) => {
      if (finished) return;
      finished = true;
      this.stats.inflight -= 1;
      const raw: RawExchange = {
        source: 'proxy',
        observedAt: new Date(started).toISOString(),
        method,
        url: req.url ?? '/',
        scheme: this.options.tls ? 'https' : 'http',
        host: this.upstream.hostname,
        port: Number(this.upstream.port || (this.upstream.protocol === 'https:' ? 443 : 80)),
        headers: req.headers,
        body: requestSlice.length ? Buffer.concat(requestSlice).subarray(0, this.captureBytes) : undefined,
        bodyBytes: requestBytes,
        clientAddress: req.socket.remoteAddress ?? undefined,
        response: {
          statusCode,
          headers: { ...headers, ...extra },
          body: responseSlice.length ? Buffer.concat(responseSlice).subarray(0, this.captureBytes) : undefined,
          bodyBytes: responseBytes,
          durationMs: Date.now() - started,
        },
      };
      Promise.resolve(this.options.onExchange(raw)).catch(() => {
        /* the observer must never break the proxied application */
      });
    };

    if (method === 'CONNECT') {
      res.writeHead(405, { 'content-type': 'application/json', allow: 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, TRACE' });
      res.end(JSON.stringify({ error: 'CONNECT is not supported by the observer proxy' }));
      finish(405, {}, { 'x-spectra-proxy': 'refused-connect' });
      return;
    }

    let target: URL;
    try {
      target = assertAuthorizedUrl(this.upstream);
    } catch (error) {
      this.stats.errors += 1;
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: error instanceof Error ? error.message : 'refused' }));
      finish(403, {}, { 'x-spectra-proxy': 'refused-scope' });
      return;
    }

    const headers: http.OutgoingHttpHeaders = {};
    for (const [name, value] of Object.entries(req.headers)) {
      if (value === undefined || HOP_BY_HOP.has(name)) continue;
      headers[name] = value;
    }
    if (!this.options.preserveHost) headers.host = target.host;
    const forwardedFor = req.headers['x-forwarded-for'];
    headers['x-forwarded-for'] = [forwardedFor, req.socket.remoteAddress].filter(Boolean).join(', ');
    headers['x-forwarded-proto'] = this.options.tls ? 'https' : 'http';
    headers['x-forwarded-host'] = req.headers.host ?? '';
    headers.via = `1.1 spectra-observer`;

    const transport = target.protocol === 'https:' ? https : http;
    const upstreamReq = transport.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (target.protocol === 'https:' ? 443 : 80),
        method,
        path: req.url ?? '/',
        headers,
        agent: this.agent,
        timeout: this.timeoutMs,
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode ?? 502;
        const responseHeaders: http.OutgoingHttpHeaders = {};
        for (const [name, value] of Object.entries(upstreamRes.headers)) {
          if (value === undefined || HOP_BY_HOP.has(name)) continue;
          responseHeaders[name] = value;
        }
        responseHeaders['x-spectra-observed'] = '1';
        if (this.options.rewriteLocation && typeof responseHeaders.location === 'string' && req.headers.host) {
          responseHeaders.location = rewriteLocation(responseHeaders.location, target, `${this.options.tls ? 'https' : 'http'}://${req.headers.host}`);
        }
        res.writeHead(status, responseHeaders);
        upstreamRes.on('data', (chunk: Buffer) => {
          responseBytes += chunk.length;
          this.stats.bytesOut += chunk.length;
          if (responseSliceBytes < this.captureBytes) {
            responseSlice.push(chunk);
            responseSliceBytes += chunk.length;
          }
        });
        upstreamRes.on('end', () => finish(status, upstreamRes.headers));
        upstreamRes.on('error', () => {
          this.stats.errors += 1;
          finish(status, upstreamRes.headers, { 'x-spectra-proxy': 'upstream-read-error' });
        });
        upstreamRes.pipe(res);
      }
    );

    upstreamReq.on('timeout', () => {
      this.stats.errors += 1;
      upstreamReq.destroy(new Error('upstream timeout'));
      if (!res.headersSent) {
        res.writeHead(504, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'upstream timed out', upstream: target.origin }));
      }
      finish(504, {}, { 'x-spectra-proxy': 'upstream-timeout' });
    });
    upstreamReq.on('error', (error) => {
      this.stats.errors += 1;
      if (!res.headersSent) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'upstream unreachable', detail: error.message, upstream: target.origin }));
      } else {
        res.destroy();
      }
      finish(502, {}, { 'x-spectra-proxy': 'upstream-unreachable' });
    });

    req.on('data', (chunk: Buffer) => {
      requestBytes += chunk.length;
      this.stats.bytesIn += chunk.length;
      if (requestSliceBytes < this.captureBytes) {
        requestSlice.push(chunk);
        requestSliceBytes += chunk.length;
      }
    });
    req.on('aborted', () => upstreamReq.destroy());
    res.on('close', () => {
      if (!finished) {
        upstreamReq.destroy();
        finish(res.statusCode || 499, {}, { 'x-spectra-proxy': 'client-closed' });
      }
    });
    req.pipe(upstreamReq);
  }
}
