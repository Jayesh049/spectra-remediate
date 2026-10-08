/**
 * The live feed (Phase 2 / Phase 13).
 *
 * Server-sent events, one stream per signed-in browser, scoped to a tenant. The engine publishes
 * what it does (request observed, endpoint identified, analyzer selected, evidence collected,
 * finding generated, state changed) and every subscriber of that tenant sees it. Nothing about
 * another tenant ever reaches a stream, and a slow subscriber is dropped rather than allowed to
 * back the engine up.
 */
import type { ServerResponse } from 'node:http';
import type { PipelineEvent } from '../security-core/pipeline';

export interface LiveEvent {
  id: string;
  type: PipelineEvent['type'] | 'traffic' | 'endpoint_new' | 'proxy' | 'heartbeat' | 'hello';
  at: string;
  tenantId: string;
  projectId?: string;
  summary: string;
  data?: Record<string, unknown>;
  requestId?: string;
  endpointId?: string;
  findingId?: string;
  analyzer?: string;
}

interface Subscriber {
  id: number;
  tenantId: string;
  projectId?: string;
  response: ServerResponse;
  pending: number;
}

const MAX_PENDING = 500;
const HEARTBEAT_MS = 15_000;

export class SseHub {
  private readonly subscribers = new Map<number, Subscriber>();
  private nextId = 1;
  private heartbeat: NodeJS.Timeout | null = null;
  private readonly recentByTenant = new Map<string, LiveEvent[]>();

  subscribe(tenantId: string, response: ServerResponse, options: { projectId?: string; replay?: number; headers?: Record<string, string> } = {}): () => void {
    const id = this.nextId++;
    // The reply is hijacked, so the CORS plugin never sees it: the route passes the headers it decided on.
    response.writeHead(200, {
      ...(options.headers ?? {}),
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    response.write(`retry: 3000\n\n`);
    const subscriber: Subscriber = { id, tenantId, projectId: options.projectId, response, pending: 0 };
    this.subscribers.set(id, subscriber);
    this.send(subscriber, { id: `hello-${id}`, type: 'hello', at: new Date().toISOString(), tenantId, summary: 'connected to the live feed' });

    const replay = Math.max(0, options.replay ?? 0);
    // The replay follows the same project rule as live publishing: a page for project B never sees project A's events.
    const recent = (this.recentByTenant.get(tenantId) ?? []).filter((e) => !options.projectId || !e.projectId || e.projectId === options.projectId);
    if (replay > 0) for (const event of recent.slice(-replay)) this.send(subscriber, event);

    response.on('drain', () => {
      subscriber.pending = 0;
    });
    const stop = () => this.unsubscribe(id);
    response.on('close', stop);
    response.on('error', stop);
    this.ensureHeartbeat();
    return stop;
  }

  unsubscribe(id: number): void {
    const subscriber = this.subscribers.get(id);
    if (!subscriber) return;
    this.subscribers.delete(id);
    try {
      subscriber.response.end();
    } catch {
      /* already gone */
    }
    if (!this.subscribers.size && this.heartbeat) {
      clearInterval(this.heartbeat);
      this.heartbeat = null;
    }
  }

  publish(event: LiveEvent): number {
    const recent = this.recentByTenant.get(event.tenantId) ?? [];
    recent.push(event);
    if (recent.length > 200) recent.splice(0, recent.length - 200);
    this.recentByTenant.set(event.tenantId, recent);

    let delivered = 0;
    for (const subscriber of this.subscribers.values()) {
      if (subscriber.tenantId !== event.tenantId) continue;
      if (subscriber.projectId && event.projectId && subscriber.projectId !== event.projectId) continue;
      if (this.send(subscriber, event)) delivered += 1;
    }
    return delivered;
  }

  /** A pipeline event, as the feed shows it. */
  publishPipeline(event: PipelineEvent): number {
    return this.publish({
      id: event.id,
      type: event.type,
      at: event.at,
      tenantId: event.tenantId,
      projectId: event.projectId,
      summary: event.summary,
      data: event.data,
      requestId: event.requestId,
      endpointId: event.endpointId,
      findingId: event.findingId,
      analyzer: event.analyzer,
    });
  }

  subscriberCount(tenantId?: string): number {
    if (!tenantId) return this.subscribers.size;
    let n = 0;
    for (const s of this.subscribers.values()) if (s.tenantId === tenantId) n += 1;
    return n;
  }

  recent(tenantId: string, limit = 50): LiveEvent[] {
    return (this.recentByTenant.get(tenantId) ?? []).slice(-limit).reverse();
  }

  closeAll(): void {
    for (const id of [...this.subscribers.keys()]) this.unsubscribe(id);
  }

  private send(subscriber: Subscriber, event: LiveEvent): boolean {
    if (subscriber.pending > MAX_PENDING) {
      this.unsubscribe(subscriber.id);
      return false;
    }
    const frame = `id: ${event.id}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
    try {
      const flushed = subscriber.response.write(frame);
      subscriber.pending = flushed ? 0 : subscriber.pending + 1;
      return true;
    } catch {
      this.unsubscribe(subscriber.id);
      return false;
    }
  }

  private ensureHeartbeat(): void {
    if (this.heartbeat) return;
    this.heartbeat = setInterval(() => {
      for (const subscriber of this.subscribers.values()) {
        try {
          subscriber.response.write(`: heartbeat ${Date.now()}\n\n`);
        } catch {
          this.unsubscribe(subscriber.id);
        }
      }
    }, HEARTBEAT_MS);
    this.heartbeat.unref();
  }
}

let hub: SseHub | null = null;
export function getSseHub(): SseHub {
  if (!hub) hub = new SseHub();
  return hub;
}
