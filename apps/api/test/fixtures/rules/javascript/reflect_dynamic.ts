import type { Request } from 'express';

export function badRequire(req: Request) {
  // ruleid: aise.javascript.reflect.tainted-property
  return require(req.query.module as string);
}

export function badCall(req: Request, handlers: Record<string, () => void>) {
  // ruleid: aise.javascript.reflect.tainted-property
  handlers[req.body.action]();
}

export function okMap(req: Request) {
  const allowed: Record<string, () => string> = { ping: () => 'pong' };
  const key = req.query.op === 'ping' ? 'ping' : 'ping';
  // ok: aise.javascript.reflect.tainted-property
  return allowed[key]();
}
