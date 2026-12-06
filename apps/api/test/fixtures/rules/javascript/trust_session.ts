import type { Request } from 'express';

export function badAssign(req: Request) {
  // ruleid: aise.javascript.trust.tainted-session
  req.session.role = req.body.role;
}

export function badIndex(req: Request) {
  // ruleid: aise.javascript.trust.tainted-session
  req.session['email'] = req.query.email;
}

export function ok(req: Request) {
  // ok: aise.javascript.trust.tainted-session
  req.session.role = 'user';
}
