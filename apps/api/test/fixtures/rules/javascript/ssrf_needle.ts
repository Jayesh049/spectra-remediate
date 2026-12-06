import needle from 'needle';

export function bad(req: { query: { url: string } }) {
  // ruleid: aise.javascript.ssrf.tainted-url
  return needle.get(req.query.url);
}

export function ok() {
  // ok: aise.javascript.ssrf.tainted-url
  return needle.get('https://example.com/health');
}
