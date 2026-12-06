/**
 * Phase 7 mock OIDC fixture for Chrome / inject e2e.
 * Wraps apps/api mock IdP helpers — not a real OpenID Provider.
 */
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const apiRoot = path.resolve(import.meta.dirname, '..', '..', 'apps', 'api');

let modPromise;

async function mockOidc() {
  if (!modPromise) {
    modPromise = import(pathToFileURL(path.join(apiRoot, 'src', 'services', 'sso', 'mockOidc.ts')).href);
  }
  return modPromise;
}

export async function startMockAuthorize(domain) {
  const m = await mockOidc();
  m.resetMockOidc();
  return m.beginMockAuthorize(domain);
}

export async function mintMockIdToken({ email, nonce, iss, aud }) {
  const m = await mockOidc();
  return m.issueMockIdToken({ email, nonce, iss, aud });
}

export async function issuer() {
  const m = await mockOidc();
  return m.MOCK_ISSUER;
}

export async function audience() {
  const m = await mockOidc();
  return m.MOCK_AUDIENCE;
}
