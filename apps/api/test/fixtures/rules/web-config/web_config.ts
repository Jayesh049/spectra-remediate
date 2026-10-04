// Fixtures for the web configuration rules in JavaScript and TypeScript (coverage wave 1).
import express from 'express';
import cors from 'cors';
import session from 'express-session';
import errorhandler from 'errorhandler';
import jwt from 'jsonwebtoken';
import axios from 'axios';

const app = express();

export const environment = {
  production: true,
  // ruleid: aise.generic.transport.cleartext-url
  apiUrl: 'http://testapi.example.org/api/',
  // ok: aise.generic.transport.cleartext-url
  localApiUrl: 'http://localhost:13179/api/',
  // ok: aise.generic.transport.cleartext-url
  authServer: 'https://auth.example.org',
  // ok: aise.generic.transport.cleartext-url
  docsLink: 'http://example.org/docs',
};

export async function loadProfile(id: string) {
  // ruleid: aise.generic.transport.cleartext-url
  const res = await fetch('http://profiles.example.org/users/' + encodeURIComponent(id));
  // ok: aise.generic.transport.cleartext-url
  const again = await axios.get('https://profiles.example.org/users/' + encodeURIComponent(id));
  return [res, again];
}

export function verify(token: string, key: string) {
  // ruleid: aise.generic.auth.jwt-validation-disabled
  const a = jwt.verify(token, key, { algorithms: ['none', 'HS256'] });
  // ruleid: aise.generic.auth.jwt-validation-disabled
  const b = jwt.verify(token, key, { ignoreExpiration: true });
  // ok: aise.generic.auth.jwt-validation-disabled
  const c = jwt.verify(token, key, { algorithms: ['RS256'] });
  return [a, b, c];
}

// ruleid: aise.generic.config.cors-any-origin-credentials
app.use(cors({ origin: true, credentials: true }));
// ok: aise.generic.config.cors-any-origin-credentials
app.use(cors({ origin: ['https://app.example.org'], credentials: true }));
// ok: aise.generic.config.cors-any-origin-credentials
app.use(cors({ origin: '*' }));

app.use((req, res, next) => {
  // ruleid: aise.generic.config.cors-any-origin-credentials
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin as string);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

app.use(
  session({
    secret: process.env.SESSION_SECRET as string,
    // ruleid: aise.generic.config.insecure-cookie
    cookie: { secure: false, sameSite: 'lax' },
  })
);

app.post('/login', (req, res) => {
  const token = issue(req.body.user);
  // ruleid: aise.generic.config.insecure-cookie
  res.cookie('session_token', token);
  // ruleid: aise.generic.config.insecure-cookie
  res.cookie('auth', token, { httpOnly: false, secure: true });
  // ok: aise.generic.config.insecure-cookie
  res.cookie('refresh_token', token, { httpOnly: true, secure: true, sameSite: 'strict' });
  // ok: aise.generic.config.insecure-cookie
  res.cookie('theme', 'dark');
  res.json({ ok: true });
});

app.get('/report', async (req, res) => {
  try {
    res.json(await buildReport());
  } catch (err: any) {
    // ruleid: aise.generic.config.error-details-exposed
    res.status(500).send(err.stack);
  }
});

app.get('/report2', async (req, res) => {
  try {
    res.json(await buildReport());
  } catch (err: any) {
    console.error(err.stack);
    // ok: aise.generic.config.error-details-exposed
    res.status(500).json({ error: 'Something went wrong', ref: Date.now() });
  }
});

if (process.env.NODE_ENV === 'development') {
  // ok: aise.generic.config.error-details-exposed
  app.use(errorhandler());
}

declare function issue(user: unknown): string;
declare function buildReport(): Promise<unknown>;
