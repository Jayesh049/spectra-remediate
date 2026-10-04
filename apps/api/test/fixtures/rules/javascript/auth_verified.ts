// A server that verifies tokens: jwt.decode for the header alone is not a finding.
import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();

app.get('/me', (req, res) => {
  const token = req.headers.authorization as string;
  // ok: aise.javascript.auth.jwt-decode-unverified
  const header = jwt.decode(token, { complete: true });
  const claims = jwt.verify(token, process.env.JWT_PUBLIC_KEY as string, { algorithms: ['RS256'] });
  res.json({ kid: (header as any)?.header?.kid, claims });
});
