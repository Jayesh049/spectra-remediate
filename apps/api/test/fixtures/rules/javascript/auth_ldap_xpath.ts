// Fixtures for server-side token, LDAP and XPath rules in JavaScript (coverage wave 1).
import express from 'express';
import jwt from 'jsonwebtoken';
import ldap from 'ldapjs';
import xpath from 'xpath';
import { DOMParser } from '@xmldom/xmldom';

const app = express();
const client = ldap.createClient({ url: 'ldaps://directory.example.org' });

app.get('/me', (req, res) => {
  const token = req.headers.authorization;
  // ruleid: aise.javascript.auth.jwt-decode-unverified
  const claims = jwt.decode(token);
  res.json(claims);
});

app.get('/people', (req, res) => {
  const name = req.query.name as string;
  // ruleid: aise.javascript.ldapi.tainted-filter
  client.search('ou=people,dc=example,dc=org', { filter: `(uid=${name})`, scope: 'sub' }, (err, found) => {
    res.json({ err, found });
  });
});

app.get('/people-fixed', (req, res) => {
  // ok: aise.javascript.ldapi.tainted-filter
  client.search('ou=people,dc=example,dc=org', { filter: '(objectClass=person)', scope: 'sub' }, (err, found) => {
    res.json({ err, found });
  });
});

app.get('/book', (req, res) => {
  const doc = new DOMParser().parseFromString(catalogue(), 'text/xml');
  const title = req.query.title as string;
  // ruleid: aise.javascript.xpathi.tainted-expression
  const nodes = xpath.select(`//book[title='${title}']/price`, doc as any);
  // ok: aise.javascript.xpathi.tainted-expression
  const all = xpath.select('//book/price', doc as any);
  res.json({ nodes, all });
});

declare function catalogue(): string;
