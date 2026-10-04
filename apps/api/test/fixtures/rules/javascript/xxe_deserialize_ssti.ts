// Fixtures for XXE, unsafe deserialisation and template injection in Node (coverage wave 1).
import express from 'express';
import libxmljs from 'libxmljs2';
import serialize from 'node-serialize';
import ejs from 'ejs';
import _ from 'lodash';

const app = express();

app.post('/import', (req, res) => {
  // ruleid: aise.javascript.xxe.entity-expansion
  const doc = libxmljs.parseXml(req.body.xml, { noent: true, noblanks: true });
  // ok: aise.javascript.xxe.entity-expansion
  const plain = libxmljs.parseXml(req.body.xml, { nonet: true });
  res.json({ root: doc.root()?.name(), other: plain.root()?.name() });
});

app.get('/prefs', (req, res) => {
  const raw = Buffer.from(req.cookies.prefs, 'base64').toString();
  // ruleid: aise.javascript.deserialize.unsafe-unserialize
  const prefs = serialize.unserialize(raw);
  // ok: aise.javascript.deserialize.unsafe-unserialize
  const stored = serialize.unserialize(defaults());
  res.json({ prefs, stored });
});

app.post('/preview', (req, res) => {
  // ruleid: aise.javascript.ssti.tainted-template
  const html = ejs.render(req.body.template, { user: req.body.name });
  // ok: aise.javascript.ssti.tainted-template
  const safe = ejs.render('<p>Hello <%= user %></p>', { user: req.body.name });
  // ruleid: aise.javascript.ssti.tainted-template
  const greeting = _.template(req.query.greeting as string)({ name: 'you' });
  res.type('text/plain').send(`${html}${safe}${greeting}`);
});

declare function defaults(): string;
