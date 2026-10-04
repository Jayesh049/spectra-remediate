// Fixtures for the extra injection and file-handling rules in JavaScript and TypeScript (coverage wave 1).
import express from 'express';
import path from 'path';
import multer from 'multer';
import AdmZip from 'adm-zip';
import escapeStringRegexp from 'escape-string-regexp';
import { User } from './models';

const app = express();

app.get('/search', (req, res) => {
  const term = req.query.q as string;
  // ruleid: aise.generic.redos.tainted-regex
  const loose = new RegExp(term, 'i');
  // ok: aise.generic.redos.tainted-regex
  const exact = new RegExp(escapeStringRegexp(term), 'i');
  // ok: aise.generic.redos.tainted-regex
  const fixed = new RegExp('^[a-z]+$');
  res.json({ loose: loose.source, exact: exact.source, fixed: fixed.source });
});

app.post('/login', (req, res) => {
  const user = req.body.username;
  // ruleid: aise.generic.logi.tainted-log
  console.log(`Login attempt for ${user}`);
  // ok: aise.generic.logi.tainted-log
  console.log('Login attempt for %s', JSON.stringify(user));
  // ok: aise.generic.logi.tainted-log
  console.log('Login attempt');
  res.sendStatus(204);
});

app.post('/users', async (req, res) => {
  // ruleid: aise.generic.massassign.whole-request
  const created = await User.create(req.body);
  // ok: aise.generic.massassign.whole-request
  const picked = await User.create({ name: req.body.name, email: req.body.email });
  res.json([created, picked]);
});

app.put('/users/:id', async (req, res) => {
  // ruleid: aise.generic.massassign.whole-request
  const updated = await User.findByIdAndUpdate(req.params.id, req.body, { new: true });
  res.json(updated);
});

const storage = multer.diskStorage({
  destination: 'public/uploads',
  filename: (req, file, cb) => {
    // ruleid: aise.generic.upload.client-file-name
    cb(null, file.originalname);
  },
});
const upload = multer({ storage });

app.post('/avatar', upload.single('avatar'), (req, res) => {
  const file = req.file!;
  // ruleid: aise.generic.upload.client-file-name
  const target = path.join(__dirname, 'uploads', file.originalname);
  // ok: aise.generic.upload.client-file-name
  const safe = path.join(__dirname, 'uploads', path.basename(file.originalname));
  res.json({ target, safe });
});

export function unpack(archive: string, dest: string) {
  const zip = new AdmZip(archive);
  for (const entry of zip.getEntries()) {
    // ruleid: aise.generic.path.zip-slip
    const out = path.join(dest, entry.entryName);
    write(out, entry.getData());
  }
}

declare function write(file: string, data: Buffer): void;
