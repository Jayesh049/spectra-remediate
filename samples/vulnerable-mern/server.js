const express = require('express');
const mongoose = require('mongoose');

const app = express();
app.use(express.json());

// INTENTIONALLY VULNERABLE — NoSQL injection via raw req.query
app.get('/api/users', async (req, res) => {
  const users = await mongoose.connection.db.collection('users').find(req.query).toArray();
  res.json(users);
});

// INTENTIONALLY VULNERABLE — string concat into filter
app.get('/api/user-by-name', async (req, res) => {
  const q = { name: '' + req.query.name };
  const users = await mongoose.connection.db.collection('users').find({
    $where: `this.name == '${req.query.name}'`,
  }).toArray();
  res.json({ q, users });
});

app.get('/api/health', (_req, res) => res.json({ ok: true }));

app.listen(5050);
