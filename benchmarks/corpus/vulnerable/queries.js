/*
 * Labelled vulnerable code. Each flagged line is listed in the manifest with its CWE, so a miss
 * counts against recall.
 */
const express = require('express');
const { MongoClient } = require('mongodb');

const app = express();
const db = new MongoClient(process.env.MONGO_URL).db();

// CWE-943: the whole filter comes from the request, so an operator can be smuggled in.
app.get('/api/users', async (req, res) => {
  const users = await db.collection('users').find(req.query).toArray();
  res.json(users);
});

// CWE-943: server-side JavaScript built from a request value.
app.get('/api/search', async (req, res) => {
  const users = await db
    .collection('users')
    .find({ $where: `this.name == '${req.query.name}'` })
    .toArray();
  res.json(users);
});

// CWE-89: the value is joined into the query text.
app.get('/api/orders', async (req, res) => {
  const rows = await db.query('SELECT * FROM orders WHERE customer = ' + req.query.customer);
  res.json(rows);
});

// CWE-89: a template literal is string building too.
app.get('/api/invoice', async (req, res) => {
  const rows = await db.query(`SELECT * FROM invoices WHERE id = ${req.params.id}`);
  res.json(rows);
});

module.exports = app;
