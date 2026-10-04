/*
 * Safe look-alikes. Every line here resembles something a scanner flags, but none of it is
 * vulnerable: a finding in this file counts against precision.
 */
const express = require('express');
const { MongoClient } = require('mongodb');

const app = express();
const db = new MongoClient(process.env.MONGO_URL).db();

// Parameterised: the value never becomes part of the query text.
app.get('/api/users', async (req, res) => {
  const name = String(req.query.name ?? '');
  const users = await db.collection('users').find({ name }).toArray();
  res.json(users);
});

// The shape of the filter is fixed in code; only values come from the request.
app.get('/api/orders', async (req, res) => {
  const filter = { customerId: String(req.query.customerId ?? ''), status: 'open' };
  const orders = await db.collection('orders').find(filter).toArray();
  res.json(orders);
});

// A placeholder query, not string building.
app.get('/api/report', async (req, res) => {
  const rows = await db.query('SELECT id, total FROM orders WHERE customer_id = $1', [req.query.customerId]);
  res.json(rows);
});

// A template literal with no interpolation is just a string.
app.get('/api/all', async (_req, res) => {
  const rows = await db.query(`SELECT id FROM orders ORDER BY created_at DESC`);
  res.json(rows);
});

module.exports = app;
