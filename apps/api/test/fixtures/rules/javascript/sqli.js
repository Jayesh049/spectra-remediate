// Fixtures for aise.javascript.sqli.tainted-sql-string and aise.javascript.nosqli.tainted-filter.
const express = require('express');

const app = express();

app.get('/users', (req, res) => {
  const id = req.query.id;
  // ruleid: aise.javascript.sqli.tainted-sql-string
  db.query('SELECT * FROM users WHERE id = ' + id, (err, rows) => res.json(rows));
});

app.get('/users-template', (req, res) => {
  // ruleid: aise.javascript.sqli.tainted-sql-string
  db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`, (err, rows) => res.json(rows));
});

app.get('/users-built-earlier', (req, res) => {
  const id = req.query.id;
  const sql = 'SELECT * FROM users WHERE id = ' + id;
  // ruleid: aise.javascript.sqli.tainted-sql-string
  db.query(sql, (err, rows) => res.json(rows));
});

app.get('/users-safe', (req, res) => {
  const id = req.query.id;
  // ok: aise.javascript.sqli.tainted-sql-string
  db.query('SELECT * FROM users WHERE id = $1', [id], (err, rows) => res.json(rows));
});

app.get('/users-cast', (req, res) => {
  const id = Number(req.query.id);
  // ok: aise.javascript.sqli.tainted-sql-string
  db.query('SELECT * FROM users WHERE id = ' + id, (err, rows) => res.json(rows));
});

function countUsers() {
  // ok: aise.javascript.sqli.tainted-sql-string
  return db.query('SELECT count(*) FROM users');
}

app.get('/items', async (req, res) => {
  // ruleid: aise.javascript.nosqli.tainted-filter
  const items = await collection.find(req.query).toArray();
  res.json(items);
});

app.get('/items-safe', async (req, res) => {
  const name = String(req.query.name ?? '');
  // ok: aise.javascript.nosqli.tainted-filter
  const items = await collection.find({ name }).toArray();
  res.json(items);
});

module.exports = app;
