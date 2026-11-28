const express = require('express');
const mysql = require('mysql');
const { esc, quoteSql, cleanName } = require('./lib/clean');

const app = express();
const db = mysql.createConnection({});

// HTML through the project's own escaper: cleansed once esc is confirmed for HTML.
app.get('/hello', (req, res) => {
  const name = esc(req.query.name);
  res.send('<p>Hello ' + name + '</p>');
});

// SQL through the HTML escaper: an HTML escaper never cleanses SQL.
app.get('/find', (req, res) => {
  const who = esc(req.query.who);
  db.query("SELECT * FROM users WHERE name = '" + who + "'", (err, rows) => res.json(rows));
});

// SQL through the project's own quoting: cleansed once quoteSql is confirmed for SQL.
app.get('/lookup', (req, res) => {
  const id = quoteSql(req.query.id);
  db.query('SELECT * FROM users WHERE id = ' + id, (err, rows) => res.json(rows));
});

// The escaper on one part only: the other part is still raw, so nothing is cleansed.
app.get('/mixed', (req, res) => {
  res.send('<p>' + esc(req.query.a) + req.query.b + '</p>');
});

// Through a leaky function: never cleansed.
app.get('/name', (req, res) => {
  res.send('<p>' + cleanName(req.query.name) + '</p>');
});

app.listen(3000);
