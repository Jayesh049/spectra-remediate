const express = require('express');
const { escapeHtml, assertId } = require('./sanitizers');
const app = express();

app.get('/hello', (req, res) => {
  const name = escapeHtml(req.query.name);
  res.send('<p>Hello ' + name + '</p>');
});

app.get('/bye', (req, res) => {
  res.send('<p>Bye ' + escapeHtml(req.query.name) + '</p>');
});

app.get('/user', (req, res) => {
  const id = assertId(req.params.id);
  db.query('SELECT * FROM users WHERE id = ' + id, (err, rows) => res.json(rows));
});

app.listen(3000);
