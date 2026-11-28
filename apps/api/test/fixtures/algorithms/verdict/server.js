const express = require('express');
const mysql = require('mysql');
const more = require('./routes/more');

const app = express();
const db = mysql.createConnection({});

// A: the shape that is decided on first.
app.get('/users/by-name', (req, res) => {
  const name = req.query.name;
  const safe = name.toLowerCase();
  db.query("SELECT * FROM users WHERE name = '" + safe + "'", (err, rows) => res.json(rows));
});

// B: the same shape with other variable names, in a handler with a name.
app.get('/teams/by-name', function findTeam(req, res) {
  const team = req.query.team;
  const lowered = team.toLowerCase();
  db.query("SELECT * FROM teams WHERE name = '" + lowered + "'", (err, rows) => res.json(rows));
});

// E: nearly the same shape, one more step in the middle.
app.get('/groups/by-name', (req, res) => {
  const group = req.query.group;
  const tidy = group.toLowerCase().trim();
  db.query("SELECT * FROM groups WHERE name = '" + tidy + "'", (err, rows) => res.json(rows));
});

// G: the same rule, a different shape.
app.get('/items/by-id', (req, res) => {
  db.query('SELECT * FROM items WHERE id = ' + req.query.id, (err, rows) => res.json(rows));
});

// F: another weakness altogether.
app.get('/hello', (req, res) => {
  res.send('<p>Hello ' + req.query.who + '</p>');
});

app.use('/more', more);
app.listen(3000);
