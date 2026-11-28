const express = require('express');
const mysql = require('mysql');

const router = express.Router();
const db = mysql.createConnection({});

// C: the same shape as A, in another file, indented with four spaces.
router.get('/roles/by-name', (req, res) => {
    const role = req.query.role;
    const safe = role.toLowerCase();
    db.query("SELECT * FROM roles WHERE name = '" + safe + "'", (err, rows) => res.json(rows));
});

// D: the same shape once more; the one that gets the suggestion.
router.get('/tags/by-name', (req, res) => {
  const tag = req.query.tag;
  const clean = tag.toLowerCase();
  db.query("SELECT * FROM tags WHERE name = '" + clean + "'", (err, rows) => res.json(rows));
});

module.exports = router;
