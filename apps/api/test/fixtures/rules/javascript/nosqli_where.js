// Fixtures for aise.javascript.nosqli.where-expression (same-function threshold).
const express = require('express');
const app = express();

app.get('/allocations', (req, res) => {
  const threshold = req.query.threshold;
  const criteria = {
    // ruleid: aise.javascript.nosqli.where-expression
    $where: `this.stocks > '${threshold}'`,
  };
  collection.find(criteria).toArray((err, rows) => res.json(rows));
});

app.get('/allocations-safe', (req, res) => {
  const criteria = {
    // ok: aise.javascript.nosqli.where-expression
    $where: 'this.stocks > 10',
  };
  collection.find(criteria).toArray((err, rows) => res.json(rows));
});

module.exports = app;
