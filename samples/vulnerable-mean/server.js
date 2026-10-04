const express = require('express');
const app = express();
app.get('/api/items', (req, res) => {
  // shared node-mongo style vuln
  const db = { collection: () => ({ find: (q) => Promise.resolve([q]) }) };
  db.collection('items').find(req.query).then((items) => res.json(items));
});
app.listen(5051);
