// Fixtures for the Express framework rules: responses sent as HTML, MongoDB $where, deep merges,
// template options taken from the request, and request data run through the vm module.
import escapeHtml from 'escape-html';
import express from 'express';
import _ from 'lodash';
import vm from 'node:vm';

const app = express();

app.get('/hello', (req, res) => {
  // ruleid: aise.javascript.xss.reflected-response
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

app.get('/hello-safe', (req, res) => {
  // ok: aise.javascript.xss.reflected-response
  res.send('<h1>Hello ' + escapeHtml(req.query.name) + '</h1>');
});

app.get('/greet', (req, res) => {
  const msg = req.query.msg;
  if (msg) {
    // ruleid: aise.javascript.xss.reflected-response
    res.status(200).send(`<p>${msg}</p>`);
  }
});

app.get('/api/user', (req, res) => {
  // ok: aise.javascript.xss.reflected-response
  res.json({ name: req.query.name });
});

app.get('/reviews/:id', async (req, res) => {
  const id = req.params.id;
  // ruleid: aise.javascript.nosqli.where-expression
  const reviews = await db.reviews.find({ $where: 'this.product == ' + id });
  // ok: aise.javascript.nosqli.where-expression
  const counted = await db.reviews.find({ $where: 'this.product == ' + Number(id) });
  res.json(reviews.concat(counted));
});

app.get('/orders/:id', (req, res) => {
  // ruleid: aise.javascript.nosqli.where-expression
  db.orders.find({ $where: `this.orderId === '${req.params.id}'` }).then((orders) => res.json(orders));
});

app.post('/settings', (req, res) => {
  // ruleid: aise.javascript.proto.tainted-merge
  const settings = _.merge({}, req.body);
  // ruleid: aise.javascript.proto.tainted-merge
  _.set(settings, req.body.path, req.body.value);
  // ok: aise.javascript.proto.tainted-merge
  _.set(settings, 'theme', req.body.theme);
  res.json(settings);
});

app.post('/erasure', (req, res) => {
  // ruleid: aise.javascript.path.render-options
  res.render('result', { ...req.body, theme: 'dark' });
});

app.post('/erasure-safe', (req, res) => {
  // ok: aise.javascript.path.render-options
  res.render('result', { email: req.body.email });
});

app.post('/b2b', ({ body }: express.Request, res: express.Response) => {
  const orderLines = body.orderLinesData;
  const sandbox = { safeEval, orderLines };
  vm.createContext(sandbox);
  // ruleid: aise.javascript.codei.tainted-vm
  vm.runInContext('safeEval(orderLines)', sandbox, { timeout: 2000 });
  // ok: aise.javascript.codei.tainted-vm
  vm.runInContext('1 + 1', vm.createContext({}));
  res.json({ ok: true });
});
