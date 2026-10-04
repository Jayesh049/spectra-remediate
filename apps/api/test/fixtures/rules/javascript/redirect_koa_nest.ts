// Fixtures for the deeper JavaScript and TypeScript coverage: open redirects, Koa and NestJS inputs.
import Router from '@koa/router';
import { Controller, Get, Param, ParseIntPipe, Query, Res } from '@nestjs/common';
import express from 'express';

const app = express();

app.get('/out', (req, res) => {
  // ruleid: aise.javascript.redirect.tainted-url
  res.redirect(req.query.next);
});

app.get('/login-then', (req, res) => {
  // ok: aise.javascript.redirect.tainted-url
  res.redirect('/login?next=' + encodeURIComponent(req.query.next));
});

app.get('/home', (req, res) => {
  // ok: aise.javascript.redirect.tainted-url
  res.redirect(302, '/dashboard');
});

const router = new Router();

router.get('/users/:id', async (ctx) => {
  const id = ctx.params.id;
  // ruleid: aise.javascript.sqli.tainted-sql-string
  ctx.body = await db.query('SELECT * FROM users WHERE id = ' + id);
});

router.get('/go', async (ctx) => {
  // ruleid: aise.javascript.redirect.tainted-url
  ctx.redirect(ctx.query.target);
});

@Controller('users')
export class UsersController {
  @Get()
  async find(@Query('name') name: string) {
    // ruleid: aise.javascript.sqli.tainted-sql-string
    return this.db.query(`SELECT * FROM users WHERE name = '${name}'`);
  }

  @Get(':id')
  async byId(@Param('id', ParseIntPipe) id: number) {
    // ok: aise.javascript.sqli.tainted-sql-string
    return this.db.query('SELECT * FROM users WHERE id = ' + id);
  }
}

export function goTo(params: URLSearchParams) {
  const target = new URLSearchParams(window.location.search).get('to');
  // ruleid: aise.javascript.redirect.tainted-url
  window.location.href = target;
}
