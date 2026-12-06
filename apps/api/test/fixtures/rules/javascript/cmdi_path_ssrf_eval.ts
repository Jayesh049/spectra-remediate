// Fixtures for the remaining JavaScript and TypeScript rules.
import { exec, execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import axios from 'axios';

export function convert(req: { query: Record<string, string> }): void {
  const name = req.query.name;
  // ruleid: aise.javascript.cmdi.tainted-command
  exec('convert ' + name + ' out.png');
}

export function convertSafely(req: { query: Record<string, string> }): void {
  const name = req.query.name;
  // ok: aise.javascript.cmdi.tainted-command
  execFile('convert', [name, 'out.png']);
}

export function listFixed(): void {
  // ok: aise.javascript.cmdi.tainted-command
  exec('ls -la /var/log');
}

export function readReport(req: { query: Record<string, string> }): void {
  const name = req.query.name;
  // ruleid: aise.javascript.path.tainted-path
  fs.readFileSync('/var/reports/' + name);
}

export function readReportSafely(req: { query: Record<string, string> }): void {
  const name = path.basename(req.query.name);
  // ok: aise.javascript.path.tainted-path
  fs.readFileSync('/var/reports/' + name);
}

export async function proxy(req: { query: Record<string, string> }): Promise<unknown> {
  const url = req.query.url;
  // ruleid: aise.javascript.ssrf.tainted-url
  const answer = await fetch(url);
  return answer.json();
}

export async function proxyFixed(): Promise<unknown> {
  // ok: aise.javascript.ssrf.tainted-url
  const answer = await axios.get('https://api.internal/status');
  return answer.data;
}

export function runRule(req: { body: { rule: string } }): unknown {
  const rule = req.body.rule;
  // ruleid: aise.javascript.eval.tainted-code
  return eval(rule);
}

export function captchaArithmetic(): string {
  const a = Math.floor(Math.random() * 10) + 1;
  const b = Math.floor(Math.random() * 10) + 1;
  const expression = a.toString() + '+' + b.toString();
  // ok: aise.javascript.eval.tainted-code — server-built arithmetic, not request data
  return eval(expression).toString();
}

export function parseJson(text: string): unknown {
  // ok: aise.javascript.eval.tainted-code
  return JSON.parse(text);
}
