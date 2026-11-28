/**
 * The structural signature of a taint finding (04 VERDICT-MEMORY, P2, 22 October 2026).
 *
 * A decision is remembered on the shape of the code, not its place: the lines the data travels
 * through (the trace, or the sink line when there is no trace), with the parts that change without
 * changing the weakness folded away. String and number literals become STR and NUM; a variable
 * becomes V; the name of a function being defined becomes F. What stays is the rule, the calls,
 * the members read and the operators between them. So a finding keeps its signature when the
 * enclosing function is renamed, the file is moved, the code is re-indented or a variable is
 * renamed; a changed step in the middle makes a near signature, and a different rule a different
 * one.
 *
 * Two forms: an exact hash of the folded lines, and a MinHash of their token bigrams for the near
 * comparison. Both are pure functions of the finding and the files.
 */
import crypto from 'node:crypto';
import type { TraceStep } from '../../scan/sast';
import { sinkClassOf } from '../cleanse';
import { minhash } from './minhash';

export interface SignatureParts {
  ruleId: string;
  sinkClass: string;
  language: string | null;
  /** The folded lines, source to sink. */
  lines: string[];
  shingles: number;
}

export interface Signature {
  sigHash: string;
  minhash: number[];
  parts: SignatureParts;
}

export interface SignatureSource {
  ruleId: string;
  kind: string;
  language?: string | null;
  location: { path: string; startLine: number; endLine: number };
  snippet?: string | null;
  trace?: readonly TraceStep[] | null;
}

const TOKEN = /[A-Za-z_$][\w$]*|\d[\w.]*|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`|[^\s\w]/g;

/** Words that are never a variable; kept as they are. */
const KEYWORDS = new Set(
  (
    'abstract as assert async await base boolean break byte case catch chan class const continue def default defer del delete do double elif else end ' +
    'enum except export extends false final finally fn for foreach from func function global go goto if implements import in instanceof int interface ' +
    'internal is lambda let long map module namespace native new nil nonlocal not null object of or and or override package pass private protected public ' +
    'raise range readonly ref require return sealed select self short sizeof static string struct sub super switch synchronized then this throw throws ' +
    'transient true try type typeof unless unsafe until using var virtual void volatile when where while with yield None True False echo print isset unset ' +
    'elseif declare list array match readonly fn use trait instanceof clone'
  ).split(/\s+/)
);

/** The word before a function name in a definition, across the languages the scanner reads. */
const DEFINERS = new Set(['function', 'def', 'func', 'fn', 'sub', 'procedure', 'method']);
const MODIFIERS = new Set(['public', 'private', 'protected', 'internal', 'static', 'async', 'override', 'virtual', 'final', 'abstract', 'export', 'default']);

type Token = { type: 'id' | 'num' | 'str' | 'punct'; text: string };

function tokenise(line: string): Token[] {
  const out: Token[] = [];
  for (const m of line.matchAll(TOKEN)) {
    const text = m[0];
    const first = text[0];
    if (first === '"' || first === "'" || first === '`') out.push({ type: 'str', text });
    else if (first >= '0' && first <= '9') out.push({ type: 'num', text });
    else if (/[A-Za-z_$]/.test(first)) out.push({ type: 'id', text });
    else out.push({ type: 'punct', text });
  }
  return out;
}

/** One line with the names of variables, literals and defined functions folded away. */
export function foldLine(line: string): string {
  const tokens = tokenise(line.trim());
  if (!tokens.length) return '';
  const startsWithModifier = tokens[0].type === 'id' && MODIFIERS.has(tokens[0].text);
  const last = tokens[tokens.length - 1].text;
  const opensBlock = last === '{' || last === ':' || last === '=>';
  const out: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type === 'str') {
      out.push('STR');
      continue;
    }
    if (t.type === 'num') {
      out.push('NUM');
      continue;
    }
    if (t.type === 'punct') {
      out.push(t.text);
      continue;
    }
    if (KEYWORDS.has(t.text)) {
      out.push(t.text);
      continue;
    }
    const prev = tokens[i - 1];
    const before = tokens[i - 2];
    const next = tokens[i + 1];
    // After `.`, `->` or `::` the name is a member read, part of the shape; elsewhere a bare name is a variable.
    const member = prev?.type === 'punct' && (prev.text === '.' || (prev.text === '>' && before?.text === '-') || (prev.text === ':' && before?.text === ':'));
    const called = next?.type === 'punct' && next.text === '(';
    if (called) {
      const defined = (prev?.type === 'id' && DEFINERS.has(prev.text)) || (startsWithModifier && opensBlock && !member);
      out.push(defined ? 'F' : t.text);
      continue;
    }
    // A member read (`req.query`, `obj->name`) is part of the shape; a bare name is a variable.
    out.push(member ? t.text : 'V');
  }
  return out.join(' ');
}

function lineOf(files: Readonly<Record<string, string>>, path: string, line: number): string | null {
  const text = files[path];
  if (text === undefined) return null;
  const lines = text.split('\n');
  const found = lines[line - 1];
  return found === undefined ? null : found;
}

/** The lines a finding is made of, source to sink, before folding. Null when none can be read. */
export function linesOf(finding: SignatureSource, files: Readonly<Record<string, string>>): string[] | null {
  const lines: string[] = [];
  const seen = new Set<string>();
  const add = (path: string, line: number) => {
    const key = `${path}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    const text = lineOf(files, path, line);
    if (text !== null && text.trim()) lines.push(text);
  };
  for (const step of finding.trace ?? []) add(step.path, step.line);
  const { path, startLine, endLine } = finding.location;
  for (let line = startLine; line <= Math.min(endLine, startLine + 4); line += 1) add(path, line);
  if (!lines.length && finding.snippet) {
    for (const text of finding.snippet.split('\n')) if (text.trim()) lines.push(text);
  }
  return lines.length ? lines : null;
}

/** Token bigrams across the folded lines, with a line break as a token of its own. */
export function shinglesOf(folded: readonly string[]): Set<string> {
  const tokens = folded.flatMap((line) => [...line.split(' '), '|']);
  const out = new Set<string>();
  for (let i = 0; i + 1 < tokens.length; i += 1) out.add(`${tokens[i]} ${tokens[i + 1]}`);
  return out;
}

export function signatureOf(finding: SignatureSource, files: Readonly<Record<string, string>>, size: number): Signature | null {
  if (finding.kind !== 'sast') return null;
  const raw = linesOf(finding, files);
  if (!raw) return null;
  const lines = raw.map(foldLine).filter(Boolean);
  if (!lines.length) return null;
  const parts: SignatureParts = { ruleId: finding.ruleId, sinkClass: sinkClassOf(finding.ruleId), language: finding.language ?? null, lines, shingles: 0 };
  const shingles = shinglesOf(lines);
  parts.shingles = shingles.size;
  const sigHash = crypto.createHash('sha256').update(`${finding.ruleId}\n${lines.join('\n')}`).digest('hex');
  return { sigHash, minhash: minhash(shingles, size), parts };
}
