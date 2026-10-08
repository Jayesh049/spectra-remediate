/**
 * What a search for a vulnerability asks for (Remediate search, 4 Oct 2026).
 *
 * Deterministic: the same words always mean the same thing, so a result can say why it matched.
 * Identifiers are taken out first (CWE and advisory ids, file:line, paths, rule ids, severities); the
 * words left over are looked up in the vulnerability catalogue and matched against finding titles.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ParsedQuery {
  /** As typed, trimmed. */
  text: string;
  /** "CWE-89", "cwe 89", "CWE89". */
  cweIds: number[];
  /** CVE, GHSA and other advisory ids, upper-cased. */
  advisoryIds: string[];
  /** "server.js:9" or "src/db.ts:12-18". */
  fileLines: Array<{ path: string; line: number; endLine: number }>;
  /** Tokens that look like a file or folder: "server.js", "src/routes/". Lower-cased. */
  paths: string[];
  /** SPECTRA rule ids: "aise.js.sqli.concat", "sql-concat". */
  ruleIds: string[];
  /** Only these severities, when the query names any. */
  severities: Severity[];
  /** What is left, for the catalogue and for title matching. Lower-cased, single spaces. */
  words: string;
  /**
   * The same words with only the testing-checklist filler taken out ("owasp", "testing"), so a
   * phrase such as "configuration and deploy management" can still match a catalogue word exactly.
   */
  phrase: string;
  /** The query names an OWASP testing checklist category, as security audit reports do. */
  checklist: boolean;
  /** The individual words worth matching against a title. */
  terms: string[];
}

export const MAX_QUERY_LENGTH = 200;

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

// Words that say what the person wants, not what they are looking for.
const STOP = new Set([
  'a', 'an', 'and', 'all', 'any', 'at', 'by', 'can', 'do', 'every', 'find', 'fix', 'fixed', 'for', 'from', 'i', 'in', 'is',
  'it', 'issue', 'issues', 'me', 'my', 'need', 'of', 'on', 'or', 'please', 'show', 'that', 'the', 'there', 'this', 'to',
  'vuln', 'vulns', 'vulnerability', 'vulnerabilities', 'vulnerable', 'want', 'where', 'which', 'with',
  // "file" and "line" are deliberately not here: they name real weaknesses ("local file inclusion",
  // "file upload", "file path injection"), and dropping them lost those searches.
]);

// Audit reports file each issue under an OWASP testing checklist category: "OWASP Error Handling
// Testing". These words say where the auditor looked, not what was found.
const CHECKLIST = new Set(['owasp', 'wstg', 'testing', 'checklist']);

// "CWE-89", "cwe 89", "CWE89", and the lists audit trackers write: "CWE: 16, 200", "CWE-16/200".
const CWE = /\bcwes?\s*[:#-]?\s*(\d{1,5}(?:\s*(?:,|\/|&|\band\b)\s*(?:cwe\s*[:#-]?\s*)?\d{1,5})*)\b/gi;
const ADVISORY = /\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|(?:PYSEC|RUSTSEC|GO|OSV|MAL)-\d{4}-\d+)\b/gi;
const FILE_LINE = /([\w@.\/\\-]*\.[A-Za-z0-9]{1,10}):(\d{1,7})(?:-(\d{1,7}))?\b/g;
const SPECTRA_RULE = /\b(aise\.[a-z0-9._-]+[a-z0-9])/gi;

/**
 * `knownRuleIds` are the remediation detector's short ids (such as "sql-concat"); they are only taken
 * as rule ids when typed exactly, so an ordinary hyphenated word is never mistaken for one.
 */
export function parseQuery(input: string, knownRuleIds: ReadonlySet<string> = new Set()): ParsedQuery {
  let rest = input.slice(0, MAX_QUERY_LENGTH).trim();
  const text = rest;
  const take = (re: RegExp, each: (m: RegExpExecArray) => void) => {
    rest = rest.replace(re, (...args) => {
      each(args.slice(0, -2) as unknown as RegExpExecArray);
      return ' ';
    });
  };

  const cweIds: number[] = [];
  take(CWE, (m) => {
    for (const id of m[1].match(/\d{1,5}/g) ?? []) cweIds.push(Number(id));
  });
  const advisoryIds: string[] = [];
  take(ADVISORY, (m) => advisoryIds.push(m[1].toUpperCase()));
  const fileLines: ParsedQuery['fileLines'] = [];
  take(FILE_LINE, (m) => {
    const line = Number(m[2]);
    fileLines.push({ path: m[1].replace(/\\/g, '/').toLowerCase(), line, endLine: m[3] ? Math.max(line, Number(m[3])) : line });
  });
  const ruleIds: string[] = [];
  take(SPECTRA_RULE, (m) => ruleIds.push(m[1].toLowerCase()));

  const paths: string[] = [];
  const severities: Severity[] = [];
  const kept: string[] = [];
  for (const raw of rest.split(/\s+/)) {
    const token = raw.replace(/^[("'`]+|[)"'`,;!?]+$/g, '');
    if (!token) continue;
    const lower = token.toLowerCase();
    if (knownRuleIds.has(lower)) {
      ruleIds.push(lower);
      continue;
    }
    // A path has a slash, or a dot followed by an extension that is not the end of a sentence.
    if (/[\\/]/.test(token) || /^[\w@-]+(\.[\w-]+)*\.[a-z][a-z0-9]{0,9}$/i.test(token) && !/^\d+(\.\d+)+$/.test(token)) {
      if (!/^(e\.g|i\.e|etc)\.?$/i.test(lower) && !isDotted(lower)) {
        paths.push(lower.replace(/\\/g, '/'));
        continue;
      }
    }
    if ((SEVERITIES as string[]).includes(lower)) {
      severities.push(lower as Severity);
      continue;
    }
    kept.push(lower);
  }

  const meaningful = (w: string) => !STOP.has(w) && !CHECKLIST.has(w);
  const terms = [...new Set(kept.map((w) => w.replace(/[^a-z0-9.$+#_-]/g, '')).filter((w) => w.length >= 3 && meaningful(w)))];
  return {
    text,
    cweIds: [...new Set(cweIds)],
    advisoryIds: [...new Set(advisoryIds)],
    fileLines,
    paths: [...new Set(paths)],
    ruleIds: [...new Set(ruleIds)],
    severities: [...new Set(severities)],
    words: kept.filter(meaningful).join(' '),
    phrase: kept.filter((w) => !CHECKLIST.has(w)).join(' '),
    checklist: kept.some((w) => w === 'owasp' || w === 'wstg'),
    terms,
  };
}

/** Words such as "web.config", "math.random" or "asp.net" name a vulnerability or a technology, not a project file. */
const DOTTED_WORDS = new Set([
  'web.config', 'math.random', 'system.random', 'trace.axd', 'random()', 'asp.net', 'node.js', 'vue.js', 'next.js',
  'nuxt.js', 'express.js', 'react.js', 'angular.js', 'ember.js', 'd3.js', 'socket.io', 'ado.net', 'vb.net',
]);

function isDotted(token: string): boolean {
  return DOTTED_WORDS.has(token);
}
