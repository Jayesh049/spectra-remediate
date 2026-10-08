import Prism from 'prismjs';
import 'prismjs/components/prism-jsx';
import 'prismjs/components/prism-typescript';
import 'prismjs/components/prism-tsx';
import 'prismjs/components/prism-csharp';
import 'prismjs/components/prism-cshtml';
import 'prismjs/components/prism-json';
import type { Language } from './remediationApi';

export interface Segment {
  text: string;
  className: string;
}

const GRAMMAR: Record<Language, string | null> = {
  js: 'javascript',
  jsx: 'jsx',
  ts: 'typescript',
  tsx: 'tsx',
  cs: 'csharp',
  html: 'markup',
  cshtml: 'cshtml',
  json: 'json',
  other: null,
};

/**
 * Tokenises a whole file once and splits the tokens into lines, so multi-line
 * comments and template strings highlight correctly. Output is plain data that
 * React renders as spans: no HTML string is ever injected into the page.
 */
export function highlightLines(code: string, language: Language): Segment[][] {
  const text = code.replace(/\r\n?/g, '\n');
  const lines: Segment[][] = [[]];

  const push = (value: string, className: string) => {
    value.split('\n').forEach((part, i) => {
      if (i > 0) lines.push([]);
      if (part) lines[lines.length - 1].push({ text: part, className });
    });
  };

  const name = GRAMMAR[language];
  const grammar = name ? Prism.languages[name] : undefined;
  if (!grammar) {
    push(text, '');
    return lines;
  }

  const walk = (stream: Prism.TokenStream, className: string) => {
    if (typeof stream === 'string') {
      push(stream, className);
      return;
    }
    if (Array.isArray(stream)) {
      for (const item of stream) walk(item, className);
      return;
    }
    const alias = stream.alias ? ` ${([] as string[]).concat(stream.alias).join(' ')}` : '';
    walk(stream.content, `token ${stream.type}${alias}`);
  };

  walk(Prism.tokenize(text, grammar), '');
  return lines;
}

/** Number of lines as a line-based diff counts them (a trailing newline adds none). */
export function countLines(text: string): number {
  if (!text) return 0;
  return text.replace(/\r?\n$/, '').split(/\r?\n/).length;
}
