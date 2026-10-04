import { LineIndex } from './lineIndex';
import type { CodeScope, Edit, FixProposal, HelperRequirement, Language } from './types';

export interface ScopedProposal {
  findingId: string;
  scope: CodeScope;
  proposal: FixProposal;
}

export interface ComposeInput {
  language: Language;
  original: string;
  proposals: readonly ScopedProposal[];
}

export type ComposeResult =
  | {
      ok: true;
      fixed: string;
      helperBlock: { startLine: number; endLine: number } | null;
      helpersAdded: HelperRequirement[];
    }
  | { ok: false; reason: string };

interface Op extends Edit {
  findingId: string;
  helper?: true;
}

/**
 * Builds one fixed file from every current proposal that touches it.
 *
 * Edits are validated against their own finding's scope, sorted, checked for
 * overlap, then stitched in a single left-to-right pass: O(n + k log k).
 * Helpers are deduped by id, skipped if the file already declares them, and
 * inserted once after the import block. No existing text is ever rewritten
 * outside a scope.
 */
export function composeFile(input: ComposeInput): ComposeResult {
  const { original, proposals, language } = input;
  const ops: Op[] = [];

  for (const p of proposals) {
    for (const e of p.proposal.edits) {
      if (e.start > e.end || e.start < p.scope.start || e.end > p.scope.end) {
        return { ok: false, reason: `an edit for finding ${p.findingId} falls outside its flagged scope` };
      }
      ops.push({ ...e, findingId: p.findingId });
    }
  }

  const helpers = pendingHelpers(original, proposals);
  const anchor = helpers.length ? helperAnchor(original, language) : -1;
  // Match the file's line endings so a CRLF file never ends up with mixed endings.
  const eol = original.includes('\r\n') ? '\r\n' : '\n';
  const insertion = helpers.length ? renderHelpers(helpers, anchor, original).replace(/\r?\n/g, eol) : '';
  if (insertion) ops.push({ start: anchor, end: anchor, text: insertion, findingId: 'helpers', helper: true });

  ops.sort((a, b) => a.start - b.start || a.end - b.end || (a.helper ? -1 : b.helper ? 1 : 0));
  for (let i = 1; i < ops.length; i++) {
    if (ops[i].start < ops[i - 1].end) {
      return { ok: false, reason: `edits for ${ops[i - 1].findingId} and ${ops[i].findingId} overlap` };
    }
  }

  const chunks: string[] = [];
  let cursor = 0;
  let length = 0;
  let helperOffset = -1;
  for (const op of ops) {
    const kept = original.slice(cursor, op.start);
    chunks.push(kept);
    length += kept.length;
    if (op.helper) helperOffset = length;
    chunks.push(op.text);
    length += op.text.length;
    cursor = op.end;
  }
  chunks.push(original.slice(cursor));
  const fixed = chunks.join('');

  let helperBlock: { startLine: number; endLine: number } | null = null;
  if (helperOffset >= 0) {
    const index = new LineIndex(fixed);
    const lead = insertion.length - insertion.replace(/^[\r\n]+/, '').length;
    const body = insertion.trim();
    helperBlock = {
      startLine: index.lineOf(helperOffset + lead),
      endLine: index.lineOf(helperOffset + lead + Math.max(0, body.length - 1)),
    };
  }

  return { ok: true, fixed, helperBlock, helpersAdded: helpers };
}

function pendingHelpers(original: string, proposals: readonly ScopedProposal[]): HelperRequirement[] {
  const byId = new Map<string, HelperRequirement>();
  for (const p of proposals) {
    for (const h of p.proposal.helpers) {
      if (!byId.has(h.id) && !declares(original, h.name)) byId.set(h.id, h);
    }
  }
  return [...byId.values()];
}

/** Does the file already declare or import `name`? */
export function declares(source: string, name: string): boolean {
  const n = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return (
    new RegExp(`\\b(?:function|class|const|let|var)\\s+${n}\\b`).test(source) ||
    new RegExp(`\\bimport\\b[^;]*\\b${n}\\b[^;]*\\bfrom\\b`).test(source)
  );
}

/**
 * Offset just after the leading directive / import / require / using block.
 * Helpers go here so they never displace existing code.
 */
export function helperAnchor(source: string, language: Language): number {
  const lines = source.split('\n');
  let offset = 0;
  let anchor = 0;
  let inImport = false;

  for (const raw of lines) {
    const next = Math.min(offset + raw.length + 1, source.length);
    const line = raw.trim();

    if (inImport) {
      anchor = next;
      if (/\bfrom\b|;\s*$/.test(line)) inImport = false;
    } else if (line === '' || line.startsWith('//') || line.startsWith('/*') || line.startsWith('*')) {
      // blank and comment lines neither extend nor end the block
    } else if (/^(['"])use (strict|client|server)\1;?$/.test(line)) {
      anchor = next;
    } else if (/^import\b/.test(line)) {
      anchor = next;
      if (!/\bfrom\b|;\s*$/.test(line) && !/^import\s+['"]/.test(line)) inImport = true;
    } else if (/^(?:const|let|var)\s+[\w${}\s,:]+=\s*require\(/.test(line)) {
      anchor = next;
    } else if (language === 'cs' && /^using\s+[\w.]+\s*;$/.test(line)) {
      anchor = next;
    } else {
      break;
    }
    offset = next;
  }
  return anchor;
}

function renderHelpers(helpers: HelperRequirement[], anchor: number, original: string): string {
  const isImport = (h: HelperRequirement) => /^\s*import\b/.test(h.code);
  const imports = helpers.filter(isImport).map((h) => h.code.trim());
  const declarations = helpers.filter((h) => !isImport(h)).map((h) => h.code.trim());

  // Imports join the existing import block directly.
  const importText = imports.length ? `${imports.join('\n')}\n` : '';
  if (!declarations.length) return importText;

  // Declarations get exactly one blank line before and after, without doubling a blank line already there.
  const followedByBlank = /^\r?\n/.test(original.slice(anchor));
  const before = anchor === 0 ? '' : '\n';
  const after = followedByBlank ? '\n' : '\n\n';
  return `${importText}${before}${declarations.join('\n\n')}${after}`;
}
