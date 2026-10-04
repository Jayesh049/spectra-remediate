/**
 * Reference function spans from the TypeScript compiler, for the parser-fidelity benchmark.
 *
 *   node bench/ts_functions.mjs files.json   ->   { "<path>": [[startLine, startAfterDecorators, endLine], ...] }
 *
 * Only functions with a body count, matching what the pipeline builds CFGs for.
 */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const ts = require('typescript');

const KINDS = new Set([
  ts.SyntaxKind.FunctionDeclaration,
  ts.SyntaxKind.FunctionExpression,
  ts.SyntaxKind.ArrowFunction,
  ts.SyntaxKind.MethodDeclaration,
  ts.SyntaxKind.Constructor,
  ts.SyntaxKind.GetAccessor,
  ts.SyntaxKind.SetAccessor,
  ts.SyntaxKind.ClassStaticBlockDeclaration,
]);

const SCRIPT_KINDS = {
  '.ts': ts.ScriptKind.TS,
  '.mts': ts.ScriptKind.TS,
  '.cts': ts.ScriptKind.TS,
  '.tsx': ts.ScriptKind.TSX,
  '.jsx': ts.ScriptKind.JSX,
};

const files = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const out = {};

for (const file of files) {
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch {
    continue;
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const kind = SCRIPT_KINDS[path.extname(file).toLowerCase()] ?? ts.ScriptKind.JS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const line = (pos) => sf.getLineAndCharacterOfPosition(pos).line + 1;
  const found = [];

  const visit = (node) => {
    if (KINDS.has(node.kind) && node.body) {
      const start = node.getStart(sf);
      const decorators = ts.canHaveDecorators?.(node) ? ts.getDecorators(node) : undefined;
      const afterDecorators =
        decorators?.length && typeof ts.skipTrivia === 'function'
          ? ts.skipTrivia(text, decorators[decorators.length - 1].end)
          : start;
      found.push([line(start), line(afterDecorators), line(node.end)]);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  out[file] = found;
}

process.stdout.write(JSON.stringify(out));
