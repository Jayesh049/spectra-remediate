/**
 * Following data across files and packages (Phase 1b).
 *
 * A handler often reads the request in one file and hands it to a function in another that does the
 * dangerous thing: `vulnerable.GetProducts(ctx, db, r.FormValue("category"))`. Each file on its own
 * looks clean. This index knows every function in the project, so a call can be resolved to the
 * function it reaches and that function asked two questions:
 *
 *   - does parameter i reach what it returns?        (so `x := helper(input)` carries the input)
 *   - does parameter i reach a sink, and which one?  (so the call reports the sink it reaches)
 *
 * Answers are computed only when a call actually passes untrusted data, and remembered, so a large
 * project pays for the functions its data reaches and nothing else. A chain of calls works through
 * the memo: the summary of a function is computed with the summaries of what it calls.
 *
 * A call is resolved only when the answer is clear: the same file first, then a matching package or
 * class name (`vulnerable.GetProducts`, `Benefits.save`), then a name that exists once in the project.
 * An ambiguous name resolves to nothing rather than a guess.
 *
 * This covers Java, Kotlin, C#, Go, PHP and Ruby. JavaScript and Python keep their Phase 1 engine.
 */
import { isPhase1bLanguage, type Phase1bLanguage } from './lexers';
import { EXPRESSION_RECEIVER, parametersOf, splitStatements } from './structure';
import type { Statement } from './taint';
import { languageOfPath, type ScanLanguage, type Token } from './tokenize';

export interface FunctionRef {
  id: string;
  path: string;
  language: ScanLanguage;
  name: string;
  /** Go package, or the class or module the function belongs to. */
  owner: string | null;
  params: string[];
  /** The scope the body runs in, and the statements of the body. */
  scope: number;
  header: Statement;
  body: Statement[];
  /** Every statement of the file, for the file's own summaries. */
  fileStatements: Statement[];
  /** A function literal: reached through the field or variable that holds it, not by name. */
  anonymous?: boolean;
}

/** Keywords that look like a call but are not one. */
const NOT_CALLS = new Set(['if', 'for', 'foreach', 'while', 'switch', 'catch', 'return', 'using', 'lock', 'when', 'synchronized', 'elseif', 'unless', 'until', 'fun', 'func', 'function', 'def', 'new', 'sizeof', 'typeof']);

/**
 * A function stored in a struct field, Go's usual way to register a handler:
 * `Sink{Handler: execHandler}`, `s.Handler = common.GenericHandler(s)`. `call` means the field holds
 * what that call returns, which is a closure inside the called function.
 */
interface FieldBinding {
  path: string;
  name: string;
  qualifier: string | null;
  call: { arity: number } | null;
}

/** What a call can reach: the functions, and whether that list is known to be the whole of it. */
export interface CallTargets {
  functions: FunctionRef[];
  complete: boolean;
}

export class ProjectIndex {
  private readonly byName = new Map<string, FunctionRef[]>();
  private readonly byId = new Map<string, FunctionRef>();
  private readonly fields = new Map<string, FieldBinding[]>();
  private readonly sources: Record<string, string>;
  private readonly imports = new Map<string, Set<string>>();

  constructor(files: Record<string, string>) {
    this.sources = files;
    for (const [path, source] of Object.entries(files)) {
      const language = languageOfPath(path);
      if (!language || !isPhase1bLanguage(language)) continue;
      for (const fn of functionsIn(path, source, language)) {
        this.byId.set(fn.id, fn);
        if (fn.anonymous) continue; // reached only through what holds it, never by name
        const list = this.byName.get(fn.name) ?? [];
        list.push(fn);
        this.byName.set(fn.name, list);
      }
      if (language === 'go') {
        for (const [field, binding] of fieldBindings(path, source)) {
          const list = this.fields.get(field) ?? [];
          list.push(binding);
          this.fields.set(field, list);
        }
      }
    }
  }

  /**
   * Every function a call can reach. A name resolves as `resolve` says. A Go call on a value through
   * a field that holds a function (`s.Handler(mode, in, w)`) reaches every function any struct in the
   * project stores in a field of that name: the field-based call graph, which trades a little
   * precision for following the registration pattern at all.
   */
  targets(name: string, qualifier: string | null, arity: number, fromPath: string, language: ScanLanguage): CallTargets {
    const direct = this.resolve(name, qualifier, arity, fromPath, language);
    // `headers.nextElement()` can be the JDK's method as easily as the one project method of that
    // name. A match made by name alone may follow data into the function, but its answer is not the
    // whole story, so "returns nothing tainted" from it never clears a value.
    if (direct) return { functions: [direct], complete: !this.byNameAlone(direct, qualifier, fromPath) };
    const bindings = language === 'go' && qualifier && !this.goImports(fromPath).has(qualifier) ? this.fields.get(name) : undefined;
    if (!bindings) return { functions: [], complete: false };

    const functions = new Map<string, FunctionRef>();
    let complete = true;
    for (const binding of bindings) {
      const reached = this.boundFunctions(binding, arity);
      if (!reached.length) complete = false;
      for (const fn of reached) functions.set(fn.id, fn);
    }
    return { functions: [...functions.values()], complete };
  }

  /** A call on a value (`headers.x()`, `$repo->x()`) that matched only because the name is unique. */
  private byNameAlone(fn: FunctionRef, qualifier: string | null, fromPath: string): boolean {
    if (qualifier === null || /^(?:this|self|\$this|static|parent|super)$/.test(qualifier)) return false;
    if (fn.owner === qualifier || fn.owner?.endsWith(`::${qualifier}`) || fn.owner?.endsWith(`.${qualifier}`)) return false;
    return !(fn.language === 'go' && this.goImports(fromPath).has(qualifier));
  }

  /** The functions a field binding stores: the named one, or the closures the called one returns. */
  private boundFunctions(binding: FieldBinding, arity: number): FunctionRef[] {
    if (!binding.call) {
      const fn = this.resolve(binding.name, binding.qualifier, arity, binding.path, 'go');
      return fn ? [fn] : [];
    }
    const maker = this.resolve(binding.name, binding.qualifier, binding.call.arity, binding.path, 'go');
    if (!maker) return [];
    return maker.body
      .filter((s) => s.home === maker.scope && s.opens !== undefined && s.opensKind === 'function' && /^return\b/.test(s.text))
      .map((s) => this.byId.get(`${maker.path}#${s.opens}`))
      .filter((fn): fn is FunctionRef => !!fn && arity <= fn.params.length && arity >= requiredParams(fn));
  }

  get size(): number {
    let total = 0;
    for (const list of this.byName.values()) total += list.length;
    return total;
  }

  source(path: string): string {
    return this.sources[path] ?? '';
  }

  /**
   * The function a call reaches, or null. `qualifier` is what the call was made on: a package, a class,
   * a variable, `this`. Only functions in the same language are considered.
   */
  resolve(name: string, qualifier: string | null, arity: number, fromPath: string, language: ScanLanguage): FunctionRef | null {
    const candidates = (this.byName.get(name) ?? []).filter(
      (fn) => sameFamily(fn.language, language) && arity <= fn.params.length && arity >= requiredParams(fn)
    );
    if (!candidates.length) return null;
    const pick = (list: FunctionRef[]) => (list.length === 1 ? list[0] : null);
    const bare = qualifier === null || /^(?:this|self|\$this|static|parent|super)$/.test(qualifier);
    if (bare) {
      const local = candidates.filter((fn) => fn.path === fromPath);
      if (local.length) return pick(local);
    }
    if (qualifier) {
      const owned = candidates.filter((fn) => fn.owner === qualifier || fn.owner?.endsWith(`::${qualifier}`) || fn.owner?.endsWith(`.${qualifier}`));
      if (owned.length) return pick(owned);
      // `os.Open`, `File.ReadAllText`, `Foo::bar`: a package or class we do not own, so not our `Open`.
      if (!bare && this.namesOwner(qualifier, fromPath, language)) return null;
    }
    return pick(candidates);
  }

  /**
   * Does the qualifier name a package or a class, rather than a value? Then the call belongs to that
   * owner and no other. A value (`s.db`, `$repo`, `service`) could hold anything, so a unique name
   * elsewhere in the project is still a fair answer for it.
   */
  private namesOwner(qualifier: string, fromPath: string, language: ScanLanguage): boolean {
    if (qualifier === EXPRESSION_RECEIVER) return false; // a value, just not a named one
    if (language === 'go') return this.goImports(fromPath).has(qualifier);
    if (language === 'php') return !qualifier.startsWith('$');
    return /^[A-Z]/.test(qualifier);
  }

  /** The names a Go file's imports are used by: the alias, or the last element of the path. */
  private goImports(path: string): Set<string> {
    let names = this.imports.get(path);
    if (names) return names;
    names = new Set();
    const source = this.source(path);
    const blocks = [...source.matchAll(/^\s*import\s*\(([\s\S]*?)\)/gm)].map((m) => m[1]);
    const singles = [...source.matchAll(/^\s*import\s+((?:[A-Za-z_]\w*\s+)?"[^"]+")/gm)].map((m) => m[1]);
    for (const line of [...blocks.flatMap((b) => b.split('\n')), ...singles]) {
      const spec = /^\s*([A-Za-z_]\w*|\.)?\s*"([^"]+)"/.exec(line);
      if (!spec) continue;
      const parts = spec[2].split('/');
      // `gopkg.in/yaml.v2` is used as `yaml`, `github.com/x/y/v3` as `y`.
      let last = parts.pop()!;
      if (/^v\d+$/.test(last) && parts.length) last = parts.pop()!;
      names.add(spec[1] && spec[1] !== '.' && spec[1] !== '_' ? spec[1] : last.replace(/\.v\d+$/, '').replace(/^go-/, ''));
    }
    this.imports.set(path, names);
    return names;
  }
}

function sameFamily(a: ScanLanguage, b: ScanLanguage): boolean {
  const jvm = (l: ScanLanguage) => l === 'java' || l === 'kotlin';
  return a === b || (jvm(a) && jvm(b));
}

/** Parameters without a default value: a call must pass at least these. */
function requiredParams(fn: FunctionRef): number {
  const text = fn.header.text;
  const defaults = (text.match(/=(?![=>])/g) ?? []).length;
  return Math.max(0, fn.params.length - defaults);
}

/** Every named function in a file, with its owner, parameters and body. */
function functionsIn(path: string, source: string, language: Phase1bLanguage): FunctionRef[] {
  const { statements } = splitStatements(source, language);
  const typeNames = new Map<number, string>();
  for (const s of statements) {
    if (s.opens !== undefined && s.opensKind === 'type' && s.opensName) typeNames.set(s.opens, s.opensName);
  }
  const goPackage = language === 'go' ? /^\s*package\s+([A-Za-z_]\w*)/m.exec(source)?.[1] ?? null : null;

  const functionNames = new Map<number, string>();
  const out: FunctionRef[] = [];
  statements.forEach((header) => {
    if (header.opens === undefined || header.opensKind !== 'function') return;
    const scope = header.opens;
    const anonymous = !header.opensName || header.opensName.startsWith('<');
    // Go methods are named `Receiver.method`; the method name is what a call uses. A function literal
    // is named for where it sits, for the trace: `closure in GenericHandler`.
    const name = anonymous
      ? `closure in ${functionNames.get(header.home ?? -1) ?? 'an anonymous function'}`
      : header.opensName!.includes('.') ? header.opensName!.split('.').pop()! : header.opensName!;
    functionNames.set(scope, name);
    const owner = goPackage ?? [header.scope, ...(header.enclosing ?? [])].map((id) => typeNames.get(id)).find(Boolean) ?? null;
    out.push({
      id: `${path}#${scope}`,
      path,
      language,
      name,
      owner,
      params: parametersOf(header.tokens ?? [], language).map((p) => p.name),
      scope,
      header,
      body: statements.filter((s) => s !== header && [s.scope, ...(s.enclosing ?? [])].includes(scope)),
      fileStatements: statements,
      ...(anonymous ? { anonymous } : {}),
    });
  });
  return out;
}

/**
 * Go struct fields that are given a function: `Handler: execHandler` in a composite literal,
 * `s.Handler = fn` or `s.Handler, err = common.GenericHandler(s)` as an assignment. A function literal
 * written in place is not recorded: its own body is analysed where it stands.
 */
function fieldBindings(path: string, source: string): Array<[string, FieldBinding]> {
  const out: Array<[string, FieldBinding]> = [];
  for (const statement of splitStatements(source, 'go').statements) {
    const tokens = statement.tokens ?? [];
    const punct = (k: number, v: string) => tokens[k]?.type === 'punct' && tokens[k].value === v;
    // `:=`, `==` and friends are two tokens in Go's lexer; a lone `:` or `=` is what binds a field.
    const lone = (k: number, v: string) =>
      punct(k, v) && !(punct(k + 1, '=') && tokens[k + 1].start === tokens[k].end) && !(tokens[k - 1]?.type === 'punct' && tokens[k - 1].end === tokens[k].start && ['=', '!', '<', '>', ':'].includes(tokens[k - 1].value));

    for (let k = 0; k < tokens.length; k++) {
      if (tokens[k].type !== 'identifier') continue;
      let value = -1;
      if (lone(k + 1, ':') && (punct(k - 1, '{') || punct(k - 1, ','))) value = k + 2;
      else if (punct(k - 1, '.')) {
        // s.Handler = v, or s.Handler, err = v
        let n = k + 1;
        while (punct(n, ',') && tokens[n + 1]?.type === 'identifier') n += 2;
        if (lone(n, '=')) value = n + 1;
      }
      if (value < 0) continue;
      const binding = boundValue(tokens, value);
      if (binding) out.push([tokens[k].value, { path, ...binding }]);
    }
  }
  return out;
}

/** The value given to a field: a function name, or a call whose result is stored. Null for anything else. */
function boundValue(tokens: readonly Token[], from: number): Omit<FieldBinding, 'path'> | null {
  // The value runs to the `,` or closing bracket at its own depth.
  let depth = 0;
  let end = from;
  for (; end < tokens.length; end++) {
    const t = tokens[end];
    if (t.type !== 'punct') continue;
    if (['(', '[', '{'].includes(t.value)) depth += 1;
    else if ([')', ']', '}'].includes(t.value)) {
      if (depth === 0) break;
      depth -= 1;
    } else if ((t.value === ',' || t.value === ';') && depth === 0) break;
  }
  const value = tokens.slice(from, end);
  if (!value.length || (value[0].type === 'keyword' && value[0].value === 'func')) return null;
  const qualifierOf = (k: number) => (value[k - 1]?.value === '.' && value[k - 2]?.type === 'identifier' ? value[k - 2].value : null);

  const last = value.length - 1;
  if (value[last].type === 'identifier') {
    // `execHandler`, `pkg.Handler`, `sqliteInj{}.execHandler`: a path of names, nothing computed.
    if (!value.every((t) => t.type === 'identifier' || (t.type === 'punct' && ['.', '{', '}', '&', '*'].includes(t.value)))) return null;
    return { name: value[last].value, qualifier: qualifierOf(last), call: null };
  }
  if (value[last].type === 'punct' && value[last].value === ')') {
    // `common.GenericHandler(s)`: the field holds what the call returns.
    let open = last;
    let d = 0;
    for (; open >= 0; open--) {
      if (value[open].value === ')') d += 1;
      else if (value[open].value === '(' && --d === 0) break;
    }
    const callee = open - 1;
    if (open < 1 || value[callee].type !== 'identifier') return null;
    const inside = value.slice(open + 1, last);
    let arity = inside.length ? 1 : 0;
    let nested = 0;
    for (const t of inside) {
      if (t.type !== 'punct') continue;
      if (['(', '[', '{'].includes(t.value)) nested += 1;
      else if ([')', ']', '}'].includes(t.value)) nested -= 1;
      else if (t.value === ',' && nested === 0) arity += 1;
    }
    return { name: value[callee].value, qualifier: qualifierOf(callee), call: { arity } };
  }
  return null;
}

/** Calls in a statement: name, what it was called on, and the argument texts. */
export function callsIn(statement: Statement): Array<{ name: string; qualifier: string | null; args: string[] }> {
  const tokens = statement.tokens ?? [];
  const calls: Array<{ name: string; qualifier: string | null; args: string[] }> = [];
  const isPunct = (k: number, v: string) => tokens[k]?.type === 'punct' && tokens[k].value === v;
  const member = (k: number) => tokens[k]?.type === 'punct' && ['.', '->', '?->', '::', '?.', '&.'].includes(tokens[k].value);
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'identifier' || !isPunct(k + 1, '(') || NOT_CALLS.has(t.value)) continue;
    if (tokens[k - 1]?.type === 'keyword' && tokens[k - 1].value === 'new') continue; // a constructor
    if (isPunct(k - 1, '@')) continue; // an annotation: @GetMapping("/x")
    // The arguments, split at top-level commas.
    let depth = 0;
    let start = k + 2;
    const args: string[] = [];
    let end = -1;
    for (let n = k + 1; n < tokens.length; n++) {
      const v = tokens[n];
      if (v.type !== 'punct') continue;
      if (['(', '[', '{'].includes(v.value)) depth += 1;
      else if ([')', ']', '}'].includes(v.value)) {
        depth -= 1;
        if (depth === 0) {
          if (n > start) args.push(statement.text.slice(tokens[start].start - statement.start, tokens[n - 1].end - statement.start));
          end = n;
          break;
        }
      } else if (v.value === ',' && depth === 1) {
        args.push(statement.text.slice(tokens[start].start - statement.start, tokens[n - 1].end - statement.start));
        start = n + 1;
      }
    }
    if (end < 0) continue;
    const qualifier = !member(k - 1) ? null : tokens[k - 2]?.type === 'identifier' || tokens[k - 2]?.type === 'keyword' ? tokens[k - 2].value : EXPRESSION_RECEIVER;
    calls.push({ name: t.value, qualifier, args });
  }
  return calls;
}
