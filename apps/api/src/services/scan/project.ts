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
 * This covers Java, Kotlin, C#, Go, PHP and Ruby. JavaScript/TypeScript and Python get a minimal
 * cross-file path (Phase 2 MVP): `this.method = (a) => {}` / `function Name` / `def name(...)` are
 * indexed, and a call that passes untrusted data re-analyses the callee with that parameter seeded.
 * Seeded JS params are treated as scalars (so operator-injection rules stay quiet); string-built
 * sinks such as `$where` still fire. Python seeds the same way for shell/SQL sinks across `def`s.
 *
 * Phase 2 MVPs landed: return-taint, class methods, object-shape seed, require/import graphs,
 * JS/Python re-exports (multi-hop), dynamic/computed require, `await import()`, Python
 * `from .mod` / `from ..mod`. Further depth only when a corpus FN needs it.
 */
import { isPhase1bLanguage, type Phase1bLanguage } from './lexers';
import { EXPRESSION_RECEIVER, parametersOf, splitStatements } from './structure';
import type { Statement } from './taint';
import { isPython, languageOfPath, meaningfulTokens, tokenize, type ScanLanguage, type Token } from './tokenize';

/** Hint that a JS/TS file touches process APIs (for `const x = cp.execSync` aliases). */
const PROCESS_LIBRARY_HINT = /\bchild_process\b|['"]shelljs['"]|['"]execa['"]|['"]cross-spawn['"]/;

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

/** Qualifier prefix for `require("./x")(args)` — resolves to that module's default export. */
const REQUIRE_DEFAULT_QUAL = '__require__';
const FACTORY_RESULT_QUAL = '__ret';
/** Indexed name for `new Proxy(_, { get() { return (cmd) => … } })` universal getters. */
const PROXY_GET_CALLABLE = '__proxy_get__';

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
  /** fromPath → local binding name → required module path (posix). Phase 2 require-graph MVP. */
  private readonly scriptRequires = new Map<string, Map<string, string>>();
  /**
   * fromPath → local import name → original export name
   * (`const { run: job } = require` / `import { run as job }` → job→run).
   */
  private readonly scriptImportAliases = new Map<string, Map<string, string>>();
  /** Path → exported local name → module that actually defines it (`export { x } from './y'`). */
  private readonly scriptReexports = new Map<string, Map<string, string>>();
  /** Path → exported-as name → original name (`export { run as job } from './y'` → job→run). */
  private readonly scriptReexportAliases = new Map<string, Map<string, string>>();
  /** Path → local function name of the ESM/CJS default export (`export default function run`). */
  private readonly scriptDefaults = new Map<string, string>();
  /** fromPath → local var → class name (`r = Runner()` → r→Runner) for Python `__call__`. */
  private readonly pythonInstances = new Map<string, Map<string, string>>();
  /**
   * fromPath → local var → module path (`const api = make()` where make requires `./danger`
   * → api→danger) for factory return shapes `require(x)().run` / `make(); api.run`.
   */
  private readonly scriptFactoryInstances = new Map<string, Map<string, string>>();
  /** Defining module path → factory name → returned callable name (`make` → `run`). */
  private readonly factoryReturns = new Map<string, Map<string, string>>();
  /** fromPath → const/let/var name → string literal (`const k = "run"` → k→run). */
  private readonly scriptConstStrings = new Map<string, Map<string, string>>();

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
   * Index JavaScript/TypeScript functions from an already-split file. Kept separate from the
   * constructor so the Phase 1 statement splitter (in taint.ts) can supply scopes without a cycle.
   */
  registerScriptFunctions(path: string, source: string, language: ScanLanguage, statements: readonly Statement[]): void {
    if (!isScriptLanguage(language)) return;
    this.sources[path] = source;
    const requires = scriptRequiresIn(path, source);
    this.scriptRequires.set(path, requires.binds);
    if (requires.aliases.size) this.scriptImportAliases.set(path, requires.aliases);
    const reexports = scriptReexportsIn(path, source);
    this.scriptReexports.set(path, reexports.targets);
    if (reexports.aliases.size) this.scriptReexportAliases.set(path, reexports.aliases);
    const defaultName = scriptDefaultExportName(source);
    if (defaultName) this.scriptDefaults.set(path, defaultName);
    for (const fn of scriptFunctionsIn(path, language, statements, source)) {
      this.byId.set(fn.id, fn);
      if (fn.anonymous) continue;
      const list = this.byName.get(fn.name) ?? [];
      list.push(fn);
      this.byName.set(fn.name, list);
    }
    // `const run = promisify(exec)` / `promisify(child_process.exec)` — synthetic sink wrapper.
    let promisifySynth = -20_000;
    const indexSynth = (name: string, target: string, headerText: string, start: number, end: number) => {
      if ((this.byName.get(name) ?? []).some((fn) => fn.path === path)) return;
      const scope = promisifySynth--;
      const isSpawn = /(?:^|\.)spawn/.test(target) && !/\.sync$/.test(target);
      const isExecFile = /execFile/.test(target);
      const isCrossSpawnSync = /spawn\.sync$/.test(target);
      // spawn* needs shell:true; execFile*/cross-spawn.sync sink via -c — keep literals for catalog `require`.
      const bodyText = isSpawn
        ? `${target}(cmd, {shell: true});`
        : isExecFile
          ? `${target}("/bin/sh", ["-c", args]);`
          : isCrossSpawnSync
            ? `${target}("sh", ["-c", args]);`
            : `${target}(cmd);`;
      const header: Statement = {
        text: headerText,
        start,
        end,
        line: 1,
        scope: 0,
      };
      const body: Statement = {
        text: bodyText,
        start: header.start,
        end: header.start + bodyText.length,
        line: header.line,
        scope,
      };
      const fn: FunctionRef = {
        id: `${path}#${scope}`,
        path,
        language,
        name,
        owner: null,
        params: isSpawn
          ? ['cmd', 'options']
          : isExecFile || isCrossSpawnSync
            ? ['file', 'args']
            : ['cmd'],
        scope,
        header,
        body: [body],
        fileStatements: statements as Statement[],
      };
      this.byId.set(fn.id, fn);
      const list = this.byName.get(name) ?? [];
      list.push(fn);
      this.byName.set(name, list);
    };
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:util\s*\.\s*)?promisify\s*\(\s*(?:child_process\s*\.\s*)?(exec(?:Sync)?|execFile(?:Sync)?)\s*\)/g,
    )) {
      indexSynth(m[1], m[2], `${m[1]} = promisify(${m[2]})`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const { execSync: x } = require("child_process")` / `import { execSync as x } from "…"`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*(exec(?:Sync)?|execFile(?:Sync)?|spawn(?:Sync)?)\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)/g,
    )) {
      indexSynth(m[2], m[1], `${m[2]} = ${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\bimport\s*\{\s*(exec(?:Sync)?|execFile(?:Sync)?|spawn(?:Sync)?)\s+as\s+([A-Za-z_$][\w$]*)\s*\}\s*from\s*['"](?:node:)?child_process['"]/g,
    )) {
      indexSynth(m[2], m[1], `${m[2]} = ${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const x = require("child_process").execSync` / `const x = cp.execSync`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*(exec(?:Sync)?|execFile(?:Sync)?|spawn(?:Sync)?)\b/g,
    )) {
      indexSynth(m[1], m[2], `${m[1]} = ${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\s*\.\s*(exec(?:Sync)?|execFile(?:Sync)?|spawn(?:Sync)?)\b/g,
    )) {
      if (!PROCESS_LIBRARY_HINT.test(source)) continue;
      indexSynth(m[1], m[2], `${m[1]} = ${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const { spawn: x } = Bun` / `const x = Bun.spawn` — body keeps `Bun.spawn` for the catalog rule.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*(spawn(?:Sync)?)\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*Bun\b/g,
    )) {
      indexSynth(m[2], `Bun.${m[1]}`, `${m[2]} = Bun.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*Bun\s*\.\s*(spawn(?:Sync)?)\b/g,
    )) {
      indexSynth(m[1], `Bun.${m[2]}`, `${m[1]} = Bun.${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const { exec: run } = require("shelljs")` / `const { command: run } = require("execa")`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*(exec)\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*require\s*\(\s*['"]shelljs['"]\s*\)/g,
    )) {
      indexSynth(m[2], m[1], `${m[2]} = shelljs.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*(command(?:Sync)?)\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*require\s*\(\s*['"]execa['"]\s*\)/g,
    )) {
      indexSynth(m[2], `execa.${m[1]}`, `${m[2]} = execa.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\bimport\s*\{\s*(command(?:Sync)?)\s+as\s+([A-Za-z_$][\w$]*)\s*\}\s*from\s*['"]execa['"]/g,
    )) {
      indexSynth(m[2], `execa.${m[1]}`, `${m[2]} = execa.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const { readFileSync: read } = require("fs")` / `const read = fs.readFileSync`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*((?:readFile|readFileSync|createReadStream|unlink|unlinkSync|writeFile|writeFileSync))\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*require\s*\(\s*['"](?:node:)?fs(?:\/promises)?['"]\s*\)/g,
    )) {
      indexSynth(m[2], `fs.${m[1]}`, `${m[2]} = fs.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:require\s*\(\s*['"](?:node:)?fs(?:\/promises)?['"]\s*\)|[A-Za-z_$][\w$]*)\s*\.\s*((?:readFile|readFileSync|createReadStream|unlink|unlinkSync|writeFile|writeFileSync))\b/g,
    )) {
      if (!/\bfs\b/.test(source) && !/['"](?:node:)?fs/.test(source)) continue;
      indexSynth(m[1], `fs.${m[2]}`, `${m[1]} = fs.${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const q = c.query.bind(c)` / `const q = db.execute.bind(db)` — SQL sink aliases.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*\.\s*(query|execute|raw)\s*\.\s*bind\s*\(/g,
    )) {
      indexSynth(m[1], m[2] === 'raw' ? 'knex.raw' : m[2], `${m[1]} = ${m[2]}.bind`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // SSRF / redirect aliases: `const get = fetch` / `axios.get.bind` / `http.get.bind` / `res.redirect.bind`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*fetch\b/g,
    )) {
      indexSynth(m[1], 'fetch', `${m[1]} = fetch`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:axios|https?|needle)\s*\.\s*(get|post|put|patch|delete|request|head)\s*\.\s*bind\s*\(/g,
    )) {
      const lib = /axios|https?|needle/.exec(m[0])?.[0] ?? 'axios';
      indexSynth(m[1], `${lib}.${m[2]}`, `${m[1]} = ${lib}.${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:axios|https?|needle)\s*\.\s*(get|post|put|patch|delete|request|head)\b(?!\s*\.\s*bind)/g,
    )) {
      const lib = /axios|https?|needle/.exec(m[0])?.[0] ?? 'axios';
      indexSynth(m[1], `${lib}.${m[2]}`, `${m[1]} = ${lib}.${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const { get } = require("axios")` / `import { get as g } from "axios"`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*(get|post|put|patch|delete|request|head)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*\}\s*=\s*require\s*\(\s*['"]axios['"]\s*\)/g,
    )) {
      const local = m[2] ?? m[1];
      indexSynth(local, `axios.${m[1]}`, `${local} = axios.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\bimport\s*\{\s*(get|post|put|patch|delete|request|head)\s*(?:as\s+([A-Za-z_$][\w$]*))?\s*\}\s*from\s*['"]axios['"]/g,
    )) {
      const local = m[2] ?? m[1];
      indexSynth(local, `axios.${m[1]}`, `${local} = axios.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const w = document.write.bind(document)` / `el.insertAdjacentHTML.bind(el, …)`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:document\s*\.\s*)?write\s*\.\s*bind\s*\(/g,
    )) {
      indexSynth(m[1], 'document.write', `${m[1]} = document.write`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `$("#x").html.bind(...)` — keep `.html(` in the synth body for the jQuery rule.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;]*\.\s*html\s*\.\s*bind\s*\(/g,
    )) {
      const name = m[1];
      if ((this.byName.get(name) ?? []).some((fn) => fn.path === path)) continue;
      const scope = promisifySynth--;
      const bodyText = `$("#x").html(cmd);`;
      const header: Statement = {
        text: `${name} = html.bind`,
        start: m.index ?? 0,
        end: (m.index ?? 0) + m[0].length,
        line: 1,
        scope: 0,
      };
      const body: Statement = {
        text: bodyText,
        start: header.start,
        end: header.start + bodyText.length,
        line: header.line,
        scope,
      };
      const fn: FunctionRef = {
        id: `${path}#${scope}`,
        path,
        language,
        name,
        owner: null,
        params: ['cmd'],
        scope,
        header,
        body: [body],
        fileStatements: statements as Statement[],
      };
      this.byId.set(fn.id, fn);
      const list = this.byName.get(name) ?? [];
      list.push(fn);
      this.byName.set(name, list);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*\.\s*insertAdjacentHTML\s*\.\s*bind\s*\(/g,
    )) {
      const name = m[1];
      if ((this.byName.get(name) ?? []).some((fn) => fn.path === path)) continue;
      const scope = promisifySynth--;
      // Position is usually partial-applied; keep a literal so focus:1 is the HTML arg.
      const bodyText = `el.insertAdjacentHTML("beforeend", cmd);`;
      const header: Statement = {
        text: `${name} = insertAdjacentHTML.bind`,
        start: m.index ?? 0,
        end: (m.index ?? 0) + m[0].length,
        line: 1,
        scope: 0,
      };
      const body: Statement = {
        text: bodyText,
        start: header.start,
        end: header.start + bodyText.length,
        line: header.line,
        scope,
      };
      const fn: FunctionRef = {
        id: `${path}#${scope}`,
        path,
        language,
        name,
        owner: null,
        params: ['cmd'],
        scope,
        header,
        body: [body],
        fileStatements: statements as Statement[],
      };
      this.byId.set(fn.id, fn);
      const list = this.byName.get(name) ?? [];
      list.push(fn);
      this.byName.set(name, list);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:res|response|reply|ctx)\s*\.\s*redirect\s*\.\s*bind\s*\(/g,
    )) {
      indexSynth(m[1], 'res.redirect', `${m[1]} = res.redirect`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const go = location.assign.bind(location)` / `location.replace.bind`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:window\s*\.\s*|document\s*\.\s*)?location\s*\.\s*(assign|replace)\s*\.\s*bind\s*\(/g,
    )) {
      indexSynth(m[1], `location.${m[2]}`, `${m[1]} = location.${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const run = execSync.call.bind(execSync, null)`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:(?:child_process|[A-Za-z_$][\w$]*)\s*\.\s*)?(exec(?:Sync)?|execFile(?:Sync)?)\s*\.\s*call\s*\.\s*bind\s*\(/g,
    )) {
      if (!PROCESS_LIBRARY_HINT.test(source)) continue;
      indexSynth(m[1], m[2], `${m[1]} = ${m[2]}.call.bind`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const run = execSync.bind(null)` / `const run = execFileSync.bind(null, "/bin/sh")`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:(?:child_process|[A-Za-z_$][\w$]*)\s*\.\s*)?(exec(?:Sync)?|execFile(?:Sync)?|spawn(?:Sync)?)\s*\.\s*bind\s*\(/g,
    )) {
      if (!PROCESS_LIBRARY_HINT.test(source)) continue;
      const name = m[1];
      const target = m[2];
      const after = source.slice((m.index ?? 0) + m[0].length);
      // Partial-applied shell: `.bind(null, "/bin/sh")` then `run(["-c", cmd])`.
      if (/execFile/.test(target) && /^\s*(?:null|undefined)\s*,\s*['"][^'"]+['"]\s*\)/.test(after)) {
        if ((this.byName.get(name) ?? []).some((fn) => fn.path === path)) continue;
        const scope = promisifySynth--;
        const bodyText = `${target}("/bin/sh", ["-c", args]);`;
        const header: Statement = {
          text: `${name} = ${target}.bind`,
          start: m.index ?? 0,
          end: (m.index ?? 0) + m[0].length,
          line: 1,
          scope: 0,
        };
        const body: Statement = {
          text: bodyText,
          start: header.start,
          end: header.start + bodyText.length,
          line: header.line,
          scope,
        };
        const fn: FunctionRef = {
          id: `${path}#${scope}`,
          path,
          language,
          name,
          owner: null,
          params: ['args'],
          scope,
          header,
          body: [body],
          fileStatements: statements as Statement[],
        };
        this.byId.set(fn.id, fn);
        const list = this.byName.get(name) ?? [];
        list.push(fn);
        this.byName.set(name, list);
        continue;
      }
      indexSynth(name, target, `${name} = ${target}.bind`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const run = require("cross-spawn").sync` / `const { sync: run } = require("cross-spawn")`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*sync\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*require\s*\(\s*['"]cross-spawn['"]\s*\)/g,
    )) {
      indexSynth(m[1], 'spawn.sync', `${m[1]} = spawn.sync`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:require\s*\(\s*['"]cross-spawn['"]\s*\)|[A-Za-z_$][\w$]*)\s*\.\s*sync\b/g,
    )) {
      if (!/cross-spawn/.test(source)) continue;
      indexSynth(m[1], 'spawn.sync', `${m[1]} = spawn.sync`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    // `const { runInNewContext: run } = require("vm")` / `module.exports = { run: vm.runInNewContext }`.
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s*\{\s*(runInNewContext|compileFunction)\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*require\s*\(\s*['"](?:node:)?vm['"]\s*\)/g,
    )) {
      indexSynth(m[2], `vm.${m[1]}`, `${m[2]} = vm.${m[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:require\s*\(\s*['"](?:node:)?vm['"]\s*\)|[A-Za-z_$][\w$]*)\s*\.\s*(runInNewContext|compileFunction)\b/g,
    )) {
      if (!/\bvm\b/.test(source)) continue;
      indexSynth(m[1], `vm.${m[2]}`, `${m[1]} = vm.${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    for (const m of source.matchAll(
      /[{,]\s*([A-Za-z_$][\w$]*)\s*:\s*(?:[A-Za-z_$][\w$]*\s*\.\s*)?(runInNewContext|compileFunction)\b/g,
    )) {
      if (!/\bvm\b/.test(source) && !/['"](?:node:)?vm['"]/.test(source)) continue;
      indexSynth(m[1], `vm.${m[2]}`, `${m[1]} = vm.${m[2]}`, m.index ?? 0, (m.index ?? 0) + m[0].length);
    }
    const factories = scriptFactoryInstancesIn(source, this.scriptRequires.get(path) ?? new Map());
    if (factories.size) this.scriptFactoryInstances.set(path, factories);
    const returned = factoryReturnedCallables(source);
    if (returned.size) this.factoryReturns.set(path, returned);
    const consts = scriptConstStringBinds(source);
    if (consts.size) this.scriptConstStrings.set(path, consts);
  }

  /**
   * Index Python `def name(...):` functions from an already-split file (Phase 2 MVP). Same cycle
   * reason as `registerScriptFunctions`: scopes come from the Phase 1 splitter in taint.ts.
   */
  registerPythonFunctions(path: string, source: string, language: ScanLanguage, statements: readonly Statement[]): void {
    if (!isPython(language)) return;
    this.sources[path] = source;
    this.scriptRequires.set(path, pythonImportsIn(path, source, this.sources));
    this.scriptReexports.set(path, pythonReexportsIn(path, source, this.sources));
    const instances = pythonInstancesIn(source);
    if (instances.size) this.pythonInstances.set(path, instances);
    this.applyPythonGetattrBinds(path, source);
    const returned = factoryReturnedCallables(source);
    if (returned.size) this.factoryReturns.set(path, returned);
    const consts = scriptConstStringBinds(source);
    if (consts.size) this.scriptConstStrings.set(path, consts);
    for (const fn of pythonFunctionsIn(path, language, statements)) {
      this.byId.set(fn.id, fn);
      const list = this.byName.get(fn.name) ?? [];
      list.push(fn);
      this.byName.set(fn.name, list);
    }
    // `run = partial(os.system)` / `run = partialmethod(os.system)` — synthetic wrapper body.
    let partialSynth = -10_000;
    const indexPySynth = (
      name: string,
      target: string,
      headerText: string,
      start: number,
      end: number,
      owner: string | null,
    ) => {
      if ((this.byName.get(name) ?? []).some((fn) => fn.path === path)) return;
      const scope = partialSynth--;
      // subprocess.* sinks usually need shell=True; compile takes (source, filename, mode).
      const needsShell = /^subprocess\./.test(target);
      const isCompile = /(?:^|\.)compile$/.test(target);
      const isTemplate = target === 'Template';
      const isFromString = /\.from_string$/.test(target);
      const isOsExec = /^os\.exec/.test(target);
      const sinkName = target === 'builtins.eval' ? 'eval' : target === 'builtins.exec' ? 'exec' : target;
      const bodyText = needsShell
        ? `${sinkName}(cmd, shell=True)\n`
        : isCompile
          ? `${sinkName}(cmd, "<q>", "exec")\n`
          : isTemplate
            ? `${sinkName}(cmd).render()\n`
            : isFromString
              ? `env.from_string(cmd).render()\n`
              : isOsExec
                ? `${sinkName}("/bin/sh", "sh", "-c", cmd)\n`
                : `${sinkName}(cmd)\n`;
      const header: Statement = {
        text: headerText,
        start,
        end,
        line: 1,
        scope: 0,
      };
      const body: Statement = {
        text: bodyText,
        start: header.start,
        end: header.start + bodyText.length,
        line: header.line,
        scope,
      };
      const fn: FunctionRef = {
        id: `${path}#${scope}`,
        path,
        language,
        name,
        owner,
        params: needsShell
          ? ['cmd', 'shell']
          : isCompile
            ? ['cmd', 'filename', 'mode']
            : isOsExec
              ? ['path', 'arg0', 'arg1', 'cmd']
              : ['cmd'],
        scope,
        header,
        body: [body],
        fileStatements: statements as Statement[],
      };
      this.byId.set(fn.id, fn);
      const list = this.byName.get(name) ?? [];
      list.push(fn);
      this.byName.set(name, list);
    };
    for (const m of source.matchAll(
      /^[ \t]*([A-Za-z_]\w*)\s*=\s*(?:functools\.)?partial(?:method)?\s*\(\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)+)\s*(?:,|\))/gm,
    )) {
      const name = m[1];
      const target = m[2].replace(/\s+/g, '');
      const before = source.slice(0, m.index ?? 0);
      const clsMatches = [...before.matchAll(/class\s+([A-Za-z_]\w*)\s*[:(]/g)];
      const cls = clsMatches.length ? clsMatches[clsMatches.length - 1]![1] : null;
      indexPySynth(name, target, `${name} = partial(${target})`, m.index ?? 0, (m.index ?? 0) + m[0].length, cls);
    }
    // `run = getattr(os, "system")` / `vars(os)["system"]` / `attrgetter("system")(os)`.
    for (const m of source.matchAll(
      /^[ \t]*([A-Za-z_]\w*)\s*=\s*getattr\s*\(\s*(os)\s*,\s*['"](system)['"]\s*\)/gm,
    )) {
      indexPySynth(m[1], `${m[2]}.${m[3]}`, `${m[1]} = getattr(${m[2]}, "${m[3]}")`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
    }
    for (const m of source.matchAll(
      /^[ \t]*([A-Za-z_]\w*)\s*=\s*(?:os\s*\.\s*__dict__|vars\s*\(\s*os\s*\))\s*\[\s*['"]system['"]\s*\]/gm,
    )) {
      indexPySynth(m[1], 'os.system', `${m[1]} = os.system`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
    }
    for (const m of source.matchAll(
      /^[ \t]*([A-Za-z_]\w*)\s*=\s*(?:operator\s*\.\s*)?attrgetter\s*\(\s*['"]system['"]\s*\)\s*\(\s*os\s*\)/gm,
    )) {
      indexPySynth(m[1], 'os.system', `${m[1]} = attrgetter("system")(os)`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
    }
    // `run = os.system` / `os.execl` / `Template` / `requests.get` / `redirect` / …
    for (const m of source.matchAll(
      /^[ \t]*([A-Za-z_]\w*)\s*=\s*((?:os\s*\.\s*(?:system|popen|remove|unlink|execl|execle|execlp|execv|execve|execvp|execvpe)|shutil\s*\.\s*(?:copy|move|rmtree)|pty\s*\.\s*spawn|commands\s*\.\s*(?:getoutput|getstatusoutput)|subprocess\s*\.\s*(?:call|run|Popen|check_output|check_call|getoutput|getstatusoutput)|builtins\s*\.\s*(?:eval|exec)|requests\s*\.\s*(?:get|post|put|patch|delete|head|request)|httpx\s*\.\s*(?:get|post|put|patch|delete|stream)|urllib\s*\.\s*request\s*\.\s*urlopen|(?:eval|exec|compile|open|Template|Markup|mark_safe|SafeString|render_template_string|redirect|urlopen|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)|[A-Za-z_]\w*\s*\.\s*from_string))\b/gm,
    )) {
      const target = m[2].replace(/\s+/g, '');
      const synthTarget =
        target === 'urlopen'
          ? 'urllib.request.urlopen'
          : /\.from_string$/.test(target)
            ? 'env.from_string'
            : target;
      indexPySynth(m[1], synthTarget, `${m[1]} = ${synthTarget}`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
    }
    // `from requests import get` / `from flask import redirect as go` / `from urllib.request import urlopen`.
    for (const m of source.matchAll(
      /\bfrom\s+requests\s+import\s+(?:(?:get|post|put|patch|delete|head|request)(?:\s+as\s+([A-Za-z_]\w*))?(?:\s*,\s*)?)+/g,
    )) {
      // Per-name: re-scan the import clause.
      const clause = m[0].replace(/^from\s+requests\s+import\s+/, '');
      for (const part of clause.split(',')) {
        const nm = /^\s*(get|post|put|patch|delete|head|request)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
        if (!nm) continue;
        const local = nm[2] ?? nm[1];
        indexPySynth(local, `requests.${nm[1]}`, `${local} = requests.${nm[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
      }
    }
    for (const m of source.matchAll(
      /\bfrom\s+httpx\s+import\s+(?:(?:get|post|put|patch|delete|stream)(?:\s+as\s+([A-Za-z_]\w*))?(?:\s*,\s*)?)+/g,
    )) {
      const clause = m[0].replace(/^from\s+httpx\s+import\s+/, '');
      for (const part of clause.split(',')) {
        const nm = /^\s*(get|post|put|patch|delete|stream)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
        if (!nm) continue;
        const local = nm[2] ?? nm[1];
        indexPySynth(local, `httpx.${nm[1]}`, `${local} = httpx.${nm[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
      }
    }
    for (const m of source.matchAll(
      /\bfrom\s+(?:flask|starlette\.responses|django\.shortcuts)\s+import\s+.*?redirect(?:\s+as\s+([A-Za-z_]\w*))?/g,
    )) {
      const local = m[1] ?? 'redirect';
      if (local !== 'redirect') {
        indexPySynth(local, 'redirect', `${local} = redirect`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
      }
    }
    for (const m of source.matchAll(
      /\bfrom\s+(?:django\.http|starlette\.responses)\s+import\s+.*?(HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)(?:\s+as\s+([A-Za-z_]\w*))?/g,
    )) {
      const original = m[1];
      const local = m[2] ?? original;
      if (local !== original) {
        indexPySynth(local, original, `${local} = ${original}`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
      }
    }
    for (const m of source.matchAll(
      /\bfrom\s+urllib\.request\s+import\s+.*?urlopen(?:\s+as\s+([A-Za-z_]\w*))?/g,
    )) {
      const local = m[1] ?? 'urlopen';
      indexPySynth(local, 'urllib.request.urlopen', `${local} = urllib.request.urlopen`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
    }
    for (const m of source.matchAll(
      /\bfrom\s+subprocess\s+import\s+(?:(?:call|run|Popen|check_output|check_call|getoutput|getstatusoutput)(?:\s+as\s+([A-Za-z_]\w*))?(?:\s*,\s*)?)+/g,
    )) {
      const clause = m[0].replace(/^from\s+subprocess\s+import\s+/, '');
      for (const part of clause.split(',')) {
        const nm = /^\s*(call|run|Popen|check_output|check_call|getoutput|getstatusoutput)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
        if (!nm) continue;
        const local = nm[2] ?? nm[1];
        indexPySynth(local, `subprocess.${nm[1]}`, `${local} = subprocess.${nm[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
      }
    }
    for (const m of source.matchAll(
      /\bfrom\s+os\s+import\s+(?:(?:system|popen|remove|unlink|execl|execle|execlp|execv|execve|execvp|execvpe)(?:\s+as\s+([A-Za-z_]\w*))?(?:\s*,\s*)?)+/g,
    )) {
      const clause = m[0].replace(/^from\s+os\s+import\s+/, '');
      for (const part of clause.split(',')) {
        const nm =
          /^\s*(system|popen|remove|unlink|execl|execle|execlp|execv|execve|execvp|execvpe)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(
            part,
          );
        if (!nm) continue;
        const local = nm[2] ?? nm[1];
        indexPySynth(local, `os.${nm[1]}`, `${local} = os.${nm[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
      }
    }
    for (const m of source.matchAll(
      /\bfrom\s+shutil\s+import\s+(?:(?:copy|move|rmtree)(?:\s+as\s+([A-Za-z_]\w*))?(?:\s*,\s*)?)+/g,
    )) {
      const clause = m[0].replace(/^from\s+shutil\s+import\s+/, '');
      for (const part of clause.split(',')) {
        const nm = /^\s*(copy|move|rmtree)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
        if (!nm) continue;
        const local = nm[2] ?? nm[1];
        indexPySynth(local, `shutil.${nm[1]}`, `${local} = shutil.${nm[1]}`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
      }
    }
    for (const m of source.matchAll(
      /^[ \t]*([A-Za-z_]\w*)\s*=\s*getattr\s*\(\s*__import__\s*\(\s*['"]os['"]\s*\)\s*,\s*['"]system['"]\s*\)/gm,
    )) {
      indexPySynth(m[1], 'os.system', `${m[1]} = getattr(__import__("os"), "system")`, m.index ?? 0, (m.index ?? 0) + m[0].length, null);
    }
    // `ns = SimpleNamespace(run=os.system)` — index `run` under owner from the assignment target when possible.
    for (const m of source.matchAll(
      /\b([A-Za-z_]\w*)\s*=\s*(?:types\s*\.\s*)?SimpleNamespace\s*\(\s*([A-Za-z_]\w*)\s*=\s*(os\s*\.\s*system|subprocess\s*\.\s*(?:call|run|Popen))\s*\)/g,
    )) {
      const owner = m[1];
      const name = m[2];
      const target = m[3].replace(/\s+/g, '');
      indexPySynth(name, target, `${owner}.${name} = ${target}`, m.index ?? 0, (m.index ?? 0) + m[0].length, owner);
    }
    // Factory `return os.system` / `return partial(os.system)` — index the returned sink name for make()().
    const factorySinks = this.factoryReturns.get(path);
    if (factorySinks) {
      for (const target of factorySinks.values()) {
        if (/^(?:os\.system|subprocess\.(?:call|run|Popen))$/.test(target)) {
          indexPySynth(target, target, `${target} = ${target}`, 0, 0, null);
        }
      }
    }
  }

  /**
   * Re-expand Python import / re-export maps once every file's source is known so
   * `from mod import *` can read `__all__` / top-level defs from the target module.
   */
  refreshPythonImportBinds(): void {
    for (const [path, source] of Object.entries(this.sources)) {
      if (languageOfPath(path) !== 'python') continue;
      this.scriptRequires.set(path, pythonImportsIn(path, source, this.sources));
      this.scriptReexports.set(path, pythonReexportsIn(path, source, this.sources));
      // Re-apply after import refresh — getattr binds sit on top of `import mod` maps.
      this.applyPythonGetattrBinds(path, source);
    }
  }

  /** Callable name a factory returns (`make` → `run`), looking in the maker's defining module. */
  private returnedCallableName(fromPath: string, maker: string): string | null {
    const local = this.factoryReturns.get(fromPath)?.get(maker);
    if (local) return local;
    const required = this.scriptRequires.get(fromPath)?.get(maker);
    if (!required) return null;
    for (const [path, returns] of this.factoryReturns) {
      if (!modulePathMatches(path, required)) continue;
      // Named export factory, or whole-module `module.exports = () => run` as `default`.
      const name = returns.get(maker) ?? returns.get('default');
      if (name) return name;
    }
    return null;
  }

  /** `f = getattr(mod, "run")` — bind local alias like a renamed import from that module. */
  private applyPythonGetattrBinds(path: string, source: string): void {
    const binds = this.scriptRequires.get(path);
    if (!binds) return;
    let aliases = this.scriptImportAliases.get(path);
    const ensureAlias = (local: string, original: string) => {
      if (!aliases) {
        aliases = new Map();
        this.scriptImportAliases.set(path, aliases);
      }
      aliases.set(local, original);
    };
    for (const m of source.matchAll(
      /\b([A-Za-z_]\w*)\s*=\s*getattr\s*\(\s*([A-Za-z_]\w*)\s*,\s*['"]([A-Za-z_]\w*)['"]\s*\)/g,
    )) {
      const required = binds.get(m[2]);
      if (!required) continue;
      binds.set(m[1], required);
      ensureAlias(m[1], m[3]);
    }
    // `match run:\n  case f:` — bind case name as alias of the matched callable.
    for (const m of source.matchAll(
      /\bmatch\s+([A-Za-z_]\w*)\s*:\s*(?:\n[ \t]+(?:#.*)?)*\n[ \t]+case\s+([A-Za-z_]\w*)\s*:/g,
    )) {
      const required = binds.get(m[1]);
      if (!required) continue;
      binds.set(m[2], required);
      const original = this.scriptImportAliases.get(path)?.get(m[1]) ?? m[1];
      ensureAlias(m[2], original);
    }
    // `cmds = [mod.run]` — one-element list holding a module attribute.
    for (const m of source.matchAll(
      /\b([A-Za-z_]\w*)\s*=\s*\[\s*([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\]/g,
    )) {
      const required = binds.get(m[2]);
      if (!required) continue;
      binds.set(m[1], required);
      ensureAlias(m[1], m[3]);
    }
    // `fns = [run]` — one-element list of an imported callable.
    for (const m of source.matchAll(/\b([A-Za-z_]\w*)\s*=\s*\[\s*([A-Za-z_]\w*)\s*\]/g)) {
      const required = binds.get(m[2]);
      if (!required) continue;
      binds.set(m[1], required);
      ensureAlias(m[1], this.scriptImportAliases.get(path)?.get(m[2]) ?? m[2]);
    }
    // `for f in [run]:` / listcomp `for f in [run]` / `for f in [mod.run]`.
    for (const m of source.matchAll(
      /\bfor\s+([A-Za-z_]\w*)\s+in\s+\[\s*([A-Za-z_]\w*)(?:\s*\.\s*([A-Za-z_]\w*))?\s*\]/g,
    )) {
      const local = m[1];
      const root = m[2];
      const attr = m[3];
      if (attr) {
        const required = binds.get(root);
        if (!required) continue;
        binds.set(local, required);
        ensureAlias(local, attr);
      } else {
        const required = binds.get(root);
        if (!required) continue;
        binds.set(local, required);
        ensureAlias(local, this.scriptImportAliases.get(path)?.get(root) ?? root);
      }
    }
    // `[f] = [run]` / `[f] = [mod.run]` — single-element list unpack alias.
    for (const m of source.matchAll(
      /\[\s*([A-Za-z_]\w*)\s*\]\s*=\s*\[\s*([A-Za-z_]\w*)(?:\s*\.\s*([A-Za-z_]\w*))?\s*\]/g,
    )) {
      const local = m[1];
      const root = m[2];
      const attr = m[3];
      if (attr) {
        const required = binds.get(root);
        if (!required) continue;
        binds.set(local, required);
        ensureAlias(local, attr);
      } else {
        const required = binds.get(root);
        if (!required) continue;
        binds.set(local, required);
        const original = this.scriptImportAliases.get(path)?.get(root) ?? root;
        ensureAlias(local, original);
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
    const arityOk = (fn: FunctionRef) => arity <= fn.params.length && arity >= requiredParams(fn);
    // `make()(cmd)` where make returns `run` / `partial(run)` — name is `__ret:make`.
    if (name.startsWith(`${FACTORY_RESULT_QUAL}:`)) {
      const maker = name.slice(FACTORY_RESULT_QUAL.length + 1);
      const returned = this.returnedCallableName(fromPath, maker);
      if (!returned) return null;
      const returnedCandidates = (this.byName.get(returned) ?? []).filter(
        (fn) => sameFamily(fn.language, language) && arityOk(fn),
      );
      const makerMod = this.scriptRequires.get(fromPath)?.get(maker);
      if (makerMod) {
        const preferred = this.preferModule(returnedCandidates, makerMod, returned);
        if (preferred) return preferred;
      }
      const local = returnedCandidates.filter((fn) => fn.path === fromPath);
      if (local.length === 1) return local[0];
      return returnedCandidates.length === 1 ? returnedCandidates[0] : null;
    }
    // `const k = "run"; api[k](cmd)` — resolve the const string as the real export name.
    const constName = this.scriptConstStrings.get(fromPath)?.get(name);
    if (constName && constName !== name) {
      const viaConst = this.resolve(constName, qualifier, arity, fromPath, language);
      if (viaConst) return viaConst;
    }
    const candidates = (this.byName.get(name) ?? []).filter((fn) => sameFamily(fn.language, language) && arityOk(fn));
    const pick = (list: FunctionRef[]) => (list.length === 1 ? list[0] : null);
    // `require("./danger")(cmd)` / `require("./danger")().run(cmd)` — qualifier carries the spec.
    if (qualifier?.startsWith(`${REQUIRE_DEFAULT_QUAL}:`)) {
      const spec = qualifier.slice(REQUIRE_DEFAULT_QUAL.length + 1);
      const required = resolveRelativeModule(fromPath, spec);
      if (!required) return null;
      if (name !== 'default') {
        const preferred = this.preferModule(candidates, required, name);
        if (preferred) return preferred;
      }
      return this.resolveDefaultExport(required, arity, language);
    }
    const bare = qualifier === null || /^(?:this|self|\$this|static|parent|super)$/.test(qualifier);
    if (bare) {
      const local = candidates.filter((fn) => fn.path === fromPath);
      if (local.length) return pick(local);
      // Python: `r = Runner(); r(cmd)` → `Runner.__call__` (self already stripped from params).
      if (isPython(language)) {
        const cls = this.pythonInstances.get(fromPath)?.get(name);
        if (cls) {
          const callables = (this.byName.get('__call__') ?? []).filter(
            (fn) => sameFamily(fn.language, language) && arityOk(fn) && (fn.owner === cls || fn.owner?.endsWith(`.${cls}`)),
          );
          if (callables.length === 1) return callables[0];
          const required = this.scriptRequires.get(fromPath)?.get(cls);
          if (required) {
            const preferred = this.preferModule(callables, required, '__call__');
            if (preferred) return preferred;
          }
        }
      }
      // `const { findUser } = require('../data/users')` then `findUser(...)`: prefer that module.
      const required = this.scriptRequires.get(fromPath)?.get(name);
      if (required) {
        const preferred = this.preferModule(candidates, required, name);
        if (preferred) return preferred;
        // `module.exports = new Proxy(_, { get() { return (cmd) => … } })` — any property is that callable.
        const proxyGets = (this.byName.get(PROXY_GET_CALLABLE) ?? []).filter(
          (fn) => sameFamily(fn.language, language) && arityOk(fn),
        );
        const viaProxy = this.preferModule(proxyGets, required, PROXY_GET_CALLABLE);
        if (viaProxy) return viaProxy;
        // `const { run: job } = require` / `import { run as job }`: local name ≠ indexed export name.
        const importedAs = this.scriptImportAliases.get(fromPath)?.get(name);
        if (importedAs) {
          const originals = (this.byName.get(importedAs) ?? []).filter(
            (fn) => sameFamily(fn.language, language) && arityOk(fn),
          );
          const viaImportAlias = this.preferModule(originals, required, importedAs);
          if (viaImportAlias) return viaImportAlias;
          // Barrel + consumer rename: `export { run as job }` then `import { job as task }`.
          const viaExportOfAlias = this.resolveRenamedExport(required, importedAs, arity, language);
          if (viaExportOfAlias) return viaExportOfAlias;
        }
        // `import handler from './mod'` — local alias is not the export name; follow the default export.
        const viaDefault = this.resolveDefaultExport(required, arity, language);
        if (viaDefault) return viaDefault;
        // `import { job } from './lib'` where lib has `export { run as job } from './danger'`.
        const viaRename = this.resolveRenamedExport(required, name, arity, language);
        if (viaRename) return viaRename;
      }
    }
    if (qualifier) {
      const owned = candidates.filter((fn) => fn.owner === qualifier || fn.owner?.endsWith(`::${qualifier}`) || fn.owner?.endsWith(`.${qualifier}`));
      if (owned.length) return pick(owned);
      // `const api = make(); api.run` — make() returned the factory module's export shape.
      const factoryMod = this.scriptFactoryInstances.get(fromPath)?.get(qualifier);
      if (factoryMod) {
        const preferred = this.preferModule(candidates, factoryMod, name);
        if (preferred) return preferred;
      }
      // `const users = require('../data/users'); users.findUser(...)`
      // `import introduction` then `introduction.util.command_out(...)` — dotted submodule path.
      const required = this.moduleForQualifier(fromPath, qualifier);
      if (required) {
        const preferred = this.preferModule(candidates, required, name);
        if (preferred) return preferred;
        // `import * as mod` then `mod.default(...)` — default is the module's default export name.
        if (name === 'default') {
          const viaDefault = this.resolveDefaultExport(required, arity, language);
          if (viaDefault) return viaDefault;
        }
        // Proxy get trap that returns a callable for any property.
        const proxyGets = (this.byName.get(PROXY_GET_CALLABLE) ?? []).filter(
          (fn) => sameFamily(fn.language, language) && arityOk(fn),
        );
        const viaProxy = this.preferModule(proxyGets, required, PROXY_GET_CALLABLE);
        if (viaProxy) return viaProxy;
        // `from pkg import util` binds `util` → `pkg`; attribute `util.fn` should prefer `pkg/util`.
        if (!qualifier.includes('.') && !required.endsWith(`/${qualifier}`)) {
          const asSubmodule = `${required}/${qualifier}`;
          const fromSub = this.preferModule(candidates, asSubmodule, name);
          if (fromSub) return fromSub;
        }
      }
      // `os.Open`, `File.ReadAllText`, `Foo::bar`: a package or class we do not own, so not our `Open`.
      if (!bare && this.namesOwner(qualifier, fromPath, language)) return null;
    }
    return pick(candidates);
  }

  /**
   * Module path for a call qualifier: exact import bind, or parent package import plus submodule
   * segments (`import introduction` + `introduction.util.fn` → `introduction/util`).
   */
  private moduleForQualifier(fromPath: string, qualifier: string): string | null {
    if (qualifier === EXPRESSION_RECEIVER) return null;
    const binds = this.scriptRequires.get(fromPath);
    if (!binds) return null;
    const exact = binds.get(qualifier);
    if (exact) return exact;
    const parts = qualifier.split('.');
    if (parts.length < 2) return null;
    const root = binds.get(parts[0]);
    if (!root) return null;
    return [root, ...parts.slice(1)].join('/');
  }

  /**
   * `import handler from './danger'` then `handler(cmd)`: the binding is the module's default export,
   * whose indexed name is usually not `handler` (`export default function run`, `export { run as default }`).
   */
  private resolveDefaultExport(required: string, arity: number, language: ScanLanguage): FunctionRef | null {
    const arityOk = (fn: FunctionRef) => arity <= fn.params.length && arity >= requiredParams(fn);
    // `module.exports = require('./core').run` — default aliases to a named export in the target.
    const viaDefaultAlias = this.resolveRenamedExport(required, 'default', arity, language);
    if (viaDefaultAlias) return viaDefaultAlias;
    const defaultName = this.defaultExportName(required);
    if (defaultName) {
      const candidates = (this.byName.get(defaultName) ?? []).filter((fn) => sameFamily(fn.language, language) && arityOk(fn));
      const preferred = this.preferModule(candidates, required, defaultName);
      if (preferred) return preferred;
      // `export { run as default } from './impl'` — re-export hop, then the impl's default/name.
      const target = this.reexportTarget(required, 'default');
      if (target && target !== required) {
        const hopName = this.defaultExportName(target) ?? defaultName;
        const hop = (this.byName.get(hopName) ?? []).filter((fn) => sameFamily(fn.language, language) && arityOk(fn));
        const fromHop = this.preferModule(hop, target, hopName);
        if (fromHop) return fromHop;
      }
    }
    // Single function in the required module (anonymous `export default (cmd) =>` indexed as `default`).
    const inMod = [...this.byId.values()].filter(
      (fn) => sameFamily(fn.language, language) && arityOk(fn) && (moduleFileMatches(fn.path, required) || isIndexModule(fn.path, required)),
    );
    return inMod.length === 1 ? inMod[0] : null;
  }

  /** Local name of the default export for a module path (with optional extension). */
  private defaultExportName(required: string): string | null {
    for (const [path, name] of this.scriptDefaults) {
      if (moduleFileMatches(path, required) || isIndexModule(path, required)) return name;
    }
    // Barrel: `export { run as default } from './danger'` recorded under re-exports as `default`.
    const target = this.reexportTarget(required, 'default');
    if (!target) return null;
    for (const [path, name] of this.scriptDefaults) {
      if (moduleFileMatches(path, target) || isIndexModule(path, target)) return name;
    }
    return null;
  }

  /**
   * `export { run as job } from './danger'` then `import { job }` / `job(cmd)`: look up indexed `run`
   * in the re-export target module.
   */
  private resolveRenamedExport(required: string, exportAs: string, arity: number, language: ScanLanguage): FunctionRef | null {
    const original = this.reexportAliasName(required, exportAs);
    if (!original || original === exportAs) return null;
    const target = this.reexportTarget(required, exportAs) ?? required;
    // `exports.job = require('./core')` aliases job → default (whole-module export).
    if (original === 'default') return this.resolveDefaultExport(target, arity, language);
    const arityOk = (fn: FunctionRef) => arity <= fn.params.length && arity >= requiredParams(fn);
    const candidates = (this.byName.get(original) ?? []).filter((fn) => sameFamily(fn.language, language) && arityOk(fn));
    return this.preferModule(candidates, target, original);
  }

  /** Original export name for a renamed barrel binding (`job` → `run`). */
  private reexportAliasName(required: string, exportAs: string): string | null {
    for (const [path, aliases] of this.scriptReexportAliases) {
      if (!moduleFileMatches(path, required) && !isIndexModule(path, required)) continue;
      const original = aliases.get(exportAs);
      if (original) return original;
    }
    return null;
  }

  /**
   * Prefer candidates under `required` (or one hop of `export { name } from './impl'` re-export).
   * Returns null when the module does not uniquely own the name.
   */
  private preferModule(candidates: FunctionRef[], required: string, exportName: string): FunctionRef | null {
    const pick = (list: FunctionRef[]) => (list.length === 1 ? list[0] : null);
    // Exact file / extension first — never treat every file under `lib/` as `require('../lib')`.
    const exact = candidates.filter((fn) => moduleFileMatches(fn.path, required));
    if (exact.length) return pick(exact);
    const target = this.reexportTarget(required, exportName);
    if (target) {
      const fromRe = candidates.filter((fn) => moduleFileMatches(fn.path, target));
      if (fromRe.length) return pick(fromRe);
    }
    // Python packages: `introduction.util` → `introduction/util.py` or package dir.
    const pkg = candidates.filter((fn) => modulePackageMatches(fn.path, required));
    return pkg.length ? pick(pkg) : null;
  }

  /**
   * Follow `export { name } from './x'` (and `module.exports = require('./x')`).
   * Up to three hops so nested barrels still land on the defining module.
   */
  private reexportTarget(modulePath: string, exportName: string): string | null {
    let current: string | null = modulePath;
    for (let hop = 0; hop < 3 && current; hop++) {
      let next: string | null = null;
      for (const [path, exports] of this.scriptReexports) {
        if (!moduleFileMatches(path, current) && !isIndexModule(path, current)) continue;
        next = exports.get(exportName) ?? exports.get('*') ?? null;
        if (next) break;
      }
      if (!next) return hop === 0 ? null : current;
      current = next;
    }
    return current;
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
  const script = (l: ScanLanguage) => isScriptLanguage(l);
  return a === b || (jvm(a) && jvm(b)) || (script(a) && script(b));
}

function isScriptLanguage(language: ScanLanguage): boolean {
  return language === 'js' || language === 'jsx' || language === 'ts' || language === 'tsx';
}

/** Parameters without a default value: a call must pass at least these. */
function requiredParams(fn: FunctionRef): number {
  const text = fn.header.text;
  const defaults = (text.match(/=(?![=>])/g) ?? []).length;
  return Math.max(0, fn.params.length - defaults);
}

/**
 * JavaScript/TypeScript named functions, `this.method =`, prototype assigns, and class methods, for
 * the Phase 2 cross-file MVP. CommonJS `exports.x =`, object arrow properties, and inline callables
 * inside `module.exports = { … }` are indexed. Expression-body arrows (`exports.run = (cmd) =>
 * exec(cmd)`) never open a brace scope, so they are indexed with a synthetic body statement for the
 * RHS. Class/object type scopes set `FunctionRef.owner`.
 */
function scriptExportsAliases(source: string): Set<string> {
  const aliases = new Set<string>(['exports']);
  for (const m of source.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*module\s*\.\s*exports\b/g)) {
    aliases.add(m[1]);
  }
  for (const m of source.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*exports\b/g)) {
    aliases.add(m[1]);
  }
  // `module.exports = o` / `module.exports = Object.create(null)` then `o.run =` — reverse alias.
  for (const m of source.matchAll(/\bmodule\s*\.\s*exports\s*=\s*([A-Za-z_$][\w$]*)\s*;?/g)) {
    if (!['require', 'function', 'async', 'class', 'new', 'Object'].includes(m[1])) aliases.add(m[1]);
  }
  return aliases;
}

function scriptFunctionCtorAliases(source: string): Set<string> {
  const aliases = new Set<string>();
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:(?:(?:globalThis|window|global)\s*\.\s*)?Function\b|eval\s*\(\s*['"]Function['"]\s*\))/g,
  )) {
    aliases.add(m[1]);
  }
  return aliases;
}

function scriptFunctionsIn(
  path: string,
  language: ScanLanguage,
  statements: readonly Statement[],
  source = '',
): FunctionRef[] {
  const typeNames = typeNamesOf(statements);
  const exportAliases = scriptExportsAliases(source);
  const constStrings = scriptConstStringBinds(source);
  const fnCtorAliases = scriptFunctionCtorAliases(source);
  const out: FunctionRef[] = [];
  let synthetic = -1;
  for (const header of statements) {
    if (header.opens !== undefined) {
      const name = scriptFunctionName(header.text, exportAliases, constStrings);
      if (!name) continue;
      // Setters are not callables at the call site (`obj.run = …`); skip so they do not collide
      // with a same-named getter that returns the real function.
      if (/(?:^|[{,;])\s*set\s+[A-Za-z_$]/.test(header.text) || /^\s*set\s+[A-Za-z_$]/.test(header.text)) continue;
      const scope = header.opens;
      const body = statements.filter((s) => s !== header && [s.scope, ...(s.enclosing ?? [])].includes(scope));
      // Getter that returns a callable: `get run() { return (cmd) => exec(cmd); }` /
      // `Object.defineProperty(…, { get() {…} })` / `new Proxy(_, { get() {…} })`.
      if (
        /\bget\s+[A-Za-z_$]/.test(header.text) ||
        (/Object\s*\.\s*defineProperty/.test(header.text) && /\bget\s*(?:\:|\()/.test(header.text)) ||
        (/(?:new\s+Proxy|Proxy\s*\.\s*revocable)\s*\(/.test(header.text) && /\bget\s*(?:\(|:)/.test(header.text))
      ) {
        const returned = getterReturnedCallable(body, language, statements);
        if (returned) {
          const fnScope = synthetic--;
          out.push({
            id: `${path}#${fnScope}`,
            path,
            language,
            name,
            owner: ownerFromTypes(header, typeNames),
            params: returned.params,
            scope: fnScope,
            header,
            body: returned.body.map((s) => ({ ...s, scope: fnScope })),
            fileStatements: statements as Statement[],
          });
          continue;
        }
      }
      // Factory headers (`module.exports = () => ({ run(cmd) {`) must parse params from the
      // trailing method, not the empty factory `() =>`.
      const methodSuffix =
        /[{,]\s*((?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*\*?[A-Za-z_$][\w$]*\s*\([^;]*\)\s*\{)\s*$/.exec(
          header.text,
        ) ??
        /[{,]\s*([A-Za-z_$][\w$]*\s*:\s*(?:async\s+)?(?:function\b[^,{]*|\([^)]*\)\s*=>)\s*\{)\s*$/.exec(header.text);
      const paramSource = methodSuffix ? methodSuffix[1] : header.text;
      const tokens = meaningfulTokens(tokenize(paramSource, language, { fragment: true }));
      out.push({
        id: `${path}#${scope}`,
        path,
        language,
        name,
        owner: ownerFromTypes(header, typeNames),
        params: parametersOf(tokens, language).map((p) => p.name),
        scope,
        header,
        body,
        fileStatements: statements as Statement[],
      });
      continue;
    }
    // Expression-body arrows with no brace `opens`: `exports.run = (cmd) => exec(cmd)` and
    // object-literal `module.exports = { run: (cmd) => exec(cmd) }` (one or many properties).
    for (const callable of expressionBodyCallables(header.text, exportAliases, constStrings, fnCtorAliases)) {
      const scope = synthetic--;
      const paramTokens = meaningfulTokens(tokenize(callable.paramsHeader, language, { fragment: true }));
      const bodyText = /;\s*$/.test(callable.body) ? callable.body : `${callable.body};`;
      const start = header.start + callable.bodyOffset;
      const body: Statement = {
        text: bodyText,
        start,
        end: start + bodyText.length,
        line: header.line,
        scope,
      };
      out.push({
        id: `${path}#${scope}`,
        path,
        language,
        name: callable.name,
        owner: ownerFromTypes(header, typeNames),
        params: parametersOf(paramTokens, language).map((p) => p.name),
        scope,
        header,
        body: [body],
        fileStatements: statements as Statement[],
      });
    }
  }
  return out;
}

/**
 * Body of a getter that returns a callable: `return (cmd) => exec(cmd)`,
 * `return function(cmd) { … }`, `return (cmd) => { … }`, or `return _run` where `_run`
 * is a same-file arrow/function binding.
 */
function getterReturnedCallable(
  body: readonly Statement[],
  language: ScanLanguage,
  fileStatements: readonly Statement[],
): { params: string[]; body: Statement[] } | null {
  for (const statement of body) {
    const text = statement.text.trim();
    // Expression-body return: `return (cmd) => exec(cmd);`
    const expr = /^return\s+(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)(.+?);?\s*$/.exec(text);
    if (expr) {
      const paramsHeader = expr[1].startsWith('(') ? expr[1] : `(${expr[1]})`;
      const paramTokens = meaningfulTokens(tokenize(paramsHeader, language, { fragment: true }));
      const rhs = expr[2].trim().replace(/;?\s*$/, '');
      const bodyText = /;\s*$/.test(rhs) ? rhs : `${rhs};`;
      return {
        params: parametersOf(paramTokens, language).map((p) => p.name),
        body: [{ text: bodyText, start: statement.start, end: statement.end, line: statement.line, scope: -1 }],
      };
    }
    // `return Function("cmd", "…")` / `return new AsyncFunction(...)` / (new Function()).constructor.
    const retFnCtor = `(?:(?:(?:globalThis|window|global)\\s*\\.\\s*)?(?:Function|AsyncFunction|GeneratorFunction|AsyncGeneratorFunction)|Function\\.prototype\\.constructor|\\(\\s*new\\s+Function\\s*\\(\\s*\\)\\s*\\)\\s*\\.\\s*constructor)`;
    const retFn = new RegExp(`^(?:return\\s+)?(?:new\\s+)?${retFnCtor}\\s*\\(`).exec(text);
    if (retFn && /\breturn\b/.test(text)) {
      const open = new RegExp(`(?:new\\s+)?${retFnCtor}\\s*\\(`).exec(text);
      if (open) {
        const parsed = parseFunctionConstructorArgs(text, open.index + open[0].length);
        if (parsed) {
          const bodyText = /;\s*$/.test(parsed.body) ? parsed.body : `${parsed.body};`;
          return {
            params: parsed.params,
            body: [
              {
                text: bodyText,
                start: statement.start + parsed.bodyOffset,
                end: statement.start + parsed.bodyOffset + bodyText.length,
                line: statement.line,
                scope: -1,
              },
            ],
          };
        }
      }
    }
    // Block return that opened a nested function: `return function(cmd) {` / `return (cmd) => {`.
    if (
      statement.opens !== undefined &&
      /^return\s+(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.test(text)
    ) {
      const tokens = meaningfulTokens(tokenize(statement.text, language, { fragment: true }));
      const params = parametersOf(tokens, language).map((p) => p.name);
      const nested = body.filter((s) => s !== statement && s.scope === statement.opens);
      if (nested.length) return { params, body: nested };
    }
    // `return _run;` — follow a same-file const/let/var or function binding.
    const retId = /^return\s+([A-Za-z_$][\w$]*)\s*;?\s*$/.exec(text);
    if (retId) {
      const local = retId[1];
      for (const s of fileStatements) {
        for (const callable of expressionBodyCallables(s.text)) {
          if (callable.name !== local) continue;
          const paramsHeader = callable.paramsHeader;
          const paramTokens = meaningfulTokens(tokenize(paramsHeader, language, { fragment: true }));
          const bodyText = /;\s*$/.test(callable.body) ? callable.body : `${callable.body};`;
          const start = s.start + callable.bodyOffset;
          return {
            params: parametersOf(paramTokens, language).map((p) => p.name),
            body: [{ text: bodyText, start, end: start + bodyText.length, line: s.line, scope: -1 }],
          };
        }
        if (s.opens !== undefined && scriptFunctionName(s.text) === local) {
          const tokens = meaningfulTokens(tokenize(s.text, language, { fragment: true }));
          const params = parametersOf(tokens, language).map((p) => p.name);
          const nested = fileStatements.filter(
            (x) => x !== s && [x.scope, ...(x.enclosing ?? [])].includes(s.opens!),
          );
          if (nested.length) return { params, body: nested.filter((x) => x.scope === s.opens) };
        }
      }
    }
  }
  return null;
}

/**
 * Expression-body arrows in a statement that never opened a brace scope: assignment forms
 * (`exports.run = (cmd) => exec(cmd)`) and object-literal properties
 * (`module.exports = { run: (cmd) => exec(cmd) }`).
 */
function expressionBodyCallables(
  header: string,
  exportAliases: Set<string> = new Set(['exports']),
  constStrings: Map<string, string> = new Map(),
  fnCtorAliases: Set<string> = new Set(),
): Array<{ name: string; paramsHeader: string; body: string; bodyOffset: number }> {
  const out: Array<{ name: string; paramsHeader: string; body: string; bodyOffset: number }> = [];
  const patterns: RegExp[] = [
    // `exports.run =` / `??=` / `||=`, including `exports.run = exports.run || ((cmd) => expr)`.
    /(?:(?:module\s*\.\s*)?exports\s*\.\s*|this\s*\.\s*|(?:export\s+)?(?:const|let|var)\s+)([A-Za-z_$][\w$]*)\s*(?:\?\?|\|\||&&)?=\s*(?:[\w.$?]+\s*(?:\?\?|\|\||&&)\s*)?\(?\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/g,
    // Bracket assign: `exports["run"] =` / `exports["run"] = x || ((cmd) => expr)`.
    /(?:(?:module\s*\.\s*)?exports)\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]\s*(?:\?\?|\|\||&&)?=\s*(?:[\w.$?]+\s*(?:\?\?|\|\||&&)\s*)?\(?\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/g,
    // Computed bracket: `exports[k] = (cmd) => expr` where `const k = "run"`.
    /(?:(?:module\s*\.\s*)?exports)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*(?:\?\?|\|\||&&)?=\s*(?:[\w.$?]+\s*(?:\?\?|\|\||&&)\s*)?\(?\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/g,
    // Class field / bare assign: `run = (cmd) => expr` / `run ??= (cmd) => expr` / `static run = …`.
    /^\s*(?:(?:public|private|protected|static|readonly|override|declare)\s+)*(?!(?:const|let|var|export|module|async|function)\b)([A-Za-z_$][\w$]*)\s*(?:\?\?|\|\||&&)?=\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/g,
    // Object property: `{ run: (cmd) => expr` / `{ run: cmd => expr` (also after commas).
    /[{,]\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/g,
    // Computed object property: `{ ["run"]: (cmd) => expr`.
    /[{,]\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]\s*:\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/g,
  ];
  for (const re of patterns) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(header)) !== null) {
      let name = m[1];
      if (!name || SCRIPT_CONTROL_NAMES.has(name)) continue;
      // `exports[k] = …` — resolve const-string key; skip if unbound.
      if (/\[\s*[A-Za-z_$]/.test(m[0]) && !/\[\s*['"]/.test(m[0])) {
        const resolved = constStrings.get(name);
        if (!resolved) continue;
        name = resolved;
      }
      const paramsHeader = m[2].startsWith('(') ? m[2] : `(${m[2]})`;
      const rhsStart = m.index + m[0].length;
      const body = sliceExpressionArrowBody(header, rhsStart);
      if (!body) continue;
      out.push({ name, paramsHeader, body: body.text, bodyOffset: body.offset });
    }
  }
  // Alias of module.exports: `const exp = module.exports; exp.run = (cmd) => expr`.
  // Skip `exports` / `module` / `this` — those are covered by the patterns above (avoid dup index).
  const aliasRe =
    /\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/g;
  let am: RegExpExecArray | null;
  while ((am = aliasRe.exec(header)) !== null) {
    if (am[1] === 'exports' || am[1] === 'module' || am[1] === 'this') continue;
    if (!exportAliases.has(am[1]) || SCRIPT_CONTROL_NAMES.has(am[2])) continue;
    const paramsHeader = am[3].startsWith('(') ? am[3] : `(${am[3]})`;
    const rhsStart = am.index + am[0].length;
    const body = sliceExpressionArrowBody(header, rhsStart);
    if (!body) continue;
    out.push({ name: am[2], paramsHeader, body: body.text, bodyOffset: body.offset });
  }
  // Whole-module expression arrow: `module.exports = (cmd) => exec(cmd)` → indexed as `default`.
  const whole = /^\s*module\s*\.\s*exports\s*=\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/.exec(header);
  if (whole) {
    const paramsHeader = whole[1].startsWith('(') ? whole[1] : `(${whole[1]})`;
    const rhsStart = whole.index + whole[0].length;
    const body = sliceExpressionArrowBody(header, rhsStart);
    if (body) out.push({ name: 'default', paramsHeader, body: body.text, bodyOffset: body.offset });
  }
  // ESM default expression arrow: `export default (cmd) => exec(cmd)` → indexed as `default`.
  const esmDefault =
    /^\s*export\s+default\s+(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/.exec(header);
  if (esmDefault) {
    const paramsHeader = esmDefault[1].startsWith('(') ? esmDefault[1] : `(${esmDefault[1]})`;
    const rhsStart = esmDefault.index + esmDefault[0].length;
    const body = sliceExpressionArrowBody(header, rhsStart);
    if (body) out.push({ name: 'default', paramsHeader, body: body.text, bodyOffset: body.offset });
  }
  // TypeScript `export = (cmd) => exec(cmd)`.
  const exportEq = /^\s*export\s*=\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/.exec(header);
  if (exportEq) {
    const paramsHeader = exportEq[1].startsWith('(') ? exportEq[1] : `(${exportEq[1]})`;
    const rhsStart = exportEq.index + exportEq[0].length;
    const body = sliceExpressionArrowBody(header, rhsStart);
    if (body) out.push({ name: 'default', paramsHeader, body: body.text, bodyOffset: body.offset });
  }
  // `Object.defineProperty(exports, "run", { value: (cmd) => expr })`.
  const defineValue =
    /Object\s*\.\s*defineProperty\s*\(\s*(?:module\s*\.\s*)?exports\s*,\s*['"]([A-Za-z_$][\w$]*)['"]\s*,\s*\{[^}]*\bvalue\s*:\s*(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/.exec(
      header,
    );
  if (defineValue && !SCRIPT_CONTROL_NAMES.has(defineValue[1])) {
    const paramsHeader = defineValue[2].startsWith('(') ? defineValue[2] : `(${defineValue[2]})`;
    const rhsStart = defineValue.index + defineValue[0].length;
    const body = sliceExpressionArrowBody(header, rhsStart);
    if (body) out.push({ name: defineValue[1], paramsHeader, body: body.text, bodyOffset: body.offset });
  }
  // `new Proxy` / `Proxy.revocable` get trap returning expression arrow.
  const proxyGet =
    /(?:(?:new\s+Proxy|Proxy\s*\.\s*revocable)\b[\s\S]*\{\s*get\s*\([^)]*\)\s*\{[\s\S]*?|\bget\s*\([^)]*\)\s*\{[\s\S]*?)\breturn\s+(?:async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)/.exec(
      header,
    );
  if (proxyGet && /Proxy(?:\s*\.\s*revocable)?\s*\(/.test(header)) {
    const paramsHeader = proxyGet[1].startsWith('(') ? proxyGet[1] : `(${proxyGet[1]})`;
    const rhsStart = proxyGet.index + proxyGet[0].length;
    const body = sliceExpressionArrowBody(header, rhsStart);
    if (body) out.push({ name: PROXY_GET_CALLABLE, paramsHeader, body: body.text, bodyOffset: body.offset });
  }
  // `Function("cmd", "…")` / Async*/Generator* / globalThis.Function / (new Function()).constructor /
  // plus `const F = Function` / `const F = eval("Function")` aliases from the file.
  const fnCtorExpr =
    '(?:(?:(?:globalThis|window|global)\\s*\\.\\s*)?(?:Function|AsyncFunction|GeneratorFunction|AsyncGeneratorFunction)|Function\\.prototype\\.constructor|\\(\\s*new\\s+Function\\s*\\(\\s*\\)\\s*\\)\\s*\\.\\s*constructor)';
  const aliasAlt =
    fnCtorAliases.size > 0 ? `|${[...fnCtorAliases].map((a) => a.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')}` : '';
  const fnCtorCallee = `(?:${fnCtorExpr}${aliasAlt})`;
  const fnCtorPatterns: RegExp[] = [
    new RegExp(`[{,]\\s*([A-Za-z_$][\\w$]*)\\s*:\\s*(?:new\\s+)?${fnCtorCallee}\\s*\\(`, 'g'),
    new RegExp(
      `(?:(?:module\\s*\\.\\s*)?exports)\\s*\\.\\s*([A-Za-z_$][\\w$]*)\\s*(?:\\?\\?|\\|\\||&&)?=\\s*(?:new\\s+)?${fnCtorCallee}\\s*\\(`,
      'g',
    ),
    new RegExp(
      `(?:(?:module\\s*\\.\\s*)?exports)\\s*\\[\\s*['"]([A-Za-z_$][\\w$]*)['"]\\s*\\]\\s*(?:\\?\\?|\\|\\||&&)?=\\s*(?:new\\s+)?${fnCtorCallee}\\s*\\(`,
      'g',
    ),
    // Computed key: `module.exports[k] = Function(...)` where `const k = "run"`.
    new RegExp(
      `(?:(?:module\\s*\\.\\s*)?exports)\\s*\\[\\s*([A-Za-z_$][\\w$]*)\\s*\\]\\s*(?:\\?\\?|\\|\\||&&)?=\\s*(?:new\\s+)?${fnCtorCallee}\\s*\\(`,
      'g',
    ),
    new RegExp(
      `(?:export\\s+)?(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:new\\s+)?${fnCtorCallee}\\s*\\(`,
      'g',
    ),
  ];
  for (const re of fnCtorPatterns) {
    re.lastIndex = 0;
    let fm: RegExpExecArray | null;
    while ((fm = re.exec(header)) !== null) {
      let name = fm[1];
      if (!name || SCRIPT_CONTROL_NAMES.has(name)) continue;
      if (/\[\s*[A-Za-z_$]/.test(fm[0]) && !/\[\s*['"]/.test(fm[0])) {
        const resolved = constStrings.get(name);
        if (!resolved) continue;
        name = resolved;
      }
      if (out.some((c) => c.name === name)) continue;
      const parsed = parseFunctionConstructorArgs(header, fm.index + fm[0].length);
      if (!parsed) continue;
      out.push({
        name,
        paramsHeader: `(${parsed.params.join(', ')})`,
        body: parsed.body,
        bodyOffset: parsed.bodyOffset,
      });
    }
  }
  // `Reflect.construct(Function, ["cmd", "body"])` — args array is the Function ctor arg list.
  const reflectConstructFn = new RegExp(
    `[{,]\\s*([A-Za-z_$][\\w$]*)\\s*:\\s*Reflect\\s*\\.\\s*construct\\s*\\(\\s*(?:(?:globalThis|window|global)\\s*\\.\\s*)?(?:Function|AsyncFunction|GeneratorFunction|AsyncGeneratorFunction)\\s*,`,
    'g',
  );
  let rcm: RegExpExecArray | null;
  while ((rcm = reflectConstructFn.exec(header)) !== null) {
    const name = rcm[1];
    if (!name || SCRIPT_CONTROL_NAMES.has(name) || out.some((c) => c.name === name)) continue;
    let i = rcm.index + rcm[0].length;
    while (i < header.length && /\s/.test(header[i]!)) i += 1;
    if (header[i] !== '[') continue;
    const parsed = parseFunctionConstructorArgs(header, i + 1);
    if (!parsed) continue;
    out.push({
      name,
      paramsHeader: `(${parsed.params.join(', ')})`,
      body: parsed.body,
      bodyOffset: parsed.bodyOffset,
    });
  }
  // `Function.call(null, "cmd", "body")` / `Function.apply(null, ["cmd","body"])` / `Function.bind(...)()`.
  const fnCallApply = new RegExp(
    `[{,]\\s*([A-Za-z_$][\\w$]*)\\s*:\\s*(?:(?:globalThis|window|global)\\s*\\.\\s*)?Function\\s*\\.\\s*(call|apply|bind)\\s*\\(`,
    'g',
  );
  let fcam: RegExpExecArray | null;
  while ((fcam = fnCallApply.exec(header)) !== null) {
    const name = fcam[1];
    const kind = fcam[2];
    if (!name || SCRIPT_CONTROL_NAMES.has(name) || out.some((c) => c.name === name)) continue;
    let i = fcam.index + fcam[0].length;
    while (i < header.length && /\s/.test(header[i]!)) i += 1;
    // Skip thisArg.
    if (header[i] === '"' || header[i] === "'") {
      const q = header[i]!;
      i += 1;
      while (i < header.length && header[i] !== q) {
        if (header[i] === '\\') i += 1;
        i += 1;
      }
      i += 1;
    } else {
      while (i < header.length && header[i] !== ',' && header[i] !== ')') i += 1;
    }
    while (i < header.length && (header[i] === ',' || /\s/.test(header[i]!))) i += 1;
    let parsed: ReturnType<typeof parseFunctionConstructorArgs> = null;
    if (kind === 'apply') {
      if (header[i] !== '[') continue;
      parsed = parseFunctionConstructorArgs(header, i + 1);
    } else {
      parsed = parseFunctionConstructorArgs(header, i);
    }
    if (!parsed) continue;
    out.push({
      name,
      paramsHeader: `(${parsed.params.join(', ')})`,
      body: parsed.body,
      bodyOffset: parsed.bodyOffset,
    });
  }
  // `module.exports = { run: eval }` — treat as synthetic `eval(cmd)`.
  for (const em of header.matchAll(/[{,]\s*([A-Za-z_$][\w$]*)\s*:\s*eval\b/g)) {
    if (SCRIPT_CONTROL_NAMES.has(em[1]) || out.some((c) => c.name === em[1])) continue;
    out.push({
      name: em[1],
      paramsHeader: '(cmd)',
      body: 'eval(cmd)',
      bodyOffset: em.index + em[0].length - 4,
    });
  }
  return out;
}

/** Parse `Function(…)` / `AsyncFunction(…)` / `GeneratorFunction(…)` string args; last string is body. */
function parseFunctionConstructorArgs(
  text: string,
  openParenEnd: number,
): { params: string[]; body: string; bodyOffset: number } | null {
  let i = openParenEnd;
  while (i < text.length && /\s/.test(text[i]!)) i += 1;
  const strings: Array<{ value: string; offset: number }> = [];
  while (i < text.length) {
    const c = text[i]!;
    if (c === ')' || c === ']') break;
    if (c === ',' || /\s/.test(c)) {
      i += 1;
      continue;
    }
    if (c === '"' || c === "'") {
      const quote = c;
      const start = i + 1;
      i += 1;
      let value = '';
      while (i < text.length) {
        const ch = text[i]!;
        if (ch === '\\' && i + 1 < text.length) {
          const n = text[i + 1]!;
          value +=
            n === 'n' ? '\n' : n === 'r' ? '\r' : n === 't' ? '\t' : n === '\\' || n === '"' || n === "'" ? n : n;
          i += 2;
          continue;
        }
        if (ch === quote) {
          i += 1;
          break;
        }
        value += ch;
        i += 1;
      }
      strings.push({ value, offset: start });
      continue;
    }
    // Non-string arg (identifier) — skip until comma/paren/bracket.
    while (i < text.length && text[i] !== ',' && text[i] !== ')' && text[i] !== ']') i += 1;
  }
  if (!strings.length) return null;
  const body = strings[strings.length - 1]!;
  const params = strings
    .slice(0, -1)
    .map((s) => s.value.trim())
    .filter((p) => /^[A-Za-z_$][\w$]*$/.test(p));
  return { params: params.length ? params : ['cmd'], body: body.value, bodyOffset: body.offset };
}

/** Slice the expression after `=>` until a top-level `,` / `}` / `;` (object/assignment end). */
function sliceExpressionArrowBody(text: string, from: number): { text: string; offset: number } | null {
  let i = from;
  while (i < text.length && /\s/.test(text[i]!)) i += 1;
  if (i >= text.length || text[i] === '{') return null;
  const offset = i;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  for (; i < text.length; i++) {
    const c = text[i]!;
    if (c === '(') paren += 1;
    else if (c === ')') {
      if (paren === 0) break; // outer wrap: `((cmd) => body)`
      paren -= 1;
    } else if (c === '[') bracket += 1;
    else if (c === ']') {
      if (bracket === 0) break;
      bracket -= 1;
    } else if (c === '{') brace += 1;
    else if (c === '}') {
      if (brace === 0 && paren === 0 && bracket === 0) break;
      brace -= 1;
    } else if ((c === ',' || c === ';') && paren === 0 && bracket === 0 && brace === 0) break;
  }
  const body = text.slice(offset, i).trim();
  return body ? { text: body, offset } : null;
}

const SCRIPT_CONTROL_NAMES = new Set([
  'if',
  'else',
  'for',
  'while',
  'do',
  'switch',
  'catch',
  'with',
  'function',
  'class',
  'return',
  'throw',
  'try',
  'finally',
]);

/**
 * Local name of this file's default export, when it is a named function (`export default function run`,
 * `export { run as default }`, `export default run`). Anonymous defaults use the sentinel `default`.
 */
function scriptDefaultExportName(source: string): string | null {
  let m = /\bexport\s+default\s+(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(source);
  if (m) return m[1];
  if (/\bexport\s+default\s+(?:async\s+)?(?:function\b\s*\(|\(|[A-Za-z_$][\w$]*\s*=>)/.test(source)) return 'default';
  m = /\bexport\s*\{[^}]*\b([A-Za-z_$][\w$]*)\s+as\s+default\b/.exec(source);
  if (m) return m[1];
  m = /\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*;/.exec(source);
  if (m && !['async', 'function', 'class', 'abstract'].includes(m[1])) return m[1];
  // CommonJS whole-module: `module.exports = function run` / `module["exports"] = function`.
  m =
    /\bmodule\s*(?:\.\s*exports|\s*\[\s*['"]exports['"]\s*\])\s*=\s*(?:exports\s*=\s*)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(
      source,
    );
  if (m) return m[1];
  if (
    /\bmodule\s*(?:\.\s*exports|\s*\[\s*['"]exports['"]\s*\])\s*=\s*(?:exports\s*=\s*)?(?:async\s+)?(?:function\b\s*\(|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/.test(
      source,
    )
  ) {
    return 'default';
  }
  // TypeScript `export = function run` / `export = (cmd) =>`.
  m = /\bexport\s*=\s*(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(source);
  if (m) return m[1];
  if (/\bexport\s*=\s*(?:async\s+)?(?:function\b\s*\(|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/.test(source)) return 'default';
  return null;
}

/**
 * `const api = make()` / `let api = make()` where `make` is bound to a required module — treat
 * `api` as carrying that module's export shape for `api.run(...)`.
 */
function scriptFactoryInstancesIn(source: string, requires: Map<string, string>): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of source.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\(\s*\)/g)) {
    const mod = requires.get(m[2]);
    if (mod) out.set(m[1], mod);
  }
  return out;
}

/** Join `fromPath`'s directory with a relative `./` / `../` module spec into a posix path. */
function resolveRelativeModule(fromPath: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null;
  const dir = fromPath.includes('/') ? fromPath.slice(0, fromPath.lastIndexOf('/') + 1) : '';
  const joined = (dir + spec).replace(/\\/g, '/');
  const parts: string[] = [];
  for (const part of joined.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') parts.pop();
    else parts.push(part);
  }
  return parts.join('/');
}

/**
 * Local names bound from `require('./x')` / `import … from './x'`, mapped to a resolved posix path
 * (with and without `.js`/`.ts` so indexed functions match either form). Import renames
 * (`const { run: job }`, `import { run as job }`) also record local→original export aliases.
 */
function scriptRequiresIn(
  fromPath: string,
  source: string,
): { binds: Map<string, string>; aliases: Map<string, string> } {
  const binds = new Map<string, string>();
  const aliases = new Map<string, string>();
  const bind = (local: string, spec: string, original?: string) => {
    if (!local || !spec.startsWith('.')) return;
    const resolved = resolveRelativeModule(fromPath, spec);
    if (!resolved) return;
    binds.set(local, resolved);
    if (original && original !== local) aliases.set(local, original);
  };
  const bindDestructurePart = (part: string, spec: string) => {
    const trimmed = part.trim();
    if (!trimmed) return;
    // CJS rename: `{ run: job }` — property `run` bound to local `job`.
    const cjs = /^([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)$/.exec(trimmed);
    if (cjs) {
      bind(cjs[2], spec, cjs[1]);
      return;
    }
    // ESM rename: `{ run as job }`.
    const esm = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(trimmed);
    if (esm) {
      bind(esm[2], spec, esm[1]);
      return;
    }
    const name = trimmed.split(/\s+as\s+/).pop()?.trim();
    if (name && /^[A-Za-z_$][\w$]*$/.test(name)) bind(name, spec);
  };
  // Same-file string consts: relative paths for `require(mod)`, bare names for `require('./lib/' + name)`.
  const stringConsts = new Map<string, string>();
  for (const m of source.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*['"]([^'"]+)['"]/g)) {
    stringConsts.set(m[1], m[2]);
  }
  const requireSpec = (raw: string): string | null => {
    const expr = raw.trim();
    const lit = /^['"]([^'"]+)['"]$/.exec(expr);
    if (lit) return lit[1];
    const id = /^([A-Za-z_$][\w$]*)$/.exec(expr);
    if (id) {
      const v = stringConsts.get(id[1]);
      return v?.startsWith('.') ? v : null;
    }
    // ` './lib/' + name ` or ` "./" + 'danger' ` when every piece is a literal or known const.
    if (!expr.includes('+')) return null;
    const parts = expr.split('+').map((p) => p.trim());
    let joined = '';
    for (const part of parts) {
      const piece = /^['"]([^'"]*)['"]$/.exec(part);
      if (piece) {
        joined += piece[1];
        continue;
      }
      const ref = /^([A-Za-z_$][\w$]*)$/.exec(part);
      const fromConst = ref ? stringConsts.get(ref[1]) : undefined;
      // Concat pieces must be path segments, not alternate absolute modules.
      if (fromConst == null || /[\\/]/.test(fromConst)) return null;
      joined += fromConst;
    }
    return joined.startsWith('.') ? joined : null;
  };
  for (const m of source.matchAll(/\b(?:const|let|var)\s+\{\s*([^}]+)\s*\}\s*=\s*require\s*\(\s*([^)]+)\s*\)/g)) {
    const spec = requireSpec(m[2]);
    if (!spec) continue;
    for (const part of m[1].split(',')) bindDestructurePart(part, spec);
  }
  for (const m of source.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*([^)]+)\s*\)/g)) {
    const spec = requireSpec(m[2]);
    if (spec) bind(m[1], spec);
  }
  // TypeScript `import run = require("./danger")`.
  for (const m of source.matchAll(/\bimport\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g)) {
    bind(m[1], m[2]);
  }
  // `const run = await Promise.resolve(require("./danger"))` — same default-export bind.
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?Promise\s*\.\s*resolve\s*\(\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)\s*\)/g,
  )) {
    bind(m[1], m[2]);
  }
    // `Promise.resolve(require("./danger").run).then((f) => f(...))` — member then-param bind.
    for (const m of source.matchAll(
      /\bPromise\s*\.\s*resolve\s*\(\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\)\s*\.\s*then\s*\(\s*(?:async\s*)?(?:\(?\s*([A-Za-z_$][\w$]*)\s*\)?)\s*=>/g,
    )) {
      const required = resolveRelativeModule(fromPath, m[1]);
      if (!required || !m[3]) continue;
      binds.set(m[3], required);
      aliases.set(m[3], m[2]);
    }
    // `Promise.resolve(require("./danger")).then((run) => run(...))` — bind the then callback param.
  for (const m of source.matchAll(
    /\bPromise\s*\.\s*resolve\s*\(\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)\s*\)\s*\.\s*then\s*\(\s*(?:async\s*)?(?:\(?\s*([A-Za-z_$][\w$]*)\s*\)?)\s*=>/g,
  )) {
    if (m[2]) bind(m[2], m[1]);
  }
  for (const m of source.matchAll(/\bimport\s+\{\s*([^}]+)\s*\}\s*from\s*['"]([^'"]+)['"]/g)) {
    for (const part of m[1].split(',')) bindDestructurePart(part, m[2]);
  }
  for (const m of source.matchAll(/\bimport\s+(\*|[\w$]+)\s*(?:as\s+([\w$]+)\s+)?from\s*['"]([^'"]+)['"]/g)) {
    const local = m[1] === '*' ? m[2] : m[1];
    if (local) bind(local, m[3]);
  }
  // Dynamic `const m = await import('./x')` / `import('./x').then(...)` — same relative bind as require.
  // `const run = (await import("./danger")).default` / `await import("./danger").default`.
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\(?\s*(?:await\s+)?import\s*\(\s*['"](\.[^'"]+)['"]\s*\)\s*\)?\s*\.\s*default\b/g,
  )) {
    bind(m[1], m[2]);
  }
  for (const m of source.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?import\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g)) {
    bind(m[1], m[2]);
  }
  for (const m of source.matchAll(/\b(?:const|let|var)\s+\{\s*([^}]+)\s*\}\s*=\s*(?:await\s+)?import\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g)) {
    for (const part of m[1].split(',')) bindDestructurePart(part, m[2]);
  }
  // `const { run: job } = api` / `const { run } = api` — destructure from a required module object.
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+\{\s*([^}]+)\s*\}\s*=\s*([A-Za-z_$][\w$]*)\b/g,
  )) {
    const required = binds.get(m[2]);
    if (!required) continue;
    for (const part of m[1].split(',')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const cjs = /^([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)$/.exec(trimmed);
      const esm = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(trimmed);
      const bare = /^([A-Za-z_$][\w$]*)$/.exec(trimmed);
      if (cjs) {
        binds.set(cjs[2], required);
        if (cjs[1] !== cjs[2]) aliases.set(cjs[2], cjs[1]);
      } else if (esm) {
        binds.set(esm[2], required);
        if (esm[1] !== esm[2]) aliases.set(esm[2], esm[1]);
      } else if (bare) {
        binds.set(bare[1], required);
      }
    }
  }
  // `const r = api.run` — local alias of a required module's export.
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\b/g,
  )) {
    const required = binds.get(m[2]);
    if (!required) continue;
    binds.set(m[1], required);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // `const go = api["run"]` / `api['run']` — bracket member alias.
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]/g,
  )) {
    const required = binds.get(m[2]);
    if (!required) continue;
    binds.set(m[1], required);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // `const fns = [api.run]` — one-element array of a required module's export.
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\]/g,
  )) {
    const required = binds.get(m[2]);
    if (!required) continue;
    binds.set(m[1], required);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // `for (const f of [api.run])` — loop variable aliases the array element export.
  for (const m of source.matchAll(
    /\bfor\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+of\s+\[\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\]/g,
  )) {
    const required = binds.get(m[2]);
    if (!required) continue;
    binds.set(m[1], required);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  return { binds, aliases };
}

/**
 * `export { findUser } from './users'` / `export { run as job } from './users'` / `export * from` /
 * `module.exports = require('./users')` / `module.exports = { ...require('./users') }` →
 * export name → target module, plus rename aliases (`job` → `run`). Callers walk up to three hops.
 */
function scriptReexportsIn(
  fromPath: string,
  source: string,
): { targets: Map<string, string>; aliases: Map<string, string> } {
  const targets = new Map<string, string>();
  const aliases = new Map<string, string>();
  const dir = fromPath.includes('/') ? fromPath.slice(0, fromPath.lastIndexOf('/') + 1) : '';
  const resolveSpec = (spec: string): string | null => {
    if (!spec.startsWith('.')) return null;
    const joined = (dir + spec).replace(/\\/g, '/');
    const parts: string[] = [];
    for (const part of joined.split('/')) {
      if (!part || part === '.') continue;
      if (part === '..') parts.pop();
      else parts.push(part);
    }
    return parts.join('/');
  };
  for (const m of source.matchAll(/\bexport\s+\{\s*([^}]+)\s*\}\s*from\s*['"]([^'"]+)['"]/g)) {
    const target = resolveSpec(m[2]);
    if (!target) continue;
    for (const part of m[1].split(',')) {
      const bits = part.trim().split(/\s+as\s+/);
      const original = bits[0]?.trim();
      const exportedAs = (bits[1] ?? bits[0])?.trim();
      if (!exportedAs) continue;
      targets.set(exportedAs, target);
      if (original && original !== exportedAs && exportedAs !== 'default') aliases.set(exportedAs, original);
    }
  }
  // Star re-export: `export * from './danger'` (same `*` key as CJS `module.exports = require`).
  for (const m of source.matchAll(/\bexport\s+\*\s+from\s*['"]([^'"]+)['"]/g)) {
    const target = resolveSpec(m[1]);
    if (target) targets.set('*', target);
  }
  for (const m of source.matchAll(/\bmodule\.exports\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    const target = resolveSpec(m[1]);
    if (target) targets.set('*', target);
  }
  // Spread barrel: `module.exports = { ...require('./danger') }` (optionally with other keys).
  for (const m of source.matchAll(/\bmodule\.exports\s*=\s*\{[^}]*\.\.\.\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    const target = resolveSpec(m[1]);
    if (target) targets.set('*', target);
  }
  // Whole-module member as default: `module.exports = require('./core').run`.
  for (const m of source.matchAll(
    /\bmodule\s*\.\s*exports\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)/g,
  )) {
    const target = resolveSpec(m[1]);
    if (!target) continue;
    targets.set('default', target);
    if (m[2] !== 'default') aliases.set('default', m[2]);
  }
  // Whole-module named forward: `exports.job = require('./core')` (core is `module.exports = fn`).
  for (const m of source.matchAll(
    /\b(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*(?:;|$)/gm,
  )) {
    const target = resolveSpec(m[2]);
    if (!target) continue;
    targets.set(m[1], target);
    if (m[1] !== 'default') aliases.set(m[1], 'default');
  }
  // Member forward: `exports.job = require('./core').run` / `module.exports.job = require('./core').run`.
  for (const m of source.matchAll(
    /\b(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)/g,
  )) {
    const target = resolveSpec(m[2]);
    if (!target) continue;
    targets.set(m[1], target);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // Bracket member forward: `exports["job"] = require('./core').run`.
  for (const m of source.matchAll(
    /\b(?:module\s*\.\s*)?exports\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)/g,
  )) {
    const target = resolveSpec(m[2]);
    if (!target) continue;
    targets.set(m[1], target);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // Object-literal whole-module forward: `module.exports = { job: require('./core') }`.
  for (const m of source.matchAll(
    /[{,]\s*([A-Za-z_$][\w$]*)\s*:\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*(?=[,}])/g,
  )) {
    const target = resolveSpec(m[2]);
    if (!target) continue;
    targets.set(m[1], target);
    if (m[1] !== 'default') aliases.set(m[1], 'default');
  }
  // Object-literal forward: `module.exports = { job: require('./core').run }`.
  for (const m of source.matchAll(
    /[{,]\s*([A-Za-z_$][\w$]*)\s*:\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)/g,
  )) {
    const target = resolveSpec(m[2]);
    if (!target) continue;
    targets.set(m[1], target);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // Computed object-literal forward: `module.exports = { ["job"]: require('./core').run }`.
  for (const m of source.matchAll(
    /[{,]\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]\s*:\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)\s*\.\s*([A-Za-z_$][\w$]*)/g,
  )) {
    const target = resolveSpec(m[2]);
    if (!target) continue;
    targets.set(m[1], target);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // Bound module forward: `const core = require('./core'); exports.job = core.run`.
  const requireIdents = new Map<string, string>();
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  )) {
    requireIdents.set(m[1], m[2]);
  }
  for (const m of source.matchAll(
    /\b(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)/g,
  )) {
    const spec = requireIdents.get(m[2]);
    if (!spec) continue;
    const target = resolveSpec(spec);
    if (!target) continue;
    targets.set(m[1], target);
    if (m[3] !== m[1]) aliases.set(m[1], m[3]);
  }
  // Destructure rename then re-export: `const { run: job } = require('./core'); exports.job = job`.
  const destructureLocals = new Map<string, { spec: string; original: string }>();
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+\{\s*([^}]+)\s*\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  )) {
    for (const part of m[1].split(',')) {
      const bits = part.trim().split(/\s*:\s*/);
      const original = bits[0]?.trim();
      const local = (bits[1] ?? bits[0])?.trim();
      if (!original || !local || SCRIPT_CONTROL_NAMES.has(local)) continue;
      destructureLocals.set(local, { spec: m[2], original });
    }
  }
  for (const m of source.matchAll(
    /\b(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\b/g,
  )) {
    const info = destructureLocals.get(m[2]);
    if (!info || m[1] !== m[2]) continue;
    const target = resolveSpec(info.spec);
    if (!target) continue;
    targets.set(m[1], target);
    if (info.original !== m[1]) aliases.set(m[1], info.original);
  }
  return { targets, aliases };
}

/** Exact file match for a require/import specifier (with optional extension). */
function moduleFileMatches(fnPath: string, required: string): boolean {
  const a = fnPath.replace(/\\/g, '/');
  const b = required.replace(/\\/g, '/');
  if (a === b) return true;
  if (a === `${b}.js` || a === `${b}.ts` || a === `${b}.jsx` || a === `${b}.tsx` || a === `${b}.mjs` || a === `${b}.cjs`) return true;
  if (a === `${b}.py`) return true;
  if (a.replace(/\.(?:js|ts|jsx|tsx|mjs|cjs|py)$/, '') === b) return true;
  return false;
}

/** `require('./lib')` resolves to `lib/index.js` (or `lib/__init__.py`). */
function isIndexModule(fnPath: string, required: string): boolean {
  const a = fnPath.replace(/\\/g, '/');
  const b = required.replace(/\\/g, '/');
  return (
    a === `${b}/index.js` ||
    a === `${b}/index.ts` ||
    a === `${b}/index.mjs` ||
    a === `${b}/index.cjs` ||
    a === `${b}/__init__.py`
  );
}

/** Python package layout: util under introduction/, or any file under the package path. */
function modulePackageMatches(fnPath: string, required: string): boolean {
  if (moduleFileMatches(fnPath, required) || isIndexModule(fnPath, required)) return true;
  const a = fnPath.replace(/\\/g, '/');
  const b = required.replace(/\\/g, '/');
  return a === `${b}/__init__.py` || a.startsWith(`${b}/`);
}

/** Indexed function path matches a required module path with optional extension. */
function modulePathMatches(fnPath: string, required: string): boolean {
  return moduleFileMatches(fnPath, required) || isIndexModule(fnPath, required) || modulePackageMatches(fnPath, required);
}

/** Public names a Python module exports: `__all__` if set, else top-level `def` / `class` (no leading `_`). */
function pythonModuleExportNames(source: string): string[] {
  const all = /__all__\s*=\s*(?:\[([^\]]*)\]|\(([^\)]*)\))/.exec(source);
  if (all) {
    return [...(all[1] ?? all[2]).matchAll(/['"]([A-Za-z_]\w*)['"]/g)].map((m) => m[1]);
  }
  // Include `run = lambda ...` assigns among top-level exports when `__all__` is absent.
  const names: string[] = [];
  for (const m of source.matchAll(/^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/gm)) {
    if (!m[1].startsWith('_')) names.push(m[1]);
  }
  for (const m of source.matchAll(/^class\s+([A-Za-z_]\w*)\s*[:(]/gm)) {
    if (!m[1].startsWith('_')) names.push(m[1]);
  }
  for (const m of source.matchAll(/^([A-Za-z_]\w*)(?:\s*:\s*[^=]+?)?\s*=\s*lambda\b/gm)) {
    if (!m[1].startsWith('_')) names.push(m[1]);
  }
  return names;
}

/** Source text for a dotted/posix module path among known project files. */
function pythonModuleSource(modulePath: string, files: Record<string, string>): string | null {
  for (const [path, source] of Object.entries(files)) {
    if (languageOfPath(path) !== 'python') continue;
    if (moduleFileMatches(path, modulePath) || isIndexModule(path, modulePath)) return source;
  }
  return null;
}

/**
 * Python `from package.mod import name` / `from package.mod import *` / `import package.mod as alias`
 * → local name → module path. Star imports expand via `__all__` or top-level defs when `files` is set.
 */
function pythonImportsIn(fromPath: string, source: string, files: Record<string, string> = {}): Map<string, string> {
  const out = new Map<string, string>();
  const posix = fromPath.replace(/\\/g, '/');
  const dir = posix.includes('/') ? posix.slice(0, posix.lastIndexOf('/')) : '';
  const bind = (local: string, module: string) => {
    if (!local || !module) return;
    out.set(local, module.replace(/\./g, '/'));
  };
  const resolveRel = (mod: string): string | null => {
    if (!mod.startsWith('.')) return mod.replace(/\./g, '/');
    // Count leading dots: `.util` = sibling, `..pkg.util` = one level up, then package path.
    const leading = /^\.+/.exec(mod)?.[0].length ?? 0;
    const name = mod.slice(leading);
    if (!name) return null;
    let base = dir;
    for (let i = 1; i < leading; i++) {
      if (!base.includes('/')) {
        base = '';
        break;
      }
      base = base.slice(0, base.lastIndexOf('/'));
    }
    const rest = name.replace(/\./g, '/');
    return base ? `${base}/${rest}` : rest;
  };
  for (const m of source.matchAll(/^\s*from\s+(\.+[\w.]*|[\w.]+)\s+import\s+(.+)$/gm)) {
    const target = resolveRel(m[1]);
    if (!target) continue;
    for (const part of m[2].split(',')) {
      const bits = part.trim().split(/\s+as\s+/);
      const imported = bits[0]?.trim();
      const local = (bits[1] ?? bits[0])?.trim();
      if (!imported) continue;
      if (imported === '*') {
        const modSource = pythonModuleSource(target, files);
        if (!modSource) continue;
        for (const name of pythonModuleExportNames(modSource)) bind(name, target);
        continue;
      }
      if (!local) continue;
      bind(local, target);
    }
  }
  for (const m of source.matchAll(/^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?/gm)) {
    const mod = m[1];
    const local = m[2] ?? mod.split('.').pop()!;
    bind(local, mod.replace(/\./g, '/'));
  }
  return out;
}

/**
 * Package barrel re-exports: `from .util import command_out` / `from .util import *` or
 * `from introduction.util import command_out` inside `__init__.py` / a facade module.
 */
function pythonReexportsIn(fromPath: string, source: string, files: Record<string, string> = {}): Map<string, string> {
  const out = new Map<string, string>();
  const posix = fromPath.replace(/\\/g, '/');
  const dir = posix.includes('/') ? posix.slice(0, posix.lastIndexOf('/')) : '';
  const pkgDir = posix.endsWith('/__init__.py') ? dir : dir;
  const resolveMod = (mod: string): string | null => {
    if (!mod.startsWith('.')) return mod.replace(/\./g, '/');
    const leading = /^\.+/.exec(mod)?.[0].length ?? 0;
    const name = mod.slice(leading);
    if (!name) return null;
    let base = pkgDir;
    for (let i = 1; i < leading; i++) {
      if (!base.includes('/')) {
        base = '';
        break;
      }
      base = base.slice(0, base.lastIndexOf('/'));
    }
    const rest = name.replace(/\./g, '/');
    return base ? `${base}/${rest}` : rest;
  };
  for (const m of source.matchAll(/^\s*from\s+(\.+[\w.]*|[\w.]+)\s+import\s+(.+)$/gm)) {
    const target = resolveMod(m[1]);
    if (!target) continue;
    for (const part of m[2].split(',')) {
      const bits = part.trim().split(/\s+as\s+/);
      const imported = bits[0]?.trim();
      const exportedAs = (bits[1] ?? bits[0])?.trim();
      if (!imported) continue;
      if (imported === '*') {
        const modSource = pythonModuleSource(target, files);
        if (!modSource) continue;
        for (const name of pythonModuleExportNames(modSource)) out.set(name, target);
        continue;
      }
      if (!exportedAs || exportedAs === '*') continue;
      out.set(exportedAs, target);
    }
  }
  return out;
}

/** `this.method =`, `function Name`, class method, or `const Name = function|(` — the call name. */
function scriptFunctionName(
  header: string,
  exportAliases: Set<string> = new Set(['exports']),
  constStrings: Map<string, string> = new Map(),
): string | null {
  let m = /^\s*this\s*\.\s*([A-Za-z_$][\w$]*)\s*=/.exec(header);
  if (m) return m[1];
  // `exports.run =` / `??=` / `||=` / `&&=`, including expression-body bare-param arrows.
  m =
    /^\s*(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*(?:\?\?|\|\||&&)?=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.exec(
      header,
    );
  if (m) return m[1];
  // `const exp = module.exports; exp.run = function` / `exp.run = (cmd) =>`.
  m =
    /^\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.exec(
      header,
    );
  if (m && exportAliases.has(m[1]) && m[1] !== 'module' && m[1] !== 'this') return m[2];
  // Bracket property: `exports["run"] =` / `module.exports['run'] =`.
  m =
    /^\s*(?:module\s*\.\s*)?exports\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]\s*=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.exec(
      header,
    );
  if (m) return m[1];
  // `Object.defineProperty(exports, "run", { value: function` / `{ get() {` / `{ get: function`.
  m =
    /Object\s*\.\s*defineProperty\s*\(\s*(?:module\s*\.\s*)?exports\s*,\s*['"]([A-Za-z_$][\w$]*)['"]\s*,\s*\{[\s\S]*\b(?:value\s*:\s*(?:async\s+)?function\b|get\s*(?:\:|\())/.exec(
      header,
    );
  if (m) return m[1];
  // `new Proxy(_, { get() {` / `Proxy.revocable(_, { get() {` — universal get trap callable.
  if (
    /(?:new\s+Proxy|Proxy\s*\.\s*revocable)\s*\(/.test(header) &&
    /\bget\s*(?:\([^)]*\)\s*\{|:\s*function\b)/.test(header)
  ) {
    return PROXY_GET_CALLABLE;
  }
  // Computed bracket: `exports[k] = (cmd) => {` / `function` where `const k = "run"`.
  m =
    /^\s*(?:module\s*\.\s*)?exports\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.exec(
      header,
    );
  if (m) {
    const resolved = constStrings.get(m[1]);
    if (resolved) return resolved;
  }
  // Computed method shorthand: `{ [k](cmd) {` where `const k = "run"`.
  m = /[{,]\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*\([^;]*\)\s*\{\s*$/.exec(header);
  if (m) {
    const resolved = constStrings.get(m[1]);
    if (resolved) return resolved;
  }
  // Trailing object method inside a factory/export header: `module.exports = () => ({ run(cmd) {`.
  // Prefer the method name over treating the whole assignment as an anonymous default.
  m =
    /[{,]\s*(?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*#?\*?([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*\{\s*$/.exec(
      header,
    );
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  m =
    /[{,]\s*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?(?:function\b(?:\s+[A-Za-z_$][\w$]*)?\s*\([^)]*\)|\([^)]*\)\s*=>)\s*\{\s*$/.exec(
      header,
    );
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  // Whole-module CommonJS: `module.exports = function run` / `module["exports"] = function`.
  m =
    /^\s*module\s*(?:\.\s*exports|\s*\[\s*['"]exports['"]\s*\])\s*=\s*(?:exports\s*=\s*)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(
      header,
    );
  if (m) return m[1];
  if (
    /^\s*module\s*(?:\.\s*exports|\s*\[\s*['"]exports['"]\s*\])\s*=\s*(?:exports\s*=\s*)?(?:async\s+)?(?:function\b\s*\(|\()/.test(
      header,
    )
  )
    return 'default';
  // TypeScript export assignment: `export = function run` / anonymous / arrow.
  m = /^\s*export\s*=\s*(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(header);
  if (m) return m[1];
  if (/^\s*export\s*=\s*(?:async\s+)?(?:function\b\s*\(|\()/.test(header)) return 'default';
  // `export default function run` / anonymous `export default function (` / `export default (`.
  m = /^\s*export\s+default\s+(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(header);
  if (m) return m[1];
  if (/^\s*export\s+default\s+(?:async\s+)?(?:function\b\s*\(|\()/.test(header)) return 'default';
  m = /^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(header);
  if (m) return m[1];
  // Nested: `return function run(cmd) {`.
  m = /^\s*return\s+(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(header);
  if (m) return m[1];
  m =
    /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.exec(
      header,
    );
  if (m) return m[1];
  // Class field / reassignment: `run = (cmd) => {` / `run ??= function` / `run ||= (cmd) =>`.
  m =
    /^\s*(?!(?:const|let|var|export|module|async|function)\b)([A-Za-z_$][\w$]*)\s*(?:\?\?|\|\||&&)?=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.exec(
      header,
    );
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  m = /^\s*[A-Za-z_$][\w$]*\s*\.\s*prototype\s*\.\s*([A-Za-z_$][\w$]*)\s*=/.exec(header);
  if (m) return m[1];
  // Object literal arrow / method property: `run: (cmd) => {`, `run: async function (cmd) {`.
  // Also nested in `module.exports = { run: (cmd) => {` (header includes the assignment).
  m =
    /(?:^|[{,])\s*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?(?:function\b(?:\s+[A-Za-z_$][\w$]*)?\s*\([^)]*\)|\([^)]*\)\s*=>)\s*\{?\s*$/.exec(
      header,
    );
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  m = /^\s*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>)/.exec(header);
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  // Computed object property header: `{ ["run"]: (cmd) => {`.
  m =
    /(?:^|[{,])\s*\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]\s*:\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>)/.exec(
      header,
    );
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  // Private method: `#run(cmd) {`.
  m = /(?:^|[{,;])\s*#([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*\{\s*$/.exec(header);
  if (m) return m[1];
  m = /^\s*#([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*\{/.exec(header);
  if (m) return m[1];
  // Class / object method shorthand: `getById(id) {`, `async save(row) {`, `private foo() {`.
  // Also nested in `module.exports = { run(cmd) {` / `*run(cmd) {` / `#run(cmd) {` and getters.
  m =
    /(?:^|[{,])\s*(?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*#?\*?([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*\{\s*$/.exec(
      header,
    );
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  m =
    /^\s*(?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*#?\*?([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*\{/.exec(
      header,
    );
  if (m && !SCRIPT_CONTROL_NAMES.has(m[1])) return m[1];
  return null;
}

/**
 * Python named `def` / `async def` functions for the Phase 2 cross-file MVP. Class methods are
 * indexed by bare name when unique; enclosing class name sets `FunctionRef.owner`.
 */
function pythonFunctionsIn(path: string, language: ScanLanguage, statements: readonly Statement[]): FunctionRef[] {
  const typeNames = typeNamesOf(statements);
  const out: FunctionRef[] = [];
  let synthetic = -1;
  for (let hi = 0; hi < statements.length; hi++) {
    const header = statements[hi]!;
    if (header.opens !== undefined) {
      const name = pythonFunctionName(header.text);
      if (!name) continue;
      const scope = header.opens;
      const tokens = meaningfulTokens(tokenize(header.text, language, { fragment: true }));
      // Instance/class methods: drop `self`/`cls` so call arity and seed index match `obj.m(arg)`.
      const rawParams = parametersOf(tokens, language).map((p) => p.name);
      const params =
        rawParams[0] === 'self' || rawParams[0] === 'cls' ? rawParams.slice(1) : rawParams;
      const body = statements.filter((s) => s !== header && s.scope === scope);
      // `@property` / `@cached_property` that returns a callable — callers invoke the return value.
      const prev = hi > 0 ? statements[hi - 1]!.text.trim() : '';
      if (/^@(?:cached_)?property\b/.test(prev)) {
        const returned = pythonPropertyReturnedCallable(body, statements);
        if (returned) {
          const fnScope = synthetic--;
          out.push({
            id: `${path}#${fnScope}`,
            path,
            language,
            name,
            owner: ownerFromTypes(header, typeNames),
            params: returned.params,
            scope: fnScope,
            header,
            body: returned.body.map((s) => ({ ...s, scope: fnScope })),
            fileStatements: statements as Statement[],
          });
          continue;
        }
      }
      out.push({
        id: `${path}#${scope}`,
        path,
        language,
        name,
        owner: ownerFromTypes(header, typeNames),
        params,
        scope,
        header,
        body,
        fileStatements: statements as Statement[],
      });
      continue;
    }
    // `run = lambda cmd: subprocess.Popen(cmd, shell=True)` — expression-body callable.
    for (const callable of pythonLambdaCallables(header.text)) {
      const scope = synthetic--;
      const bodyText = callable.body.endsWith('\n') ? callable.body : `${callable.body}\n`;
      const start = header.start + callable.bodyOffset;
      const body: Statement = {
        text: bodyText,
        start,
        end: start + bodyText.length,
        line: header.line,
        scope,
      };
      out.push({
        id: `${path}#${scope}`,
        path,
        language,
        name: callable.name,
        owner: ownerFromTypes(header, typeNames),
        params: callable.params,
        scope,
        header,
        body: [body],
        fileStatements: statements as Statement[],
      });
    }
  }
  return out;
}

/** Body of a `@property` that returns a callable: `return lambda cmd: …` or `return go`. */
function pythonPropertyReturnedCallable(
  body: readonly Statement[],
  fileStatements: readonly Statement[],
): { params: string[]; body: Statement[] } | null {
  for (const statement of body) {
    const text = statement.text.trim();
    const lam = /^return\s+lambda\s+([^:]+):\s*(.+)$/.exec(text);
    if (lam) {
      const params = lam[1]
        .split(',')
        .map((p) => p.trim().split('=')[0]!.trim())
        .filter((p) => p && /^[A-Za-z_]\w*$/.test(p));
      const rhs = lam[2].trim();
      const bodyText = rhs.endsWith('\n') ? rhs : `${rhs}\n`;
      return {
        params,
        body: [{ text: bodyText, start: statement.start, end: statement.end, line: statement.line, scope: -1 }],
      };
    }
    const ret = /^return\s+([A-Za-z_]\w*)\s*$/.exec(text);
    if (ret) {
      const nested = fileStatements.find(
        (s) => s.opens !== undefined && pythonFunctionName(s.text) === ret[1],
      );
      if (!nested || nested.opens === undefined) continue;
      const tokens = meaningfulTokens(tokenize(nested.text, 'python', { fragment: true }));
      const raw = parametersOf(tokens, 'python').map((p) => p.name);
      const params = raw[0] === 'self' || raw[0] === 'cls' ? raw.slice(1) : raw;
      return {
        params,
        body: fileStatements.filter((s) => s !== nested && s.scope === nested.opens),
      };
    }
  }
  return null;
}

/** `run = lambda cmd: expr` / `run: Callable = lambda cmd: expr`. */
function pythonLambdaCallables(
  header: string,
): Array<{ name: string; params: string[]; body: string; bodyOffset: number }> {
  const out: Array<{ name: string; params: string[]; body: string; bodyOffset: number }> = [];
  const push = (name: string, paramStr: string, body: string, bodyOffset: number) => {
    const params = paramStr
      .split(',')
      .map((p) => p.trim().split('=')[0]!.trim())
      .filter((p) => p && /^[A-Za-z_]\w*$/.test(p));
    out.push({ name, params, body: body.trim(), bodyOffset });
  };
  const re = /^([A-Za-z_]\w*)(?:\s*:\s*[^=]+?)?\s*=\s*lambda\s+([^:]+):\s*(.+)$/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(header)) !== null) {
    push(m[1], m[2], m[3], m.index + m[0].length - m[3].length);
  }
  // `SimpleNamespace(run=lambda cmd: os.system(cmd))` / call kwargs (not bare assigns).
  const kw = /(?<=\()\s*([A-Za-z_]\w*)\s*=\s*lambda\s+([^:]+):\s*(.+?)(?=\s*[),])/g;
  while ((m = kw.exec(header)) !== null) {
    if (out.some((c) => c.name === m![1])) continue;
    push(m[1], m[2], m[3], m.index + m[0].length - m[3].length);
  }
  return out;
}

/** `const k = "run"` / `let k = 'run'` — local names bound to string literals. */
function scriptConstStringBinds(source: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of source.matchAll(
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*['"]([A-Za-z_$][\w$]*)['"]\s*;?/g,
  )) {
    out.set(m[1], m[2]);
  }
  return out;
}

/**
 * Factories that return a named callable: `def make(): return run` / `return partial(run)`,
 * `module.exports = () => run`, `exports.make = () => run`.
 */
function factoryReturnedCallables(source: string): Map<string, string> {
  const out = new Map<string, string>();
  // `return os.system` / `return partial(os.system)` / `return functools.partial(os.system)`.
  for (const m of source.matchAll(
    /\bdef\s+([A-Za-z_]\w*)\s*\([^)]*\):(?:[^\n]*\n)(?:[ \t]+[^\n]*\n)*?[ \t]+return\s+(?:(?:functools\s*\.\s*)?partial(?:method)?\s*\(\s*)?(os\s*\.\s*system|subprocess\s*\.\s*(?:call|run|Popen)|[A-Za-z_]\w*)\s*\)?/g,
  )) {
    const returned = m[2].replace(/\s+/g, '');
    if (m[1] !== returned) out.set(m[1], returned);
  }
  for (const m of source.matchAll(
    /\b(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(\s*\)\s*=>\s*([A-Za-z_$][\w$]*)\s*;?/g,
  )) {
    if (m[1] !== m[2]) out.set(m[1], m[2]);
  }
  for (const m of source.matchAll(
    /\bmodule\s*\.\s*exports\s*=\s*(?:async\s+)?\(\s*\)\s*=>\s*([A-Za-z_$][\w$]*)\s*;?/g,
  )) {
    out.set('default', m[1]);
  }
  for (const m of source.matchAll(
    /\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[^}]*\breturn\s+([A-Za-z_$][\w$]*)\s*;?[^}]*\}/g,
  )) {
    if (m[1] !== m[2]) out.set(m[1], m[2]);
  }
  // `function make() { return function run(cmd) {` / `module.exports = function make() { return function run`.
  for (const m of source.matchAll(
    /\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[\s\S]*?\breturn\s+function\s+([A-Za-z_$][\w$]*)\s*\(/g,
  )) {
    if (m[1] !== m[2]) out.set(m[1], m[2]);
  }
  for (const m of source.matchAll(
    /\bmodule\s*\.\s*exports\s*=\s*function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[\s\S]*?\breturn\s+function\s+([A-Za-z_$][\w$]*)\s*\(/g,
  )) {
    out.set(m[1], m[2]);
    out.set('default', m[2]);
  }
  for (const m of source.matchAll(
    /\bmodule\s*\.\s*exports\s*=\s*function\s*\([^)]*\)\s*\{[\s\S]*?\breturn\s+function\s+([A-Za-z_$][\w$]*)\s*\(/g,
  )) {
    out.set('default', m[1]);
  }
  return out;
}

/**
 * Scope id → class/type name for owner typing on script/Python methods.
 * Phase 1 JS/Python splitters set `opens` but often omit `opensKind`/`opensName`, so class headers
 * are also recognized from source text (`class Danger {` / `class Danger:`).
 */
function typeNamesOf(statements: readonly Statement[]): Map<number, string> {
  const typeNames = new Map<number, string>();
  for (const s of statements) {
    if (s.opens === undefined) continue;
    if (s.opensKind === 'type' && s.opensName) {
      typeNames.set(s.opens, s.opensName);
      continue;
    }
    const named =
      /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b/.exec(s.text) ??
      /^\s*class\s+([A-Za-z_]\w*)\s*[:(]/.exec(s.text);
    if (named) typeNames.set(s.opens, named[1]);
  }
  return typeNames;
}

/** Innermost enclosing type name (class), matching JVM/Go owner resolution. */
function ownerFromTypes(header: Statement, typeNames: Map<number, string>): string | null {
  return [header.scope, ...(header.enclosing ?? [])].map((id) => typeNames.get(id)).find(Boolean) ?? null;
}

/** `def name(` or `async def name(` — the name a call would use. */
function pythonFunctionName(header: string): string | null {
  const m = /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/.exec(header);
  return m?.[1] ?? null;
}

/** `r = Runner(...)` — local variable holding a class instance (capitalised callee heuristic). */
function pythonInstancesIn(source: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of source.matchAll(/^\s*([A-Za-z_]\w*)\s*=\s*([A-Z][A-Za-z_]\w*)\s*\(/gm)) {
    out.set(m[1], m[2]);
  }
  return out;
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
export function callsIn(statement: Statement, language?: ScanLanguage): Array<{ name: string; qualifier: string | null; args: string[] }> {
  // Phase 1b statements carry file-absolute tokens; JS/TS often tokenise the statement text alone.
  const fromFragment = !(statement.tokens && statement.tokens.length) && !!language;
  const tokens = fromFragment
    ? meaningfulTokens(tokenize(statement.text, language!, { fragment: true }))
    : (statement.tokens ?? []);
  const base = fromFragment ? 0 : statement.start;
  const argText = (from: number, to: number) => statement.text.slice(tokens[from].start - base, tokens[to].end - base);
  const calls: Array<{ name: string; qualifier: string | null; args: string[] }> = [];
  const isPunct = (k: number, v: string) => tokens[k]?.type === 'punct' && tokens[k].value === v;
  const member = (k: number) => tokens[k]?.type === 'punct' && ['.', '->', '?->', '::', '?.', '&.'].includes(tokens[k].value);
  const parseArgList = (openParen: number): { args: string[]; end: number } | null => {
    let depth = 0;
    let start = openParen + 1;
    const args: string[] = [];
    for (let n = openParen; n < tokens.length; n++) {
      const v = tokens[n];
      if (v.type !== 'punct') continue;
      if (['(', '[', '{'].includes(v.value)) depth += 1;
      else if ([')', ']', '}'].includes(v.value)) {
        depth -= 1;
        if (depth === 0) {
          if (n > start) args.push(argText(start, n - 1));
          return { args, end: n };
        }
      } else if (v.value === ',' && depth === 1) {
        args.push(argText(start, n - 1));
        start = n + 1;
      }
    }
    return null;
  };

  // Python listcomp / genexp: `[run(c) for c in [expr]]` / `(run(c) for c in [expr])`.
  {
    const lc =
      /[\[(]\s*([A-Za-z_]\w*)(?:\s*\.\s*([A-Za-z_]\w*))?\s*\(\s*([A-Za-z_]\w*)\s*\)\s+for\s+\3\s+in\s+\[([^\]]+)\]/.exec(
        statement.text,
      );
    if (lc) {
      const inner = lc[4].trim();
      if (lc[2]) calls.push({ name: lc[2], qualifier: lc[1], args: [inner] });
      else calls.push({ name: lc[1], qualifier: null, args: [inner] });
    }
  }
  // `for await (const c of [expr]) api.run(c)` / `for (const c of [expr]) api.run(c)`.
  {
    const fa =
      /\bfor\s+(?:await\s+)?\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+of\s+\[([^\]]+)\]\s*\)\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(\s*\1\s*\)/.exec(
        statement.text,
      );
    if (fa) calls.push({ name: fa[4], qualifier: fa[3], args: [fa[2].trim()] });
  }

  // Bracket member calls: `api["run"](cmd)` / `(api)["run"](cmd)` / `fns[0](cmd)` / `api?.["run"]?.(cmd)`.
  for (let k = 0; k < tokens.length; k++) {
    let recvName: string | null = null;
    let i = k;
    if (tokens[k]?.type === 'identifier') {
      recvName = tokens[k].value;
      i = k + 1;
      // Optional chain before bracket: `api?.[`
      if (isPunct(i, '?') && isPunct(i + 1, '.')) i += 2;
    } else if (isPunct(k, '(') && tokens[k + 1]?.type === 'identifier' && isPunct(k + 2, ')')) {
      // `(api)["run"]`
      recvName = tokens[k + 1].value;
      i = k + 3;
    } else continue;
    if (!isPunct(i, '[')) continue;
    const key = tokens[i + 1];
    if (!key || (key.type !== 'string' && key.type !== 'identifier' && key.type !== 'number')) continue;
    if (!isPunct(i + 2, ']')) continue;
    let open = i + 3;
    // Optional call: `["run"]?.(cmd)`
    if (isPunct(open, '?') && isPunct(open + 1, '.')) open += 2;
    if (!isPunct(open, '(')) continue;
    const parsed = parseArgList(open);
    if (!parsed || !recvName) continue;
    // `fns[0](cmd)` where `const fns = [api.run]` — invoke the array alias as a bare local.
    if (key.type === 'number' && key.value === '0') {
      calls.push({ name: recvName, qualifier: null, args: parsed.args });
      k = parsed.end;
      continue;
    }
    const name = key.type === 'string' ? key.value.slice(1, -1) : key.value;
    if (!name || !/^[A-Za-z_$][\w$]*$/.test(name)) continue;
    calls.push({ name, qualifier: recvName, args: parsed.args });
    k = parsed.end;
  }

  // Comma-operator / paren-wrapped member: `(0, api.run)(cmd)` / `(api?.run)(cmd)`.
  for (let k = 0; k < tokens.length; k++) {
    if (!isPunct(k, ')') || !isPunct(k + 1, '(')) continue;
    if (tokens[k - 1]?.type !== 'identifier' || !isPunct(k - 2, '.')) continue;
    let recvAt = k - 3;
    if (tokens[recvAt]?.type === 'punct' && tokens[recvAt].value === '?') recvAt -= 1;
    if (tokens[recvAt]?.type !== 'identifier' && tokens[recvAt]?.type !== 'keyword') continue;
    const parsed = parseArgList(k + 1);
    if (!parsed) continue;
    calls.push({
      name: tokens[k - 1].value,
      qualifier: tokens[recvAt].value,
      args: parsed.args,
    });
    k = parsed.end;
  }

  // One-element array then index-invoke: `[api.run][0](cmd)` / `[run][0](cmd)`.
  for (let k = 0; k < tokens.length; k++) {
    if (!isPunct(k, '[')) continue;
    let name: string | null = null;
    let qual: string | null = null;
    let after = -1;
    if (
      tokens[k + 1]?.type === 'identifier' &&
      isPunct(k + 2, '.') &&
      tokens[k + 3]?.type === 'identifier' &&
      isPunct(k + 4, ']')
    ) {
      qual = tokens[k + 1].value;
      name = tokens[k + 3].value;
      after = k + 4;
    } else if (tokens[k + 1]?.type === 'identifier' && isPunct(k + 2, ']')) {
      name = tokens[k + 1].value;
      after = k + 2;
    }
    if (!name || after < 0) continue;
    if (!isPunct(after + 1, '[')) continue;
    const idx = tokens[after + 2];
    if (!idx || (idx.type !== 'number' && idx.type !== 'string')) continue;
    if (!isPunct(after + 3, ']')) continue;
    let open = after + 4;
    if (isPunct(open, '?') && isPunct(open + 1, '.')) open += 2;
    if (!isPunct(open, '(')) continue;
    const parsed = parseArgList(open);
    if (!parsed) continue;
    calls.push({ name, qualifier: qual, args: parsed.args });
    k = parsed.end;
  }

  // Logic fallback then call: `(None or run)(cmd)` / `(api.run || void 0)(cmd)`.
  // Tokenizer emits `||` / `&&` / `??` as two single-char puncts.
  const logicOpStart = (rightmost: number): number | null => {
    const t = tokens[rightmost];
    if (!t) return null;
    if (t.type === 'keyword' && (t.value === 'or' || t.value === 'and')) return rightmost;
    if (t.type === 'punct' && (t.value === '||' || t.value === '&&' || t.value === '??')) return rightmost;
    if (t.type === 'punct' && t.value === '|' && isPunct(rightmost - 1, '|')) return rightmost - 1;
    if (t.type === 'punct' && t.value === '&' && isPunct(rightmost - 1, '&')) return rightmost - 1;
    if (t.type === 'punct' && t.value === '?' && isPunct(rightmost - 1, '?')) return rightmost - 1;
    return null;
  };
  const readCallableAt = (end: number): { name: string; qual: string | null; before: number } | null => {
    if (tokens[end]?.type !== 'identifier') return null;
    if (isPunct(end - 1, '.')) {
      let recvAt = end - 2;
      if (tokens[recvAt]?.type === 'punct' && tokens[recvAt].value === '?') recvAt -= 1;
      if (tokens[recvAt]?.type !== 'identifier' && tokens[recvAt]?.type !== 'keyword') return null;
      return { name: tokens[end].value, qual: tokens[recvAt].value, before: recvAt - 1 };
    }
    return { name: tokens[end].value, qual: null, before: end - 1 };
  };
  const inertRhs = (end: number): number | null => {
    // Returns index just before an inert RHS (`void 0` / `null` / `undefined`), else null.
    if (tokens[end]?.type === 'number') {
      if (tokens[end - 1]?.type === 'keyword' && tokens[end - 1].value === 'void') return end - 2;
      return null;
    }
    if (tokens[end]?.type === 'identifier' && (tokens[end].value === 'null' || tokens[end].value === 'undefined')) {
      return end - 1;
    }
    return null;
  };
  for (let k = 0; k < tokens.length; k++) {
    if (!isPunct(k, ')') || !isPunct(k + 1, '(')) continue;
    let name: string | null = null;
    let qual: string | null = null;

    // LHS callable with inert RHS first: `(api.run || void 0)(cmd)` / `(run ?? null)(cmd)`.
    // Prefer this over treating `null`/`undefined` as the RHS callable.
    const beforeInert = inertRhs(k - 1);
    if (beforeInert != null) {
      const op = logicOpStart(beforeInert);
      if (op != null) {
        const lhs = readCallableAt(op - 1);
        if (lhs) {
          name = lhs.name;
          qual = lhs.qual;
        }
      }
    }
    // RHS callable: `(None or run)(cmd)` / `(x and api.run)(cmd)`.
    if (!name) {
      const rhs = readCallableAt(k - 1);
      if (rhs && rhs.name !== 'null' && rhs.name !== 'undefined' && logicOpStart(rhs.before) != null) {
        name = rhs.name;
        qual = rhs.qual;
      }
    }
    if (!name) continue;
    const parsed = parseArgList(k + 1);
    if (!parsed) continue;
    calls.push({ name, qualifier: qual, args: parsed.args });
    k = parsed.end;
  }

  // Tagged template: `run\`x${cmd}\`` — strings array plus embeds as call args.
  for (let k = 0; k < tokens.length; k++) {
    if (tokens[k]?.type !== 'identifier' || NOT_CALLS.has(tokens[k].value)) continue;
    const tag = tokens[k + 1];
    if (tag?.type !== 'string' || !tag.value.startsWith('`')) continue;
    const embeds = [...tag.value.matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1]!.trim()).filter(Boolean);
    if (!embeds.length) continue;
    calls.push({ name: tokens[k].value, qualifier: null, args: ['``', ...embeds] });
  }

  // Walrus then call: `(f := run)(cmd)` (tokenizer splits `:=` as `:` `=`).
  for (let k = 0; k < tokens.length; k++) {
    if (tokens[k]?.type !== 'identifier') continue;
    if (!(isPunct(k + 1, ':') && isPunct(k + 2, '='))) continue;
    const rhs = tokens[k + 3];
    if (rhs?.type !== 'identifier') continue;
    if (!(isPunct(k + 4, ')') && isPunct(k + 5, '('))) continue;
    const parsed = parseArgList(k + 5);
    if (!parsed) continue;
    calls.push({ name: rhs.value, qualifier: null, args: parsed.args });
    k = parsed.end;
  }

  // Optional calls: `run?.(cmd)` / `api?.run?.(cmd)` / `api.run.call?.(null, cmd)`.
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'identifier' || NOT_CALLS.has(t.value)) continue;
    if (!(isPunct(k + 1, '?') && isPunct(k + 2, '.') && isPunct(k + 3, '('))) continue;
    const parsed = parseArgList(k + 3);
    if (!parsed) continue;
    let qualifier: string | null = null;
    if (tokens[k - 1]?.type === 'punct' && tokens[k - 1].value === '.') {
      const parts: string[] = [];
      let i = k - 1;
      while (tokens[i]?.type === 'punct' && tokens[i].value === '.') {
        let recvAt = i - 1;
        if (tokens[recvAt]?.type === 'punct' && tokens[recvAt].value === '?') recvAt -= 1;
        if (tokens[recvAt]?.type !== 'identifier' && tokens[recvAt]?.type !== 'keyword') break;
        parts.unshift(tokens[recvAt].value);
        i = recvAt - 1;
      }
      qualifier = parts.length ? parts.join('.') : EXPRESSION_RECEIVER;
    }
    calls.push({ name: t.value, qualifier, args: parsed.args });
    // `api.run.call?.(null, cmd)` / `api.run.apply?.(null, [cmd])`.
    if ((t.value === 'call' || t.value === 'apply') && qualifier && parsed.args.length >= 2) {
      const parts = qualifier.split('.');
      const fnName = parts.pop()!;
      const fnQual = parts.length ? parts.join('.') : null;
      if (t.value === 'call') {
        calls.push({ name: fnName, qualifier: fnQual, args: parsed.args.slice(1) });
      } else {
        const arr = parsed.args[1].trim();
        if (arr.startsWith('[') && arr.endsWith(']')) {
          const inner = arr.slice(1, -1).trim();
          if (inner) calls.push({ name: fnName, qualifier: fnQual, args: [inner] });
        }
      }
    }
    k = parsed.end;
  }

  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    // `mod.default(` — `default` is a keyword token but a legal property name.
    const keywordProp =
      t.type === 'keyword' && isPunct(k - 1, '.') && /^[A-Za-z_$][\w$]*$/.test(t.value);
    if ((t.type !== 'identifier' && !keywordProp) || !isPunct(k + 1, '(') || NOT_CALLS.has(t.value)) continue;
    // `new Runner(cmd)` → call constructor on Runner (not a plain Runner(…) invoke).
    if (tokens[k - 1]?.type === 'keyword' && tokens[k - 1].value === 'new') {
      const constructed = parseArgList(k + 1);
      if (constructed) {
        calls.push({ name: 'constructor', qualifier: t.value, args: constructed.args });
        k = constructed.end;
      }
      continue;
    }
    if (tokens[k - 1]?.type === 'keyword' && tokens[k - 1].value === 'function') continue;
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
          if (n > start) args.push(argText(start, n - 1));
          end = n;
          break;
        }
      } else if (v.value === ',' && depth === 1) {
        args.push(argText(start, n - 1));
        start = n + 1;
      }
    }
    if (end < 0) {
      // JavaScript: `obj.method(a, b, (err) => {` — the Phase 1 splitter opens the callback body
      // before the call's closing `)`, so the header still names the call and its arguments.
      if (!(language && isScriptLanguage(language) && depth > 0)) continue;
      if (start < tokens.length) {
        let to = tokens.length - 1;
        while (to >= start && tokens[to].type === 'punct' && ['{', '>', '='].includes(tokens[to].value)) to -= 1;
        if (to >= start) args.push(argText(start, to));
      }
      if (!args.length) continue;
    }
    // Multi-segment receivers for `.` chains: `introduction.util.command_out` → qualifier
    // `introduction.util` (not just `util`). Skips optional-chain `?` in `?.` and private `#`.
    // Other member ops stay single-segment.
    let qualifier: string | null = null;
    let memberAt = k - 1;
    // `this.#run(` — `#` sits between `.` and the method name.
    if (isPunct(memberAt, '#')) memberAt -= 1;
    if (tokens[memberAt]?.type === 'punct' && tokens[memberAt].value === '.') {
      const parts: string[] = [];
      let i = memberAt;
      while (tokens[i]?.type === 'punct' && tokens[i].value === '.') {
        let recvAt = i - 1;
        if (tokens[recvAt]?.type === 'punct' && tokens[recvAt].value === '?') recvAt -= 1;
        if (tokens[recvAt]?.type === 'punct' && tokens[recvAt].value === '#') recvAt -= 1;
        if (tokens[recvAt]?.type !== 'identifier' && tokens[recvAt]?.type !== 'keyword') break;
        parts.unshift(tokens[recvAt].value);
        i = recvAt - 1;
      }
      qualifier = parts.length ? parts.join('.') : EXPRESSION_RECEIVER;
    } else if (member(memberAt)) {
      let recvAt = memberAt - 1;
      if (tokens[recvAt]?.type === 'punct' && tokens[recvAt].value === '?') recvAt -= 1;
      if (tokens[recvAt]?.type === 'punct' && tokens[recvAt].value === '#') recvAt -= 1;
      qualifier =
        tokens[recvAt]?.type === 'identifier' || tokens[recvAt]?.type === 'keyword'
          ? tokens[recvAt].value
          : EXPRESSION_RECEIVER;
    }
    calls.push({ name: t.value, qualifier, args });
    // `api.get("run")(cmd)` / `API.get("run")(cmd)` — map/dict get then invoke.
    if (t.value === 'get' && qualifier && qualifier !== 'Reflect' && end >= 0 && isPunct(end + 1, '(') && args.length === 1) {
      const keyLit = /^['"]([A-Za-z_$][\w$]*)['"]$/.exec(args[0].trim());
      if (keyLit) {
        const invoked = parseArgList(end + 1);
        if (invoked) {
          calls.push({ name: keyLit[1], qualifier, args: invoked.args });
          k = invoked.end;
          continue;
        }
      }
    }
    // `cast(Callable, run)(cmd)` — typing.cast then immediate invoke.
    if (t.value === 'cast' && !qualifier && end >= 0 && args.length === 2 && isPunct(end + 1, '(')) {
      const target = args[1].trim();
      const invoked = parseArgList(end + 1);
      if (invoked) {
        const dotted = /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(target);
        if (dotted) {
          calls.push({ name: dotted[2], qualifier: dotted[1], args: invoked.args });
          k = invoked.end;
          continue;
        }
        if (/^[A-Za-z_]\w*$/.test(target)) {
          calls.push({ name: target, qualifier: null, args: invoked.args });
          k = invoked.end;
          continue;
        }
      }
    }
    // Python `operator.call(run, cmd)` / bare `call(run, cmd)`.
    if (t.value === 'call' && (!qualifier || qualifier === 'operator') && args.length >= 1) {
      const target = args[0].trim();
      const dotted = /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(target);
      if (dotted) {
        calls.push({ name: dotted[2], qualifier: dotted[1], args: args.slice(1) });
      } else if (/^[A-Za-z_]\w*$/.test(target)) {
        calls.push({ name: target, qualifier: null, args: args.slice(1) });
      }
    }
    // `Reflect.construct(Runner, [cmd])` → constructor(cmd) on Runner.
    if (t.value === 'construct' && qualifier === 'Reflect' && args.length >= 2) {
      const ctor = args[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(ctor)) {
        const arr = args[1].trim();
        if (arr.startsWith('[') && arr.endsWith(']')) {
          const inner = arr.slice(1, -1);
          const constructArgs: string[] = [];
          let depthC = 0;
          let startC = 0;
          for (let i = 0; i < inner.length; i++) {
            const c = inner[i]!;
            if (c === '(' || c === '[' || c === '{') depthC += 1;
            else if (c === ')' || c === ']' || c === '}') depthC -= 1;
            else if (c === ',' && depthC === 0) {
              constructArgs.push(inner.slice(startC, i).trim());
              startC = i + 1;
            }
          }
          const lastC = inner.slice(startC).trim();
          if (lastC) constructArgs.push(lastC);
          if (constructArgs.length) {
            calls.push({ name: 'constructor', qualifier: ctor, args: constructArgs });
          }
        }
      }
    }
    // `run.call(null, cmd)` / `api.run.apply(null, [cmd])` — Function.prototype call/apply.
    if ((t.value === 'call' || t.value === 'apply') && qualifier && qualifier !== 'Reflect' && args.length >= 2) {
      const parts = qualifier.split('.');
      const fnName = parts.pop()!;
      const fnQual = parts.length ? parts.join('.') : null;
      if (t.value === 'call') {
        calls.push({ name: fnName, qualifier: fnQual, args: args.slice(1) });
      } else {
        const arr = args[1].trim();
        if (arr.startsWith('[') && arr.endsWith(']')) {
          const inner = arr.slice(1, -1);
          const applyArgs: string[] = [];
          let depthA = 0;
          let startA = 0;
          for (let i = 0; i < inner.length; i++) {
            const c = inner[i]!;
            if (c === '(' || c === '[' || c === '{') depthA += 1;
            else if (c === ')' || c === ']' || c === '}') depthA -= 1;
            else if (c === ',' && depthA === 0) {
              applyArgs.push(inner.slice(startA, i).trim());
              startA = i + 1;
            }
          }
          const last = inner.slice(startA).trim();
          if (last) applyArgs.push(last);
          if (applyArgs.length) calls.push({ name: fnName, qualifier: fnQual, args: applyArgs });
        }
      }
    }
    // `Reflect.apply(api.run, null, [cmd])` — target is arg0, args array is arg2.
    if (t.value === 'apply' && qualifier === 'Reflect' && args.length >= 3) {
      const target = args[0].trim();
      const arr = args[2].trim();
      const dotted = /^([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)$/.exec(target);
      const bare = /^[A-Za-z_$][\w$]*$/.exec(target);
      if (arr.startsWith('[') && arr.endsWith(']')) {
        const inner = arr.slice(1, -1);
        const applyArgs: string[] = [];
        let depthA = 0;
        let startA = 0;
        for (let i = 0; i < inner.length; i++) {
          const c = inner[i]!;
          if (c === '(' || c === '[' || c === '{') depthA += 1;
          else if (c === ')' || c === ']' || c === '}') depthA -= 1;
          else if (c === ',' && depthA === 0) {
            applyArgs.push(inner.slice(startA, i).trim());
            startA = i + 1;
          }
        }
        const last = inner.slice(startA).trim();
        if (last) applyArgs.push(last);
        if (applyArgs.length) {
          if (dotted) calls.push({ name: dotted[2], qualifier: dotted[1], args: applyArgs });
          else if (bare) calls.push({ name: bare[0], qualifier: null, args: applyArgs });
        }
      }
    }
    // `[].concat(api.run)[0](cmd)` — concat then index-0 invoke.
    if (t.value === 'concat' && end >= 0 && args.length >= 1) {
      if (
        isPunct(end + 1, '[') &&
        tokens[end + 2]?.type === 'number' &&
        tokens[end + 2].value === '0' &&
        isPunct(end + 3, ']') &&
        isPunct(end + 4, '(')
      ) {
        const invoked = parseArgList(end + 4);
        if (invoked) {
          for (const arg of args) {
            const dotted = /^([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)$/.exec(arg.trim());
            if (dotted) {
              calls.push({ name: dotted[2], qualifier: dotted[1], args: invoked.args });
              k = invoked.end;
              break;
            }
            if (/^[A-Za-z_$][\w$]*$/.test(arg.trim())) {
              calls.push({ name: arg.trim(), qualifier: null, args: invoked.args });
              k = invoked.end;
              break;
            }
          }
          if (k === invoked.end) continue;
        }
      }
    }
    // `Object.values({ a: api.run })[0](cmd)` — values then index-0 invoke.
    if (t.value === 'values' && qualifier === 'Object' && end >= 0 && args.length === 1) {
      if (
        isPunct(end + 1, '[') &&
        tokens[end + 2]?.type === 'number' &&
        tokens[end + 2].value === '0' &&
        isPunct(end + 3, ']') &&
        isPunct(end + 4, '(')
      ) {
        const invoked = parseArgList(end + 4);
        const dotted = /\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\b/.exec(args[0]);
        if (invoked && dotted) {
          calls.push({ name: dotted[2], qualifier: dotted[1], args: invoked.args });
          k = invoked.end;
          continue;
        }
      }
    }
    // `[taint].forEach(api.run)` / `.filter(…).forEach(api.run)` / `.flatMap((c) => api.run(c))`.
    if (
      (t.value === 'forEach' ||
        t.value === 'map' ||
        t.value === 'flatMap' ||
        t.value === 'some' ||
        t.value === 'every' ||
        t.value === 'filter' ||
        t.value === 'reduce') &&
      args.length >= 1 &&
      isPunct(k - 1, '.')
    ) {
      const cb = args[0].trim();
      const cbRef = /^([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)$/.exec(cb);
      const cbBare = /^([A-Za-z_$][\w$]*)$/.exec(cb);
      // `(c) => api.run(c)` / `(_, c) => (api.run(c), 0)`
      const arrowPass =
        /^\(?\s*(?:[A-Za-z_$][\w$]*\s*,\s*)?([A-Za-z_$][\w$]*)\s*\)?\s*=>[\s\S]*\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(\s*\1\s*\)/.exec(
          cb,
        ) ??
        /^\(?\s*(?:[A-Za-z_$][\w$]*\s*,\s*)?([A-Za-z_$][\w$]*)\s*\)?\s*=>[\s\S]*\b([A-Za-z_$][\w$]*)\s*\(\s*\1\s*\)/.exec(cb);
      if (cbRef || cbBare || arrowPass) {
        const emit = (inner: string) => {
          if (cbRef) calls.push({ name: cbRef[2], qualifier: cbRef[1], args: [inner] });
          else if (cbBare) calls.push({ name: cbBare[1], qualifier: null, args: [inner] });
          else if (arrowPass) {
            if (arrowPass[3]) calls.push({ name: arrowPass[3], qualifier: arrowPass[2], args: [inner] });
            else calls.push({ name: arrowPass[2], qualifier: null, args: [inner] });
          }
        };
        // Walk back over `.method(…)` chain to the array `]`.
        let cursor = k - 1; // '.'
        let emitted = false;
        while (cursor >= 1 && isPunct(cursor, '.')) {
          if (isPunct(cursor - 1, ']')) {
            let j = cursor - 1;
            let depthA = 1;
            j -= 1;
            while (j >= 0 && depthA > 0) {
              if (isPunct(j, ']')) depthA += 1;
              else if (isPunct(j, '[')) depthA -= 1;
              j -= 1;
            }
            const openBracket = j + 1;
            const closeBracket = cursor - 1;
            if (isPunct(openBracket, '[') && closeBracket - 1 >= openBracket + 1) {
              const inner = argText(openBracket + 1, closeBracket - 1).trim();
              if (inner) {
                emit(inner);
                emitted = true;
              }
            }
            break;
          }
          // Skip `.ident(…)` : cursor-1 should be `)` of prior call
          if (!isPunct(cursor - 1, ')')) break;
          let depthP = 1;
          let p = cursor - 2;
          while (p >= 0 && depthP > 0) {
            if (isPunct(p, ')')) depthP += 1;
            else if (isPunct(p, '(')) depthP -= 1;
            p -= 1;
          }
          // p at token before `(…); expect ident
          if (tokens[p]?.type !== 'identifier') break;
          // `Array.from([taint]).forEach(api.run)` — take the array arg of from.
          if (
            tokens[p].value === 'from' &&
            isPunct(p - 1, '.') &&
            tokens[p - 2]?.type === 'identifier' &&
            tokens[p - 2].value === 'Array'
          ) {
            const fromArgs = parseArgList(p + 1);
            const arr = fromArgs?.args[0]?.trim();
            if (arr?.startsWith('[') && arr.endsWith(']')) {
              const inner = arr.slice(1, -1).trim();
              if (inner) {
                emit(inner);
                emitted = true;
              }
            }
            break;
          }
          cursor = p - 1; // should be '.' before that method name
        }
        // `a.forEach(api.run)` where `const a = [taint]` — element via a[0].
        if (!emitted && qualifier && qualifier !== EXPRESSION_RECEIVER && /^[A-Za-z_$][\w$]*$/.test(qualifier)) {
          emit(`${qualifier}[0]`);
        }
      }
    }
    // Python `map(run, [cmd])` / `map(mod.run, [cmd])`.
    if (t.value === 'map' && !qualifier && args.length >= 2) {
      const target = args[0].trim();
      const arr = args[1].trim();
      if (arr.startsWith('[') && arr.endsWith(']')) {
        const inner = arr.slice(1, -1).trim();
        if (inner) {
          const dotted = /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(target);
          if (dotted) calls.push({ name: dotted[2], qualifier: dotted[1], args: [inner] });
          else if (/^[A-Za-z_]\w*$/.test(target)) calls.push({ name: target, qualifier: null, args: [inner] });
        }
      }
    }
    // `[api.run].forEach((f) => f(cmd))` / `fns.forEach((f) => f(cmd))`.
    if ((t.value === 'forEach' || t.value === 'map') && args.length >= 1) {
      const cb = args[0].trim();
      const inv = /^\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*\1\s*\(([\s\S]*)\)$/.exec(cb);
      // `Object.entries({ run: api.run }).map(([, f]) => f(cmd))`
      const entriesInv =
        /^(?:\(\s*)?\[\s*,\s*([A-Za-z_$][\w$]*)\s*\](?:\s*\))?\s*=>\s*\1\s*\(([\s\S]*)\)$/.exec(cb);
      const use = inv ?? entriesInv;
      if (use) {
        const cbArgs = [use[2].trim()].filter(Boolean);
        if (isPunct(k - 1, '.') && isPunct(k - 2, ']')) {
          if (
            tokens[k - 3]?.type === 'identifier' &&
            isPunct(k - 4, '.') &&
            tokens[k - 5]?.type === 'identifier' &&
            isPunct(k - 6, '[')
          ) {
            calls.push({ name: tokens[k - 3].value, qualifier: tokens[k - 5].value, args: cbArgs });
          } else if (tokens[k - 3]?.type === 'identifier' && isPunct(k - 4, '[')) {
            calls.push({ name: tokens[k - 3].value, qualifier: null, args: cbArgs });
          }
        } else if (qualifier && qualifier !== EXPRESSION_RECEIVER) {
          // `fns.forEach` where `const fns = [api.run]` — invoke via array alias.
          calls.push({ name: qualifier, qualifier: null, args: cbArgs });
        } else if (entriesInv && isPunct(k - 1, '.')) {
          // `Object.entries({ … api.run … }).map(([, f]) => f(cmd))`
          let j = k - 2;
          if (isPunct(j, ')')) {
            let depthE = 1;
            j -= 1;
            while (j >= 0 && depthE > 0) {
              if (isPunct(j, ')')) depthE += 1;
              else if (isPunct(j, '(')) depthE -= 1;
              j -= 1;
            }
            // j at token before `(…)` of entries; expect `.entries` / `Object.entries`
            if (tokens[j]?.type === 'identifier' && tokens[j].value === 'entries') {
              const openE = j + 1;
              const entriesArgs = parseArgList(openE);
              const dotted = entriesArgs && /\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\b/.exec(entriesArgs.args[0] ?? '');
              if (dotted) calls.push({ name: dotted[2], qualifier: dotted[1], args: cbArgs });
            }
          }
        }
      }
    }
    // `api.run.bind(null)(cmd)` / `run.bind(this)(cmd)` — bind then immediate invoke.
    if (t.value === 'bind' && qualifier && end >= 0 && isPunct(end + 1, '(')) {
      const parts = qualifier.split('.');
      const fnName = parts.pop()!;
      const fnQual = parts.length ? parts.join('.') : null;
      const invoked = parseArgList(end + 1);
      if (invoked) {
        calls.push({ name: fnName, qualifier: fnQual, args: invoked.args });
        k = invoked.end;
        continue;
      }
    }
    // `Reflect.get(api, "run")(cmd)` — property get then immediate invoke.
    if (
      t.value === 'get' &&
      qualifier === 'Reflect' &&
      end >= 0 &&
      isPunct(end + 1, '(') &&
      args.length === 2
    ) {
      const recv = args[0].trim();
      const keyLit = /^['"]([A-Za-z_$][\w$]*)['"]$/.exec(args[1].trim());
      if (recv && keyLit && /^[A-Za-z_$][\w$]*$/.test(recv)) {
        const invoked = parseArgList(end + 1);
        if (invoked) {
          calls.push({ name: keyLit[1], qualifier: recv, args: invoked.args });
          k = invoked.end;
          continue;
        }
      }
    }
    // Python `getattr(mod, "run")(cmd)` / `getattr(mod, "run", None)(cmd)` — get then invoke.
    if (t.value === 'getattr' && !qualifier && end >= 0 && isPunct(end + 1, '(') && args.length >= 2) {
      const recv = args[0].trim();
      const keyLit = /^['"]([A-Za-z_]\w*)['"]$/.exec(args[1].trim());
      if (recv && keyLit) {
        const invoked = parseArgList(end + 1);
        if (invoked) {
          const importLit = /^__import__\s*\(\s*['"]([A-Za-z_][\w.]*)['"]\s*\)$/.exec(recv);
          if (importLit) {
            // `getattr(__import__("mod"), "run")(cmd)` — treat like `mod.run(cmd)`.
            const parts = importLit[1].split('.');
            calls.push({
              name: keyLit[1],
              qualifier: parts.length > 1 ? parts.join('.') : parts[0],
              args: invoked.args,
            });
          } else if (/^[A-Za-z_]\w*$/.test(recv)) {
            calls.push({ name: keyLit[1], qualifier: recv, args: invoked.args });
          }
          if (importLit || /^[A-Za-z_]\w*$/.test(recv)) {
            k = invoked.end;
            continue;
          }
        }
      }
    }
    // `itemgetter(0)([run])(cmd)` — select callable from a one-element sequence then invoke.
    if (t.value === 'itemgetter' && !qualifier && end >= 0 && args.length >= 1 && isPunct(end + 1, '(')) {
      const idx = args[0].trim();
      const got = parseArgList(end + 1);
      if (got && got.args.length === 1 && isPunct(got.end + 1, '(') && (idx === '0' || idx === '-1')) {
        const seq = got.args[0].trim();
        const listOne = /^\[\s*([A-Za-z_]\w*)\s*\]$/.exec(seq);
        const invoked = parseArgList(got.end + 1);
        if (listOne && invoked) {
          calls.push({ name: listOne[1], qualifier: null, args: invoked.args });
          k = invoked.end;
          continue;
        }
      }
    }
    // `methodcaller("go", cmd)(obj)` / `operator.methodcaller(...)(mod)`.
    if (
      t.value === 'methodcaller' &&
      (!qualifier || qualifier === 'operator') &&
      end >= 0 &&
      args.length >= 1
    ) {
      const keyLit = /^['"]([A-Za-z_]\w*)['"]$/.exec(args[0].trim());
      if (keyLit && isPunct(end + 1, '(')) {
        const got = parseArgList(end + 1);
        if (got && got.args.length === 1) {
          const recv = got.args[0].trim();
          // `methodcaller("go", cmd)(H())` — receiver may be a constructor call; use class name.
          const ctor = /^([A-Za-z_]\w*)\s*\(\s*\)$/.exec(recv);
          const qual = ctor ? ctor[1] : /^[A-Za-z_]\w*$/.test(recv) ? recv : null;
          if (qual) {
            calls.push({ name: keyLit[1], qualifier: qual, args: args.slice(1) });
            k = got.end;
            continue;
          }
        }
      }
    }
    // `attrgetter("run")(mod)(cmd)` / `operator.attrgetter("run")(mod)(cmd)`.
    if (
      t.value === 'attrgetter' &&
      (!qualifier || qualifier === 'operator') &&
      end >= 0 &&
      args.length === 1
    ) {
      const keyLit = /^['"]([A-Za-z_]\w*)['"]$/.exec(args[0].trim());
      if (keyLit && isPunct(end + 1, '(')) {
        const got = parseArgList(end + 1);
        if (got && got.args.length === 1 && isPunct(got.end + 1, '(')) {
          const recv = got.args[0].trim();
          const invoked = parseArgList(got.end + 1);
          if (invoked && /^[A-Za-z_]\w*$/.test(recv)) {
            calls.push({ name: keyLit[1], qualifier: recv, args: invoked.args });
            k = invoked.end;
            continue;
          }
        }
      }
    }
    // Python `globals()["run"](cmd)` / `vars()["run"](cmd)`.
    if (
      (t.value === 'globals' || t.value === 'vars') &&
      !qualifier &&
      end >= 0 &&
      isPunct(end + 1, '[') &&
      tokens[end + 2]?.type === 'string' &&
      isPunct(end + 3, ']') &&
      isPunct(end + 4, '(')
    ) {
      const name = tokens[end + 2].value.slice(1, -1);
      if (name && /^[A-Za-z_]\w*$/.test(name)) {
        const invoked = parseArgList(end + 4);
        if (invoked) {
          calls.push({ name, qualifier: null, args: invoked.args });
          k = invoked.end;
          continue;
        }
      }
    }
    // `partial(run)(cmd)` / `partial(mod.run)(cmd)` — invoke the wrapped callable.
    if (t.value === 'partial' && !qualifier && end >= 0 && isPunct(end + 1, '(') && args.length >= 1) {
      const target = args[0].trim();
      const invoked = parseArgList(end + 1);
      if (invoked) {
        const dotted = /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(target);
        if (dotted) {
          calls.push({ name: dotted[2], qualifier: dotted[1], args: invoked.args });
          k = invoked.end;
          continue;
        }
        if (/^[A-Za-z_]\w*$/.test(target)) {
          calls.push({ name: target, qualifier: null, args: invoked.args });
          k = invoked.end;
          continue;
        }
      }
    }
    // Python `Runner.build()(cmd)` — classmethod/factory then immediate `__call__`.
    if (
      end >= 0 &&
      isPunct(end + 1, '(') &&
      qualifier &&
      !qualifier.includes('.') &&
      /^[A-Z]/.test(qualifier)
    ) {
      const invoked = parseArgList(end + 1);
      if (invoked) {
        calls.push({ name: '__call__', qualifier, args: invoked.args });
        k = invoked.end;
        continue;
      }
    }
    // `make()(cmd)` — factory returns a callable (`return run` / `return partial(run)` / `() => run`).
    if (end >= 0 && isPunct(end + 1, '(') && !qualifier && !/^[A-Z]/.test(t.value) && t.value !== 'require') {
      const invoked = parseArgList(end + 1);
      if (invoked) {
        calls.push({ name: `${FACTORY_RESULT_QUAL}:${t.value}`, qualifier: null, args: invoked.args });
        k = invoked.end;
        continue;
      }
    }
    // Python `Runner()(cmd)` — construct then immediately invoke `__call__`.
    if (
      end >= 0 &&
      isPunct(end + 1, '(') &&
      !qualifier &&
      /^[A-Z]/.test(t.value) &&
      t.value !== 'Promise'
    ) {
      let depthCall = 0;
      let startCall = end + 2;
      const callArgs: string[] = [];
      let endCall = -1;
      for (let n = end + 1; n < tokens.length; n++) {
        const v = tokens[n];
        if (v.type !== 'punct') continue;
        if (['(', '[', '{'].includes(v.value)) depthCall += 1;
        else if ([')', ']', '}'].includes(v.value)) {
          depthCall -= 1;
          if (depthCall === 0) {
            if (n > startCall) callArgs.push(argText(startCall, n - 1));
            endCall = n;
            break;
          }
        } else if (v.value === ',' && depthCall === 1) {
          callArgs.push(argText(startCall, n - 1));
          startCall = n + 1;
        }
      }
      if (endCall >= 0) {
        calls.push({ name: '__call__', qualifier: t.value, args: callArgs });
        k = endCall;
        continue;
      }
    }
    // `require("./danger")(cmd)` — invoke the module's default export without a local bind.
    // `require("./danger")().run(cmd)` — method on the value the factory/module returns.
    if (t.value === 'require' && end >= 0 && isPunct(end + 1, '(') && args.length === 1) {
      const lit = /^['"](\.[^'"]+)['"]$/.exec(args[0].trim());
      if (lit) {
        let depth2 = 0;
        let start2 = end + 2;
        const outerArgs: string[] = [];
        let end2 = -1;
        for (let n = end + 1; n < tokens.length; n++) {
          const v = tokens[n];
          if (v.type !== 'punct') continue;
          if (['(', '[', '{'].includes(v.value)) depth2 += 1;
          else if ([')', ']', '}'].includes(v.value)) {
            depth2 -= 1;
            if (depth2 === 0) {
              if (n > start2) outerArgs.push(argText(start2, n - 1));
              end2 = n;
              break;
            }
          } else if (v.value === ',' && depth2 === 1) {
            outerArgs.push(argText(start2, n - 1));
            start2 = n + 1;
          }
        }
        if (end2 >= 0) {
          const reqQual = `${REQUIRE_DEFAULT_QUAL}:${lit[1]}`;
          calls.push({ name: 'default', qualifier: reqQual, args: outerArgs });
          // `require("./x")().method(args)` — keep the require-module qualifier on the method.
          if (isPunct(end2 + 1, '.') && tokens[end2 + 2]?.type === 'identifier' && isPunct(end2 + 3, '(')) {
            const method = tokens[end2 + 2].value;
            let depth3 = 0;
            let start3 = end2 + 4;
            const methodArgs: string[] = [];
            let end3 = -1;
            for (let n = end2 + 3; n < tokens.length; n++) {
              const v = tokens[n];
              if (v.type !== 'punct') continue;
              if (['(', '[', '{'].includes(v.value)) depth3 += 1;
              else if ([')', ']', '}'].includes(v.value)) {
                depth3 -= 1;
                if (depth3 === 0) {
                  if (n > start3) methodArgs.push(argText(start3, n - 1));
                  end3 = n;
                  break;
                }
              } else if (v.value === ',' && depth3 === 1) {
                methodArgs.push(argText(start3, n - 1));
                start3 = n + 1;
              }
            }
            if (end3 >= 0) {
              calls.push({ name: method, qualifier: reqQual, args: methodArgs });
              k = end3;
              continue;
            }
          }
          k = end2;
        }
      }
    }
  }
  return calls;
}
