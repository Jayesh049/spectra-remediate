/**
 * Which addresses an application answers, read from its code (5 Oct 2026).
 *
 * A tester reports an address ("POST /api/Ccms/ccms_ops"). Before SPECTRA says an issue is or is not
 * in this code, it checks whether this code has a route for that address at all. Covered: classic
 * ASP.NET Web API and MVC, conventional routes (MapHttpRoute, MapRoute) and attribute routes
 * ([RoutePrefix], [Route]). For other stacks the answer is "not determined", never a guess.
 */

export interface AppRoute {
  template: string;
  /** Where it was read from, as file:line. */
  source: string;
}

export interface RouteMap {
  /** False when the code is not a stack this reader covers, so no route answer can be given. */
  determinable: boolean;
  routes: AppRoute[];
}

const lineAt = (text: string, index: number) => text.slice(0, index).split('\n').length;
const stripComments = (code: string) => code.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (c) => c.replace(/[^\n]/g, ' '));

interface Controller {
  name: string;
  kind: 'api' | 'mvc';
  file: string;
  prefix: string | null;
  actions: Array<{ name: string; routes: string[]; line: number }>;
}

function controllersOf(files: Readonly<Record<string, string>>): Controller[] {
  const out: Controller[] = [];
  for (const [file, content] of Object.entries(files)) {
    if (!/\.cs$/i.test(file)) continue;
    const code = stripComments(content);
    const classRe = /((?:\[[^\]]*\]\s*)*)public\s+(?:sealed\s+|abstract\s+)?(?:partial\s+)?class\s+(\w+)Controller\s*:\s*([\w.]+)/g;
    for (let m = classRe.exec(code); m; m = classRe.exec(code)) {
      const base = m[3];
      const kind = /ApiController$/.test(base) ? 'api' : /Controller$/.test(base) ? 'mvc' : null;
      if (!kind) continue;
      const prefix = /\[RoutePrefix\(\s*"([^"]*)"\s*\)\]/.exec(m[1])?.[1] ?? null;
      const body = code.slice(m.index + m[0].length);
      const end = nextClass(body);
      const actions: Controller['actions'] = [];
      const actionRe = /((?:\[[^\]]*\]\s*)*)public\s+(?:async\s+)?(?:virtual\s+)?[\w<>[\],.? ]+?\s+(\w+)\s*\(/g;
      const scope = body.slice(0, end);
      for (let a = actionRe.exec(scope); a; a = actionRe.exec(scope)) {
        if (/\[NonAction\]/.test(a[1])) continue;
        const routes = [...a[1].matchAll(/\[(?:Route|Http\w+)\(\s*"([^"]*)"[^)]*\)\]/g)].map((r) => r[1]);
        actions.push({ name: a[2], routes, line: lineAt(content, m.index + m[0].length + a.index) });
      }
      out.push({ name: m[2], kind, file, prefix, actions });
    }
  }
  return out;
}

function nextClass(body: string): number {
  const next = /\bclass\s+\w+/.exec(body);
  return next ? next.index : body.length;
}

function conventional(files: Readonly<Record<string, string>>): Array<{ template: string; kind: 'api' | 'mvc'; source: string; defaults: Record<string, string> }> {
  const out: Array<{ template: string; kind: 'api' | 'mvc'; source: string; defaults: Record<string, string> }> = [];
  for (const [file, content] of Object.entries(files)) {
    if (!/\.cs$/i.test(file)) continue;
    const code = stripComments(content);
    const re = /\.(MapHttpRoute|MapRoute)\s*\(([\s\S]*?)\)\s*;/g;
    for (let m = re.exec(code); m; m = re.exec(code)) {
      const args = m[2];
      const template = /(?:routeTemplate|url)\s*:\s*"([^"]*)"/.exec(args)?.[1] ?? /"[^"]*"\s*,\s*"([^"]*)"/.exec(args)?.[1];
      if (template === undefined) continue;
      const defaults: Record<string, string> = {};
      // Defaults come named ("defaults: new { ... }") or as the third argument ("new { ... }").
      const block = (/defaults\s*:\s*new\s*\{([^}]*)\}/.exec(args) ?? /new\s*\{([^}]*)\}/.exec(args))?.[1] ?? '';
      for (const d of block.matchAll(/(\w+)\s*=\s*("([^"]*)"|[\w.]+)/g)) defaults[d[1].toLowerCase()] = d[3] ?? d[2];
      out.push({ template, kind: m[1] === 'MapHttpRoute' ? 'api' : 'mvc', source: `${file}:${lineAt(content, m.index)}`, defaults });
    }
  }
  return out;
}

/** Every address template the application declares, with where it came from. */
export function routesOf(files: Readonly<Record<string, string>>): RouteMap {
  const controllers = controllersOf(files);
  if (!controllers.length) return { determinable: false, routes: [] };
  const routes: AppRoute[] = [];
  const conventions = conventional(files);
  for (const c of controllers) {
    for (const action of c.actions) {
      for (const r of action.routes) {
        const template = r.startsWith('~/') ? r.slice(2) : [c.prefix, r].filter((p) => p !== null && p !== '').join('/');
        routes.push({ template, source: `${c.file}:${action.line}` });
      }
    }
    for (const conv of conventions.filter((v) => v.kind === c.kind)) {
      const optional = (name: string) => conv.defaults[name] !== undefined;
      if (c.kind === 'api') {
        routes.push({ template: expand(conv.template, { controller: c.name }, optional), source: conv.source });
      } else {
        for (const action of c.actions) routes.push({ template: expand(conv.template, { controller: c.name, action: action.name }, optional), source: conv.source });
        // The defaults answer the shorter addresses: "/" for Home/Index.
        if (conv.defaults.controller?.toLowerCase() === c.name.toLowerCase()) routes.push({ template: '', source: conv.source });
      }
    }
  }
  return { determinable: true, routes };
}

/** A template with the controller and action filled in; parameters with defaults become optional. */
function expand(template: string, values: Record<string, string>, optional: (name: string) => boolean): string {
  return template.replace(/\{(\w+)(\?)?(?::[^}]*)?\}/g, (whole, name: string, question: string | undefined) => {
    const lower = name.toLowerCase();
    if (values[lower] !== undefined) return values[lower];
    return question || optional(lower) ? `{${lower}?}` : `{${lower}}`;
  });
}

/** Does this address fall under this template? Case-insensitive, as IIS routing is. */
export function routeMatches(template: string, address: string): boolean {
  const pathOnly = address.split(/[?#]/)[0].replace(/^\/+|\/+$/g, '');
  const want = pathOnly ? pathOnly.split('/').map((s) => decodeSafe(s).toLowerCase()) : [];
  const parts = template.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
  let i = 0;
  for (const part of parts) {
    const param = /^\{(\*)?(\w+)(\?)?\}$/.exec(part);
    if (param?.[1]) return true; // a catch-all takes the rest
    if (i >= want.length) {
      if (param?.[3]) continue; // an optional parameter may be left out
      return false;
    }
    if (!param && part.toLowerCase() !== want[i]) return false;
    i += 1;
  }
  return i === want.length;
}

function decodeSafe(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** The route that answers this address, if the code declares one. */
export function routeFor(map: RouteMap, address: string): AppRoute | null {
  return map.routes.find((r) => routeMatches(r.template, address)) ?? null;
}
