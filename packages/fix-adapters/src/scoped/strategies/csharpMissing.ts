/**
 * Fixes for protections that belong in a classic ASP.NET application's own C# code (5 Oct 2026).
 *
 *   - MVC adds X-AspNetMvc-Version unless Application_Start switches it off;
 *   - when IIS cannot drop the Server header itself (removeServerHeader needs IIS 10), the
 *     application removes it just before the headers are sent;
 *   - Web API CORS opened to every origin ("*") is narrowed to the origins a person names.
 *
 * Code inside comments and strings is never read as code. Names are written in full
 * (System.Web.Mvc.MvcHandler), so no using directive has to be added to the file.
 */
import { lexMasks, maskAt } from '../lexer';
import type { Edit, FixContext, FixStrategy, StrategyOutcome } from '../types';
import { eolOf } from './xmlEdit';

/** C# with comments and strings blanked out, offsets kept. */
function codeOnly(code: string): string {
  const masks = lexMasks(code, 'cs');
  let out = '';
  let i = 0;
  while (i < code.length) {
    const m = maskAt(masks, i);
    if (m) {
      out += code.slice(m.start, m.end).replace(/[^\n]/g, ' ');
      i = m.end;
    } else {
      out += code[i];
      i += 1;
    }
  }
  return out;
}

/** The braces of the block that starts at the first "{" at or after `from`, in comment-free code. */
function block(code: string, from: number): { open: number; close: number } | null {
  const open = code.indexOf('{', from);
  if (open < 0) return null;
  let depth = 0;
  for (let i = open; i < code.length; i += 1) {
    if (code[i] === '{') depth += 1;
    else if (code[i] === '}' && --depth === 0) return { open, close: i };
  }
  return null;
}

function lineIndent(text: string, offset: number): string {
  const lineStart = text.lastIndexOf('\n', offset - 1) + 1;
  return /^[ \t]*/.exec(text.slice(lineStart))![0];
}

function unitOf(text: string): string {
  if (/^\t+\S/m.test(text)) return '\t';
  let unit = Infinity;
  for (const m of text.matchAll(/^( +)\S/gm)) unit = Math.min(unit, m[1].length);
  return ' '.repeat(Number.isFinite(unit) ? unit : 4);
}

/** Insert `statement` as the first line of the block body. */
function firstInBlock(code: string, body: { open: number; close: number }, statement: string): Edit {
  const eol = eolOf(code);
  const lineEnd = code.indexOf('\n', body.open);
  const at = lineEnd < 0 || lineEnd > body.close ? body.open + 1 : lineEnd + 1;
  const indent = lineIndent(code, body.open) + unitOf(code);
  return at === body.open + 1 ? { start: at, end: at, text: `${eol}${indent}${statement}${eol}${lineIndent(code, body.open)}` } : { start: at, end: at, text: `${indent}${statement}${eol}` };
}

/** The HttpApplication class's body, in comment-free code. */
function applicationClass(code: string): { open: number; close: number } | null {
  const m = /\bclass\s+\w+\s*:\s*(?:System\.Web\.)?HttpApplication\b/.exec(code);
  return m ? block(code, m.index + m[0].length) : null;
}

/** A method's body inside the class, found by name. */
function methodBody(code: string, within: { open: number; close: number }, name: string): { open: number; close: number } | null {
  const re = new RegExp(`\\b(?:protected|public|private|internal)?\\s*(?:static\\s+)?void\\s+${name}\\s*\\([^)]*\\)`, 'g');
  re.lastIndex = within.open;
  const m = re.exec(code);
  if (!m || m.index > within.close) return null;
  return block(code, m.index + m[0].length);
}

const forCs = (ctx: FixContext) => ctx.language === 'cs';

export const codeMvcVersionHeader: FixStrategy = {
  id: 'code-mvc-version-header-off',
  title: 'Stop MVC sending the X-AspNetMvc-Version header',
  vulnClasses: ['code-mvc-version-header'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 1 },
  appliesTo: forCs,
  propose(ctx): StrategyOutcome {
    const code = codeOnly(ctx.content);
    if (/MvcHandler\s*\.\s*DisableMvcResponseHeader\s*=\s*true/.test(code)) return { kind: 'no_safe_fix', reason: 'Application_Start already switches the MVC header off.' };
    const app = applicationClass(code);
    const start = app ? methodBody(code, app, 'Application_Start') : null;
    if (!start) return { kind: 'no_safe_fix', reason: 'There is no Application_Start method in an HttpApplication class here.', guidance: 'Set System.Web.Mvc.MvcHandler.DisableMvcResponseHeader = true where the application starts.' };
    return {
      kind: 'fix',
      edits: [firstInBlock(ctx.content, start, 'System.Web.Mvc.MvcHandler.DisableMvcResponseHeader = true;')],
      helpers: [],
      summary: 'Application_Start now sets MvcHandler.DisableMvcResponseHeader = true.',
      whySafer: 'Every MVC response names the MVC version, which tells a caller which published weaknesses to try. Switching the header off at start leaves it out; nothing reads it.',
      remediationClass: 'SAFE_TO_AUTOFIX',
      compatRisk: 'LOW',
      controlIntroduced: 'no MVC version header',
      validation: ['Build the project and request an MVC page: the response has no X-AspNetMvc-Version header.'],
    };
  },
};

export const codeServerHeader: FixStrategy = {
  id: 'code-remove-server-header',
  title: 'Remove the Server header in the application',
  vulnClasses: ['code-server-header'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: forCs,
  propose(ctx): StrategyOutcome {
    const code = codeOnly(ctx.content);
    if (/Headers\s*\.\s*Remove\s*\(\s*"Server"\s*\)/.test(ctx.content) && /Headers\s*\.\s*Remove\s*\(\s*\S/.test(code)) {
      return { kind: 'no_safe_fix', reason: 'The application already removes the Server header.' };
    }
    const app = applicationClass(code);
    if (!app) return { kind: 'no_safe_fix', reason: 'There is no HttpApplication class here (Global.asax.cs) to remove the header in.' };
    const statement = 'System.Web.HttpContext.Current?.Response.Headers.Remove("Server");';
    const existing = methodBody(code, app, 'Application_PreSendRequestHeaders');
    const eol = eolOf(ctx.content);
    let edit: Edit;
    if (existing) {
      edit = firstInBlock(ctx.content, existing, statement);
    } else {
      const unit = unitOf(ctx.content);
      const member = lineIndent(ctx.content, app.open) + unit;
      const lines = [
        '',
        `${member}// Keeps the server software out of every response: IIS adds the Server header itself.`,
        `${member}protected void Application_PreSendRequestHeaders(object sender, System.EventArgs e)`,
        `${member}{`,
        `${member}${unit}${statement}`,
        `${member}}`,
      ];
      const lineStart = ctx.content.lastIndexOf('\n', app.close - 1) + 1;
      edit = { start: lineStart, end: lineStart, text: `${lines.join(eol)}${eol}` };
    }
    return {
      kind: 'fix',
      edits: [edit],
      helpers: [],
      summary: existing ? 'Application_PreSendRequestHeaders now removes the Server header.' : 'Added Application_PreSendRequestHeaders, which removes the Server header from every response.',
      whySafer: 'IIS adds "Server: Microsoft-IIS/<version>" to every response; an IIS older than 10 cannot be told to leave it out. Removing it just before the headers are sent works on every version in the integrated pipeline.',
      remediationClass: 'SAFE_TO_AUTOFIX',
      compatRisk: 'LOW',
      controlIntroduced: 'no Server header',
      validation: ['Build the project and request any page: the response has no Server header.'],
    };
  },
};

export const codeCorsOrigin: FixStrategy = {
  id: 'code-cors-allow-list',
  title: 'Allow only the origins that should call the API',
  vulnClasses: ['code-cors-any-origin'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 1 },
  appliesTo: forCs,
  propose(ctx): StrategyOutcome {
    const origins = (ctx.options?.corsOrigins ?? '').split(/[\s,]+/).filter(Boolean);
    if (!origins.length) {
      return { kind: 'no_safe_fix', reason: 'Which origins may call this API is a decision, not a guess.', guidance: 'Type the origins that should call it (for example https://app.example.org) and fix again.' };
    }
    const bad = origins.find((o) => !/^https?:\/\/[^\s/,"]+$/i.test(o));
    if (bad) return { kind: 'no_safe_fix', reason: `${bad} is not an origin such as https://app.example.org.` };
    // The call that is given "*" as its origins: in "config.EnableCors(new EnableCorsAttribute("*", ...))"
    // that is the attribute's constructor, not the outer call.
    // Matched on the real text (blanking strings would turn "*" into spaces), skipping matches that
    // sit inside a comment or a string.
    const masks = lexMasks(ctx.content, 'cs');
    const calls = /EnableCors(?:Attribute)?\s*\(\s*(?:origins\s*:\s*)?/g;
    calls.lastIndex = ctx.scope.start;
    let at = -1;
    for (let m = calls.exec(ctx.content); m && m.index < ctx.scope.end; m = calls.exec(ctx.content)) {
      if (maskAt(masks, m.index)) continue;
      const after = m.index + m[0].length;
      if (ctx.content.slice(after, after + 3) === '"*"') {
        at = after;
        break;
      }
    }
    if (at < 0) return { kind: 'no_safe_fix', reason: 'There is no EnableCors call given "*" in the flagged code.' };
    return {
      kind: 'fix',
      edits: [{ start: at, end: at + 3, text: `"${origins.join(',')}"` }],
      helpers: [],
      summary: `EnableCors now allows ${origins.join(', ')} instead of every origin.`,
      whySafer: 'CORS for "*" lets any website read the API\'s answers from a visitor\'s browser. Naming the origins that should call it closes that.',
      remediationClass: 'REVIEW_BEFORE_FIX',
      compatRisk: 'MEDIUM',
      controlIntroduced: 'a CORS allow-list',
      validation: ['Call the API from each allowed origin: it works. From any other origin, the browser refuses to read the answer.'],
    };
  },
};

export const CSHARP_MISSING_STRATEGIES: readonly FixStrategy[] = [codeMvcVersionHeader, codeServerHeader, codeCorsOrigin];
