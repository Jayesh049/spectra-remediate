/**
 * Protections an ASP.NET application's own configuration leaves out (5 Oct 2026).
 *
 * The settings checks in dotnetConfig.ts find a protection switched off. Security audits mostly report
 * the other case: a protection that is simply not there. The response still carries X-Powered-By, the
 * error page is still the ASP.NET one, no security header is set. These checks read the application's
 * root web.config (the one beside Global.asax) and its own C# code, and report what is missing, each
 * on a real line: the element that should hold the setting, or the place it would go.
 *
 * Only active text counts. A setting inside an XML comment, or a header removal commented out in C#,
 * protects nothing, so comments are blanked before anything is read (line numbers are kept).
 *
 * Scope: classic ASP.NET on IIS (System.Web). ASP.NET Core sets its headers in code and ignores
 * system.web, so a web.config without Global.asax beside it is left to the other checks.
 */
import { candidateOf } from './helpers';
import type { Candidate } from './types';

const WEB_CONFIG_NAME = /(^|\/)web\.config$/i;
/** A web.config under these folders configures views, a package or build output, not the application. */
const NOT_APPLICATION = new Set(['views', 'areas', 'packages', 'bin', 'obj', 'node_modules']);

/** The headers an audit expects a web application to send, with the attack each one closes. */
export const SECURITY_HEADERS = [
  { name: 'X-Content-Type-Options', why: 'stops browsers guessing a response type' },
  { name: 'X-Frame-Options', why: 'stops other sites framing the pages (clickjacking)' },
  { name: 'Strict-Transport-Security', why: 'keeps browsers on HTTPS' },
  { name: 'Content-Security-Policy', why: 'limits where scripts and other content may load from' },
  { name: 'Referrer-Policy', why: 'limits what the address of a page tells other sites' },
  { name: 'Permissions-Policy', why: 'switches off browser features the application does not use' },
] as const;

/**
 * Where each missing-protection finding is anchored: the element (or method) that should hold the
 * setting. The Remediate search checks a finding's line against these before it shows the line.
 */
export const MISSING_ANCHORS: Readonly<Record<string, RegExp>> = {
  'customErrors.page': /<(?:system\.web|customErrors)\b/i,
  'httpRuntime.enableVersionHeader': /<(?:httpRuntime|system\.web)\b/i,
  'customHeaders.X-Powered-By': /<(?:customHeaders|httpProtocol|system\.webServer|configuration)\b/i,
  serverHeader: /<(?:requestFiltering|system\.webServer|configuration)\b/i,
  'mvc.versionHeader': /\bApplication_Start\s*\(|<configuration\b/i,
  securityHeaders: /<(?:customHeaders|httpProtocol|system\.webServer|configuration)\b/i,
  'httpMethods.trace': /<(?:verbs|requestFiltering|system\.webServer|configuration)\b/i,
  'cors.allowAnyOrigin': /Access-Control-Allow-Origin|EnableCors/i,
};

/** XML with every comment blanked out, character for character, so offsets and lines stay true. */
export function activeXml(xml: string): string {
  return xml.replace(/<!--[\s\S]*?(?:-->|$)/g, (comment) => comment.replace(/[^\n]/g, ' '));
}

/** C# with line and block comments blanked out the same way. Strings are left alone. */
export function activeCSharp(code: string): string {
  return code.replace(/\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*/g, (comment) => comment.replace(/[^\n]/g, ' '));
}

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

interface Section {
  /** Offset of the start tag. */
  start: number;
  line: number;
  /** The text between the start and end tag; empty for a self-closing element. */
  body: string;
  bodyStart: number;
  tag: string;
}

/** The first element with this name, with its body. Same-name nesting does not occur in web.config. */
function section(xml: string, name: string, from = 0, to = xml.length): Section | null {
  const escaped = name.replace(/\./g, '\\.');
  const open = new RegExp(`<${escaped}\\b[^>]*?(\\/?)>`, 'gi');
  open.lastIndex = from;
  const m = open.exec(xml);
  if (!m || m.index >= to) return null;
  const tag = m[0];
  const bodyStart = m.index + tag.length;
  if (m[1] === '/') return { start: m.index, line: lineAt(xml, m.index), body: '', bodyStart, tag };
  const close = new RegExp(`</${escaped}\\s*>`, 'gi');
  close.lastIndex = bodyStart;
  const c = close.exec(xml);
  const end = c && c.index <= to ? c.index : to;
  return { start: m.index, line: lineAt(xml, m.index), body: xml.slice(bodyStart, end), bodyStart, tag };
}

/** An attribute value; a double-quoted value may hold single quotes, as a CSP's 'self' does. */
function attribute(tag: string, name: string): string | null {
  const m = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i').exec(tag);
  return m ? m[1] ?? m[2] : null;
}

const dirOf = (file: string) => (file.includes('/') ? file.slice(0, file.lastIndexOf('/')) : '');
const join = (dir: string, name: string) => (dir ? `${dir}/${name}` : name);

/** The root web.config of each classic ASP.NET application in the project. */
export function aspNetRoots(files: Readonly<Record<string, string>>): string[] {
  const names = new Set(Object.keys(files).map((f) => f.toLowerCase()));
  return Object.keys(files).filter((file) => {
    if (!WEB_CONFIG_NAME.test(file)) return false;
    const dir = dirOf(file);
    if (dir.split('/').some((segment) => NOT_APPLICATION.has(segment.toLowerCase()))) return false;
    const beside = (name: string) => names.has(join(dir, name).toLowerCase());
    return beside('Global.asax') || beside('Global.asax.cs') || beside('Global.asax.vb');
  });
}

/** The application's own C# files: under its folder, outside packages and build output. */
function codeOf(files: Readonly<Record<string, string>>, dir: string): Array<{ file: string; code: string }> {
  const prefix = dir ? `${dir}/` : '';
  return Object.entries(files)
    .filter(([file]) => file.startsWith(prefix) && /\.cs$/i.test(file))
    .filter(([file]) => !file.slice(prefix.length).split('/').some((segment) => NOT_APPLICATION.has(segment.toLowerCase())))
    .map(([file, content]) => ({ file, code: activeCSharp(content) }));
}

const headerCall = (header: string) =>
  new RegExp(`(?:Headers\\s*\\.\\s*(?:Add|Set|Append)|AddHeader|AppendHeader)\\s*\\(\\s*"${header}"|Headers\\s*\\[\\s*"${header}"\\s*\\]\\s*=`, 'i');
const headerRemoval = (header: string) => new RegExp(`Headers\\s*\\.\\s*Remove\\s*\\(\\s*"${header}"\\s*\\)`, 'i');

interface Spec {
  key: string;
  title: string;
  severity: Candidate['severity'];
  cwe: number[];
  why: string;
  fix: string;
}

/**
 * Every protection missing from each classic ASP.NET application in `files`. `files` is the scan's
 * snapshot: repository-relative paths to content.
 */
export function missingProtections(files: Readonly<Record<string, string>>): Candidate[] {
  const out: Candidate[] = [];
  for (const root of aspNetRoots(files)) {
    const xml = activeXml(files[root]);
    const dir = dirOf(root);
    const code = codeOf(files, dir);
    const inCode = (re: RegExp) => code.find((c) => re.test(c.code)) ?? null;

    const add = (spec: Spec, file: string, line: number, data: Record<string, unknown> = {}) => {
      out.push(
        candidateOf('dotnet-config', `aise.dotnet.config.${spec.key}`, spec.title, spec.severity, spec.cwe, { file, startLine: line, configuration: { file, key: spec.key } }, {
          data: { missing: true, why: spec.why, fix: spec.fix, ...data },
          ruleConfidence: 'high',
        }),
      );
    };

    const top = section(xml, 'configuration');
    const topLine = top?.line ?? 1;
    const web = section(xml, 'system.web');
    const server = section(xml, 'system.webServer');
    const webLine = web?.line ?? topLine;
    const serverLine = server?.line ?? topLine;
    const serverBody = server ? { from: server.bodyStart, to: server.bodyStart + server.body.length } : null;
    const inServer = (name: string) => (serverBody ? section(xml, name, serverBody.from, serverBody.to) : null);
    const httpProtocol = inServer('httpProtocol');
    const customHeaders = httpProtocol ? section(xml, 'customHeaders', httpProtocol.bodyStart, httpProtocol.bodyStart + httpProtocol.body.length) : null;
    const headerAdds = customHeaders ? [...customHeaders.body.matchAll(/<add\b[^>]*>/gi)].map((m) => ({ name: attribute(m[0], 'name') ?? '', value: attribute(m[0], 'value') ?? '', at: customHeaders.bodyStart + (m.index ?? 0) })) : [];
    const headerSet = (name: string) => headerAdds.some((h) => h.name.toLowerCase() === name.toLowerCase()) || Boolean(inCode(headerCall(name)));
    const cleared = Boolean(customHeaders && /<clear\b/i.test(customHeaders.body));

    // 1. The error page. customErrors mode="Off" is reported by the settings checks; this is the
    //    default (no customErrors, or one with no page of its own), which shows the ASP.NET page.
    const customErrors = web ? section(xml, 'customErrors', web.bodyStart, web.bodyStart + web.body.length) : null;
    const mode = customErrors ? attribute(customErrors.tag, 'mode') ?? 'RemoteOnly' : null;
    const hasPage = Boolean(customErrors && ((attribute(customErrors.tag, 'defaultRedirect') ?? '').trim() || /<error\b/i.test(customErrors.body)));
    if (!(mode && /^off$/i.test(mode)) && !hasPage) {
      add(
        {
          key: 'customErrors.page',
          title: customErrors ? 'customErrors has no error page of its own' : 'No custom error page is configured',
          severity: 'medium',
          cwe: [209, 12],
          why: 'Without an error page of its own, ASP.NET answers an error with its standard page ("Server Error in \'/\' Application"), which names the framework and explains its error settings to the caller.',
          fix: 'Turn custom errors on with a plain error page of the application\'s own.',
        },
        root,
        customErrors?.line ?? webLine,
      );
    }

    // 2. X-AspNet-Version, sent unless httpRuntime switches it off.
    const httpRuntime = web ? section(xml, 'httpRuntime', web.bodyStart, web.bodyStart + web.body.length) : null;
    if (!httpRuntime || !/^false$/i.test(attribute(httpRuntime.tag, 'enableVersionHeader') ?? '')) {
      add(
        { key: 'httpRuntime.enableVersionHeader', title: 'The X-AspNet-Version header is sent', severity: 'low', cwe: [497, 200], why: 'Every response tells the caller which ASP.NET version runs the application.', fix: 'Set enableVersionHeader="false" on httpRuntime.' },
        root,
        httpRuntime?.line ?? webLine,
      );
    }

    // 3. X-Powered-By, added by IIS unless the application's customHeaders take it out.
    const removesPoweredBy = cleared || Boolean(customHeaders && /<remove\b[^>]*\bname\s*=\s*["']X-Powered-By["']/i.test(customHeaders.body)) || Boolean(inCode(headerRemoval('X-Powered-By')));
    if (!removesPoweredBy) {
      add(
        { key: 'customHeaders.X-Powered-By', title: 'The X-Powered-By header is sent', severity: 'low', cwe: [497, 200], why: 'Every response says the server runs ASP.NET.', fix: 'Remove X-Powered-By in httpProtocol customHeaders.' },
        root,
        customHeaders?.line ?? httpProtocol?.line ?? serverLine,
      );
    }

    // 4. Server, which IIS adds itself. A customHeaders <remove name="Server"> does not take it out.
    const security = inServer('security');
    const requestFiltering = security ? section(xml, 'requestFiltering', security.bodyStart, security.bodyStart + security.body.length) : null;
    const outboundRules = inServer('outboundRules');
    const removesServer =
      /^true$/i.test(requestFiltering ? attribute(requestFiltering.tag, 'removeServerHeader') ?? '' : '') ||
      Boolean(outboundRules && /RESPONSE_SERVER/i.test(outboundRules.body)) ||
      Boolean(inCode(headerRemoval('Server')));
    if (!removesServer) {
      add(
        { key: 'serverHeader', title: 'The Server header names the web server and its version', severity: 'low', cwe: [497, 200], why: 'IIS adds "Server: Microsoft-IIS/<version>" to every response unless it is told not to.', fix: 'Set removeServerHeader="true" on requestFiltering, or remove the header in the application.' },
        root,
        requestFiltering?.line ?? serverLine,
      );
    }

    // 5. X-AspNetMvc-Version, added by MVC itself unless the application switches it off at start.
    const usesMvc = /System\.Web\.Mvc/i.test(xml) || /id\s*=\s*["']Microsoft\.AspNet\.Mvc["']/i.test(files[join(dir, 'packages.config')] ?? '');
    const global = code.find((c) => /(^|\/)Global\.asax\.cs$/i.test(c.file));
    if (usesMvc && !inCode(/MvcHandler\s*\.\s*DisableMvcResponseHeader\s*=\s*true/)) {
      const start = global ? /\bApplication_Start\s*\(/.exec(global.code) : null;
      add(
        { key: 'mvc.versionHeader', title: 'The X-AspNetMvc-Version header is sent', severity: 'low', cwe: [497, 200], why: 'Every MVC response tells the caller which MVC version runs the application.', fix: 'Set MvcHandler.DisableMvcResponseHeader = true in Application_Start.' },
        global?.file ?? root,
        global && start ? lineAt(global.code, start.index) : topLine,
      );
    }

    // 6. Security headers. A Content-Security-Policy with frame-ancestors does the work of X-Frame-Options.
    const csp = headerAdds.find((h) => h.name.toLowerCase() === 'content-security-policy')?.value ?? '';
    const missing = SECURITY_HEADERS.filter((h) => !headerSet(h.name) && !(h.name === 'X-Frame-Options' && /frame-ancestors/i.test(csp))).map((h) => h.name);
    if (missing.length) {
      add(
        {
          key: 'securityHeaders',
          title: `Security headers are not set: ${missing.join(', ')}`,
          severity: 'low',
          cwe: missing.includes('X-Frame-Options') ? [693, 1021] : [693],
          why: 'Neither the application nor its web.config sets these headers. A server in front may add them; this finding is about what the application itself sends.',
          fix: 'Add the missing headers to httpProtocol customHeaders.',
        },
        root,
        customHeaders?.line ?? httpProtocol?.line ?? serverLine,
        { missingHeaders: missing },
      );
    }

    // 7. TRACE and TRACK, which echo a request back and are never needed by an application.
    const verbs = requestFiltering ? section(xml, 'verbs', requestFiltering.bodyStart, requestFiltering.bodyStart + requestFiltering.body.length) : null;
    const refused = (verb: string) =>
      Boolean(verbs) &&
      (new RegExp(`<add\\b[^>]*\\bverb\\s*=\\s*["']${verb}["'][^>]*\\ballowed\\s*=\\s*["']false["']|<add\\b[^>]*\\ballowed\\s*=\\s*["']false["'][^>]*\\bverb\\s*=\\s*["']${verb}["']`, 'i').test(verbs!.body) ||
        (/^false$/i.test(attribute(verbs!.tag, 'allowUnlisted') ?? '') && !new RegExp(`\\bverb\\s*=\\s*["']${verb}["']`, 'i').test(verbs!.body)));
    if (!refused('TRACE') || !refused('TRACK')) {
      add(
        { key: 'httpMethods.trace', title: 'TRACE and TRACK requests are not refused', severity: 'low', cwe: [16, 200], why: 'TRACE echoes a request back to the caller, cookies included, and an application never needs it.', fix: 'Refuse TRACE and TRACK in requestFiltering verbs.' },
        root,
        verbs?.line ?? requestFiltering?.line ?? serverLine,
      );
    }

    // 8. CORS open to every origin, in web.config or in Web API code.
    const anyOrigin = headerAdds.find((h) => h.name.toLowerCase() === 'access-control-allow-origin' && h.value.trim() === '*');
    const corsSpec: Spec = { key: 'cors.allowAnyOrigin', title: 'CORS allows any origin', severity: 'medium', cwe: [942], why: 'Any website can call this application from a visitor\'s browser and read the answer.', fix: 'Allow only the origins that should call the application.' };
    if (anyOrigin) add(corsSpec, root, lineAt(xml, anyOrigin.at));
    for (const c of code) {
      const m = /EnableCors(?:Attribute)?\s*\(\s*(?:origins\s*:\s*)?"\*"/.exec(c.code);
      if (m) add(corsSpec, c.file, lineAt(c.code, m.index));
    }
  }
  return out;
}
