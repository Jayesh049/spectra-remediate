/**
 * Fixes for protections a classic ASP.NET application's web.config leaves out (5 Oct 2026).
 *
 * Each one adds what is missing, in the section it belongs to, and changes nothing else: an existing
 * section is extended (a header added to <customHeaders>, an attribute to <httpRuntime>), a missing
 * one is created inside its parent. Sections inside comments do not count, so a commented-out
 * <httpProtocol> is left as it is and a real one is added. Run twice, a fix finds its work done.
 *
 * The scope the caller hands in is the section the setting belongs in (<system.web>,
 * <system.webServer>) or <configuration> when that section does not exist yet.
 */
import type { CompatRisk, Edit, FixContext, FixStrategy, RemediationClass, StrategyOutcome, VulnClass } from '../types';
import { activeXml, attributeOf, childElements, deepestSection, findElement, indentUnit, insertChildren, setAttribute, wrap, xmlAttr } from './xmlEdit';

interface Done {
  edits: Edit[];
  summary: string;
  files?: Array<{ path: string; content: string; why: string }>;
}

interface MissingFix {
  id: string;
  title: string;
  vulnClass: VulnClass;
  whySafer: string;
  remediationClass: RemediationClass;
  compatRisk: CompatRisk;
  controlIntroduced: string;
  validation: string[];
  /** The edits, or why there is nothing safe to do (already done, a choice is missing). */
  apply(ctx: FixContext): Done | { reason: string; guidance?: string };
}

function missingFix(spec: MissingFix): FixStrategy {
  return {
    id: spec.id,
    title: spec.title,
    vulnClasses: [spec.vulnClass],
    traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 1 },
    appliesTo: (ctx) => ctx.language === 'config',
    propose(ctx): StrategyOutcome {
      if (!findElement(ctx.content, 'configuration')) return { kind: 'no_safe_fix', reason: 'The file has no active <configuration> element.' };
      const done = spec.apply(ctx);
      if ('reason' in done) return { kind: 'no_safe_fix', reason: done.reason, ...(done.guidance ? { guidance: done.guidance } : {}) };
      return {
        kind: 'fix',
        edits: done.edits,
        helpers: [],
        summary: done.summary,
        whySafer: spec.whySafer,
        remediationClass: spec.remediationClass,
        compatRisk: spec.compatRisk,
        controlIntroduced: spec.controlIntroduced,
        validation: spec.validation,
        ...(done.files?.length ? { files: done.files } : {}),
      };
    },
  };
}

/** Put `leaf` lines under the section path, creating the missing wrappers. */
function addUnder(xml: string, path: readonly string[], leaf: readonly string[]): Edit[] | null {
  const at = deepestSection(xml, path);
  if (!at) return null;
  return insertChildren(xml, at.parent, wrap(at.missing, leaf, indentUnit(xml)));
}

const WEB = ['configuration', 'system.web'];
const SERVER = ['configuration', 'system.webServer'];
const HEADERS = [...SERVER, 'httpProtocol', 'customHeaders'];
const FILTERING = [...SERVER, 'security', 'requestFiltering'];

/** The active <customHeaders> under <system.webServer><httpProtocol>, if there is one. */
function customHeaders(xml: string) {
  const at = deepestSection(xml, HEADERS);
  return at && at.missing.length === 0 ? at.parent : null;
}

/** What the active <customHeaders> does to a header: "add", "remove", or nothing. */
function headerEntry(xml: string, name: string): { add?: string; remove: boolean; cleared: boolean } {
  const section = customHeaders(xml);
  if (!section || section.selfClosing) return { remove: false, cleared: false };
  const body = activeXml(xml).slice(section.openEnd, section.closeStart);
  const re = (kind: string) => new RegExp(`<${kind}\\b[^>]*\\bname\\s*=\\s*["']${name.replace(/[-]/g, '\\-')}["'][^>]*>`, 'i');
  const add = re('add').exec(body);
  return { add: add ? attributeOf(add[0], 'value') ?? '' : undefined, remove: re('remove').test(body), cleared: /<clear\b/i.test(body) };
}

const ERROR_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Something went wrong</title>
</head>
<body>
  <h1>Something went wrong</h1>
  <p>The request could not be completed. Please try again later.</p>
</body>
</html>
`;

export const configCustomErrorPage = missingFix({
  id: 'config-custom-error-page',
  title: 'Answer errors with a page of the application\'s own',
  vulnClass: 'config-custom-error-page',
  whySafer:
    "Without an error page of its own, ASP.NET answers an error with its standard page, which names the framework and explains its error settings to the caller. With customErrors On and a plain page, every caller, local or remote, sees only that page; the details stay in the server's logs.",
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'a generic error page',
  validation: ["Request a page that fails (for example /|~.aspx): the answer is the plain error page, without \"Server Error in '/' Application\".", 'Web API answers are not affected: they set their own error responses.'],
  apply(ctx) {
    const xml = ctx.content;
    const web = deepestSection(xml, WEB);
    if (!web) return { reason: 'The file has no <configuration> element to add <system.web> to.' };
    const existing = web.missing.length === 0 && !web.parent.selfClosing ? findElement(xml, 'customErrors', web.parent.openEnd, web.parent.closeStart) : null;
    const page = ctx.options?.errorPage?.trim() || '~/Error.html';
    const files = page === '~/Error.html' ? [{ path: 'Error.html', content: ERROR_PAGE, why: 'The plain page customErrors sends every caller to.' }] : [];
    if (existing) {
      const mode = attributeOf(existing.tag, 'mode') ?? 'RemoteOnly';
      const redirect = attributeOf(existing.tag, 'defaultRedirect');
      if (/^on$/i.test(mode) && redirect?.trim()) return { reason: 'customErrors is already On with a page of its own.' };
      // "On" rather than RemoteOnly: RemoteOnly still shows the full page to anyone on the server,
      // which is also how a retest on this machine would see it.
      const edits = [setAttribute(xml, existing, 'mode', 'On')];
      if (!redirect?.trim()) edits.push(setAttribute(xml, existing, 'defaultRedirect', page));
      return { edits: mergeSameTag(xml, existing, edits), summary: `customErrors mode="${mode}" now mode="On" with defaultRedirect="${redirect?.trim() || page}".`, files: redirect?.trim() ? [] : files };
    }
    const edits = addUnder(xml, WEB, [`<customErrors mode="On" defaultRedirect="${xmlAttr(page)}" />`]);
    if (!edits) return { reason: 'There is no place to add <customErrors>.' };
    return { edits, summary: `Added <customErrors mode="On" defaultRedirect="${page}" /> to <system.web>${files.length ? ', and the plain Error.html it points at' : ''}.`, files };
  },
});

/** Two edits to one start tag are combined into one replacement, so they cannot overlap. */
function mergeSameTag(xml: string, element: { start: number; openEnd: number; tag: string }, edits: Edit[]): Edit[] {
  const sorted = [...edits].sort((a, b) => b.start - a.start);
  let tag = element.tag;
  for (const e of sorted) tag = tag.slice(0, e.start - element.start) + e.text + tag.slice(e.end - element.start);
  return [{ start: element.start, end: element.openEnd, text: tag }];
}

export const configVersionHeader = missingFix({
  id: 'config-version-header-off',
  title: 'Stop sending the X-AspNet-Version header',
  vulnClass: 'config-version-header',
  whySafer: 'Every response names the ASP.NET version, which tells a caller which published weaknesses to try. enableVersionHeader="false" leaves the header out; nothing reads it.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'no version header',
  validation: ['Request any page: the response has no X-AspNet-Version header.'],
  apply(ctx) {
    const xml = ctx.content;
    const web = deepestSection(xml, WEB);
    if (!web) return { reason: 'The file has no <configuration> element to add <system.web> to.' };
    const runtime = web.missing.length === 0 && !web.parent.selfClosing ? findElement(xml, 'httpRuntime', web.parent.openEnd, web.parent.closeStart) : null;
    if (runtime) {
      if (/^false$/i.test(attributeOf(runtime.tag, 'enableVersionHeader') ?? '')) return { reason: 'enableVersionHeader is already false.' };
      return { edits: [setAttribute(xml, runtime, 'enableVersionHeader', 'false')], summary: 'httpRuntime now has enableVersionHeader="false".' };
    }
    const edits = addUnder(xml, WEB, ['<httpRuntime enableVersionHeader="false" />']);
    return edits ? { edits, summary: 'Added <httpRuntime enableVersionHeader="false" /> to <system.web>.' } : { reason: 'There is no place to add <httpRuntime>.' };
  },
});

export const configPoweredByHeader = missingFix({
  id: 'config-remove-x-powered-by',
  title: 'Stop sending the X-Powered-By header',
  vulnClass: 'config-powered-by-header',
  whySafer: 'IIS adds "X-Powered-By: ASP.NET" to every response. Removing it in the application\'s customHeaders keeps the technology out of the answer; nothing reads it.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'no X-Powered-By header',
  validation: ['Request any page: the response has no X-Powered-By header.'],
  apply(ctx) {
    const xml = ctx.content;
    const entry = headerEntry(xml, 'X-Powered-By');
    if (entry.remove || entry.cleared) return { reason: 'customHeaders already removes X-Powered-By.' };
    const edits = addUnder(xml, HEADERS, ['<remove name="X-Powered-By" />']);
    return edits ? { edits, summary: 'customHeaders now removes X-Powered-By.' } : { reason: 'There is no place to add <customHeaders>.' };
  },
});

export const configServerHeader = missingFix({
  id: 'config-remove-server-header',
  title: 'Stop IIS naming itself in the Server header',
  vulnClass: 'config-server-header',
  whySafer: 'IIS adds "Server: Microsoft-IIS/<version>" to every response. removeServerHeader="true" on requestFiltering leaves it out (IIS 10 and later); nothing reads it.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'no Server header',
  validation: ['Request any page: the response has no Server header.', 'IIS older than 10 does not know removeServerHeader and refuses the file; the other fix removes the header in the application instead.'],
  apply(ctx) {
    const xml = ctx.content;
    const at = deepestSection(xml, FILTERING);
    if (!at) return { reason: 'The file has no <configuration> element.' };
    if (at.missing.length === 0) {
      if (/^true$/i.test(attributeOf(at.parent.tag, 'removeServerHeader') ?? '')) return { reason: 'requestFiltering already removes the Server header.' };
      return { edits: [setAttribute(xml, at.parent, 'removeServerHeader', 'true')], summary: 'requestFiltering now has removeServerHeader="true".' };
    }
    const leafName = at.missing[at.missing.length - 1];
    const leaf = [`<${leafName} removeServerHeader="true" />`];
    return { edits: insertChildren(xml, at.parent, wrap(at.missing.slice(0, -1), leaf, indentUnit(xml))), summary: 'Added <requestFiltering removeServerHeader="true" /> under <system.webServer><security>.' };
  },
});

/** The headers added, with the value each gets unless the person chose another. */
function headerValues(options: Readonly<Record<string, string>> | undefined): Array<[string, string]> {
  return [
    ['X-Content-Type-Options', 'nosniff'],
    ['X-Frame-Options', options?.frameOptions?.trim() || 'SAMEORIGIN'],
    ['Strict-Transport-Security', options?.hsts?.trim() || 'max-age=31536000'],
    ['Content-Security-Policy', options?.csp?.trim() || "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"],
    ['Referrer-Policy', options?.referrerPolicy?.trim() || 'strict-origin-when-cross-origin'],
    ['Permissions-Policy', options?.permissionsPolicy?.trim() || 'geolocation=(), microphone=(), camera=()'],
    // Browsers removed the filter this switched on; "0" keeps an old one from misbehaving and is
    // what audits that list the header expect to see.
    ['X-XSS-Protection', '0'],
  ];
}

export const configSecurityHeaders = missingFix({
  id: 'config-add-security-headers',
  title: 'Send the security headers browsers use',
  vulnClass: 'config-security-headers',
  whySafer:
    'Each header switches on a protection in the browser: no content-type guessing, no framing by other sites, HTTPS only, limits on where scripts load from, on what the address tells other sites, and on browser features. Each is added with a remove first, so a value set higher up in IIS is replaced rather than duplicated.',
  remediationClass: 'REVIEW_BEFORE_FIX',
  compatRisk: 'MEDIUM',
  controlIntroduced: 'browser security headers',
  validation: [
    'Open every page in a browser and look for content the Content-Security-Policy blocked (the console lists it); loosen the policy for what the pages really load.',
    'Strict-Transport-Security makes browsers use HTTPS for a year: the site must serve HTTPS.',
    'If another site frames these pages on purpose, X-Frame-Options SAMEORIGIN stops it; choose the value that fits.',
  ],
  apply(ctx) {
    const xml = ctx.content;
    const lines: string[] = [];
    const added: string[] = [];
    for (const [name, value] of headerValues(ctx.options)) {
      const entry = headerEntry(xml, name);
      if (entry.add !== undefined) continue;
      if (name === 'X-Frame-Options' && /frame-ancestors/i.test(headerEntry(xml, 'Content-Security-Policy').add ?? '')) continue;
      lines.push(`<remove name="${name}" />`, `<add name="${name}" value="${xmlAttr(value)}" />`);
      added.push(name);
    }
    if (!added.length) return { reason: 'Every security header is already set.' };
    const edits = addUnder(xml, HEADERS, lines);
    return edits ? { edits, summary: `customHeaders now sends ${added.join(', ')}.` } : { reason: 'There is no place to add <customHeaders>.' };
  },
});

export const configTraceVerbs = missingFix({
  id: 'config-refuse-trace-verbs',
  title: 'Refuse TRACE and TRACK requests',
  vulnClass: 'config-trace-verbs',
  whySafer: 'TRACE and TRACK echo a request back to the caller, cookies included, and an application never needs them. requestFiltering answers them with 404 before they reach anything else.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'TRACE and TRACK refused',
  validation: ['Send TRACE /: the answer is 404 (or 405), never the request echoed back. GET and POST work as before.'],
  apply(ctx) {
    const xml = ctx.content;
    const at = deepestSection(xml, [...FILTERING, 'verbs']);
    if (!at) return { reason: 'The file has no <configuration> element.' };
    const refused = (verb: string) => {
      if (at.missing.length || at.parent.selfClosing) return false;
      return childElements(xml, at.parent, 'add').some((a) => (attributeOf(a.tag, 'verb') ?? '').toUpperCase() === verb && /^false$/i.test(attributeOf(a.tag, 'allowed') ?? ''));
    };
    const verbs = ['TRACE', 'TRACK'].filter((v) => !refused(v));
    if (!verbs.length) return { reason: 'TRACE and TRACK are already refused.' };
    const leaf = verbs.map((v) => `<add verb="${v}" allowed="false" />`);
    return { edits: insertChildren(xml, at.parent, wrap(at.missing, leaf, indentUnit(xml))), summary: `requestFiltering now refuses ${verbs.join(' and ')}.` };
  },
});

export const configCorsOrigin = missingFix({
  id: 'config-cors-allow-list',
  title: 'Allow only the origins that should call the application',
  vulnClass: 'config-cors-any-origin',
  whySafer: 'Access-Control-Allow-Origin "*" lets any website read the answers from a visitor\'s browser. Naming the one origin that should call it closes that.',
  remediationClass: 'REVIEW_BEFORE_FIX',
  compatRisk: 'MEDIUM',
  controlIntroduced: 'a CORS allow-list',
  validation: ['Call the application from the allowed origin: it works. From any other origin, the browser refuses to read the answer.'],
  apply(ctx) {
    const xml = ctx.content;
    const origins = (ctx.options?.corsOrigins ?? '').split(/[\s,]+/).filter(Boolean);
    if (!origins.length) {
      return { reason: 'Which origins may call this application is a decision, not a guess.', guidance: 'Type the origins that should call it (for example https://app.example.org) and fix again.' };
    }
    if (origins.length > 1) {
      return { reason: 'A web.config header can name one origin only.', guidance: 'For several origins, allow them in code (EnableCorsAttribute with a list) and remove the web.config header.' };
    }
    if (!/^https?:\/\/[^\s/]+$/i.test(origins[0])) return { reason: `${origins[0]} is not an origin such as https://app.example.org.` };
    const section = customHeaders(xml);
    const add = section ? childElements(xml, section, 'add').find((a) => (attributeOf(a.tag, 'name') ?? '').toLowerCase() === 'access-control-allow-origin') : null;
    if (!add) return { reason: 'There is no Access-Control-Allow-Origin header in customHeaders to restrict.' };
    if ((attributeOf(add.tag, 'value') ?? '').trim() !== '*') return { reason: 'Access-Control-Allow-Origin already names an origin.' };
    return { edits: [setAttribute(xml, add, 'value', xmlAttr(origins[0]))], summary: `Access-Control-Allow-Origin is now ${origins[0]} instead of *.` };
  },
});

export const CONFIG_MISSING_STRATEGIES: readonly FixStrategy[] = [
  configCustomErrorPage,
  configVersionHeader,
  configPoweredByHeader,
  configServerHeader,
  configSecurityHeaders,
  configTraceVerbs,
  configCorsOrigin,
];
