/**
 * Fixes for settings in an XML configuration file (web.config), one strategy per setting.
 *
 * Each one changes the value of one attribute on the flagged element and nothing else: the scope is
 * the element's start tag and the match is the attribute value. A value that is not the weak one is
 * left alone. Settings that change what users or clients experience (cookies, forms tickets, machine
 * keys) are marked for review: right in principle, but a person confirms the site can take them.
 */
import type { CompatRisk, FixStrategy, RemediationClass, StrategyOutcome, VulnClass } from '../types';

interface SettingFix {
  id: string;
  title: string;
  vulnClass: VulnClass;
  /** Elements the attribute may sit on (lower-case). */
  elements: string[];
  attribute: string;
  /** The weak values this fix replaces. */
  weak: RegExp;
  to: string;
  whySafer: string;
  remediationClass: RemediationClass;
  compatRisk: CompatRisk;
  controlIntroduced: string;
  validation: string[];
}

function settingFix(spec: SettingFix): FixStrategy {
  return {
    id: spec.id,
    title: spec.title,
    vulnClasses: [spec.vulnClass],
    traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 1 },
    appliesTo: (ctx) => ctx.language === 'config',
    propose(ctx): StrategyOutcome {
      const tag = ctx.content.slice(ctx.scope.start, ctx.scope.end);
      const element = /^<\s*([\w.:-]+)/.exec(tag)?.[1]?.toLowerCase();
      if (!element || !spec.elements.includes(element)) {
        return { kind: 'no_safe_fix', reason: `The flagged text is not a <${spec.elements.join('> or <')}> element.` };
      }
      const attribute = new RegExp(`\\b${spec.attribute}\\s*=\\s*(["'])([^"']*)\\1`, 'i').exec(tag);
      if (!attribute) return { kind: 'no_safe_fix', reason: `<${element}> has no ${spec.attribute} attribute to change.` };
      const value = attribute[2];
      if (!spec.weak.test(value)) {
        return { kind: 'no_safe_fix', reason: `${spec.attribute}="${value}" is not the weak setting this fix replaces.` };
      }
      const valueStart = ctx.scope.start + attribute.index + attribute[0].length - 1 - value.length;
      return {
        kind: 'fix',
        edits: [{ start: valueStart, end: valueStart + value.length, text: spec.to }],
        helpers: [],
        summary: `<${element} ${spec.attribute}="${value}"> → ${spec.attribute}="${spec.to}".`,
        whySafer: spec.whySafer,
        remediationClass: spec.remediationClass,
        compatRisk: spec.compatRisk,
        controlIntroduced: spec.controlIntroduced,
        validation: spec.validation,
      };
    },
  };
}

export const configCompilationDebug = settingFix({
  id: 'config-compilation-release',
  title: 'Compile without debug',
  vulnClass: 'config-compilation-debug',
  elements: ['compilation'],
  attribute: 'debug',
  weak: /^true$/i,
  to: 'false',
  whySafer: 'Debug compilation keeps debug symbols, skips optimisations and makes error pages show source. Release compilation does neither.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'release compilation',
  validation: ['Build and start the site: every page still loads.'],
});

export const configCustomErrors = settingFix({
  id: 'config-custom-errors-remote-only',
  title: 'Show error details only on the server itself',
  vulnClass: 'config-custom-errors',
  elements: ['customerrors'],
  attribute: 'mode',
  weak: /^off$/i,
  to: 'RemoteOnly',
  whySafer: 'With customErrors Off, every caller sees exception details and stack traces. RemoteOnly shows them only to a browser on the server, and a generic error page to everyone else.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'generic error pages for remote callers',
  validation: ['Cause an error from another machine: the response is a generic error page without a stack trace.'],
});

export const configHttpOnlyCookies = settingFix({
  id: 'config-cookies-httponly',
  title: 'Hide cookies from page scripts',
  vulnClass: 'config-cookie-httponly',
  elements: ['httpcookies'],
  attribute: 'httpOnlyCookies',
  weak: /^false$/i,
  to: 'true',
  whySafer: 'Cookies without HttpOnly can be read by any script on the page, so one XSS bug hands over the session. HttpOnly cookies are sent to the server but invisible to scripts.',
  remediationClass: 'REVIEW_BEFORE_FIX',
  compatRisk: 'MEDIUM',
  controlIntroduced: 'HttpOnly cookies',
  validation: ['Check that no page script reads a cookie value (document.cookie); sign in and use the site normally.'],
});

export const configRequireSsl = settingFix({
  id: 'config-cookies-require-ssl',
  title: 'Send cookies only over HTTPS',
  vulnClass: 'config-cookie-secure',
  elements: ['httpcookies', 'forms'],
  attribute: 'requireSSL',
  weak: /^false$/i,
  to: 'true',
  whySafer: 'A cookie without the Secure flag also travels over plain HTTP, where anyone on the network can read it. requireSSL keeps it to HTTPS.',
  remediationClass: 'REVIEW_BEFORE_FIX',
  compatRisk: 'MEDIUM',
  controlIntroduced: 'Secure cookies',
  validation: ['The site must be served over HTTPS; sign in over HTTPS and confirm the session works.'],
});

export const configFormsProtection = settingFix({
  id: 'config-forms-protection-all',
  title: 'Encrypt and validate the forms ticket',
  vulnClass: 'config-forms-protection',
  elements: ['forms'],
  attribute: 'protection',
  weak: /^none$/i,
  to: 'All',
  whySafer: 'protection="None" sends the forms authentication ticket neither encrypted nor validated, so a caller can read and forge it. All encrypts it and checks its signature.',
  remediationClass: 'REVIEW_BEFORE_FIX',
  compatRisk: 'MEDIUM',
  controlIntroduced: 'encrypted and validated forms tickets',
  validation: ['Users currently signed in must sign in again; on a server farm every server needs the same machineKey.'],
});

export const configMachineKeyValidation = settingFix({
  id: 'config-machinekey-hmacsha256',
  title: 'Sign view state and tickets with HMAC-SHA256',
  vulnClass: 'config-machinekey-validation',
  elements: ['machinekey'],
  attribute: 'validation',
  weak: /^(md5|sha1)$/i,
  to: 'HMACSHA256',
  whySafer: 'MD5 and SHA1 are broken for signing, so view state and forms tickets protected by them can be forged. HMAC-SHA256 is not.',
  remediationClass: 'REVIEW_BEFORE_FIX',
  compatRisk: 'MEDIUM',
  controlIntroduced: 'HMAC-SHA256 message authentication',
  validation: ['Existing forms tickets and view state become invalid: users sign in again. Every server in a farm needs the same setting.'],
});

export const configDirectoryBrowse = settingFix({
  id: 'config-directory-browse-off',
  title: 'Turn directory listing off',
  vulnClass: 'config-directory-browse',
  elements: ['directorybrowse'],
  attribute: 'enabled',
  weak: /^true$/i,
  to: 'false',
  whySafer: 'With directory browsing on, a request for a folder lists every file in it, including ones never meant to be linked. Off, the server refuses the listing.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'no directory listings',
  validation: ['Request a folder URL with no default document: the server answers 403 or 404, not a file list.'],
});

export const configTraceOff = settingFix({
  id: 'config-trace-off',
  title: 'Turn ASP.NET tracing off',
  vulnClass: 'config-trace',
  elements: ['trace'],
  attribute: 'enabled',
  weak: /^true$/i,
  to: 'false',
  whySafer: 'With tracing on, trace.axd shows recent requests with their headers, cookies and form values. Off, it is gone.',
  remediationClass: 'SAFE_TO_AUTOFIX',
  compatRisk: 'LOW',
  controlIntroduced: 'tracing disabled',
  validation: ['Request /trace.axd: the server no longer shows the trace page.'],
});

export const CONFIG_STRATEGIES: readonly FixStrategy[] = [
  configCompilationDebug,
  configCustomErrors,
  configHttpOnlyCookies,
  configRequireSsl,
  configFormsProtection,
  configMachineKeyValidation,
  configDirectoryBrowse,
  configTraceOff,
];
