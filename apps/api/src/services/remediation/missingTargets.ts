/**
 * Where and how a missing protection is fixed (5 Oct 2026).
 *
 * A finding such as "The Server header names the web server" is anchored on <system.webServer>, but it
 * can be closed in more than one place: first in web.config (removeServerHeader, IIS 10), and if the
 * running application shows the header is still there, in the application's own code
 * (Global.asax.cs). Each place is an approach; they are tried in order, and the architecture is
 * never changed: each approach only adds the setting where that kind of setting already lives.
 */
import { LineIndex, type FixContext, type VulnClass } from '@aisecurity/fix-adapters';
import { aspNetRoots } from '../../analyzers/dotnetConfigMissing';

export interface Approach {
  file: string;
  content: string;
  context: FixContext;
}

type Place = { kind: 'config'; section: 'system.web' | 'system.webServer' } | { kind: 'global' } | { kind: 'finding-file' };

/** For each missing-protection key, where its fixes go, in the order they are tried. */
const APPROACHES: Readonly<Record<string, Array<{ vulnClass: VulnClass; place: Place }>>> = {
  'customErrors.page': [{ vulnClass: 'config-custom-error-page', place: { kind: 'config', section: 'system.web' } }],
  'httpRuntime.enableVersionHeader': [{ vulnClass: 'config-version-header', place: { kind: 'config', section: 'system.web' } }],
  'customHeaders.X-Powered-By': [{ vulnClass: 'config-powered-by-header', place: { kind: 'config', section: 'system.webServer' } }],
  serverHeader: [
    { vulnClass: 'config-server-header', place: { kind: 'config', section: 'system.webServer' } },
    { vulnClass: 'code-server-header', place: { kind: 'global' } },
  ],
  securityHeaders: [{ vulnClass: 'config-security-headers', place: { kind: 'config', section: 'system.webServer' } }],
  'httpMethods.trace': [{ vulnClass: 'config-trace-verbs', place: { kind: 'config', section: 'system.webServer' } }],
  'mvc.versionHeader': [{ vulnClass: 'code-mvc-version-header', place: { kind: 'global' } }],
  'cors.allowAnyOrigin': [{ vulnClass: 'config-cors-any-origin', place: { kind: 'finding-file' } }],
};

/** The fix class named for a missing-protection key, for "can this be fixed" answers. */
export function missingFixClass(key: string): VulnClass | null {
  return APPROACHES[key]?.[0]?.vulnClass ?? null;
}

export function isMissingKey(key: string): boolean {
  return key in APPROACHES;
}

const dirOf = (file: string) => (file.includes('/') ? file.slice(0, file.lastIndexOf('/')) : '');

/** The application root web.config a finding belongs to: its own file, or the root beside it. */
function rootConfig(files: Readonly<Record<string, string>>, findingFile: string): string | null {
  const roots = aspNetRoots(files);
  if (roots.includes(findingFile)) return findingFile;
  const dir = dirOf(findingFile);
  return roots.find((r) => dirOf(r) === dir) ?? roots[0] ?? null;
}

function globalOf(files: Readonly<Record<string, string>>, root: string): string | null {
  const want = `${dirOf(root) ? `${dirOf(root)}/` : ''}global.asax.cs`.toLowerCase();
  return Object.keys(files).find((f) => f.toLowerCase() === want) ?? null;
}

/** The section the setting belongs in, or <configuration> when that section is not there yet. */
function configScope(content: string, section: string): { start: number; end: number } | null {
  const active = content.replace(/<!--[\s\S]*?(?:-->|$)/g, (c) => c.replace(/[^\n]/g, ' '));
  for (const name of [section, 'configuration']) {
    const open = new RegExp(`<${name.replace('.', '\\.')}(?=[\\s/>])[^>]*?(\\/?)>`, 'i').exec(active);
    if (!open) continue;
    if (open[1] === '/') return { start: open.index, end: open.index + open[0].length };
    const close = new RegExp(`</${name.replace('.', '\\.')}\\s*>`, 'i');
    const rest = close.exec(active.slice(open.index));
    if (rest) return { start: open.index, end: open.index + rest.index + rest[0].length };
  }
  return null;
}

/**
 * The approaches for one missing-protection finding, in order, against `files` as they are now
 * (which, during "fix all", already hold the fixes made before this one).
 */
export function approachesFor(
  key: string,
  findingFile: string,
  files: Readonly<Record<string, string>>,
  options?: Readonly<Record<string, string>>
): { approaches: Approach[]; reason: string | null } {
  const plan = APPROACHES[key];
  if (!plan) return { approaches: [], reason: `There is no fix pattern for ${key}.` };
  const root = rootConfig(files, findingFile);
  const approaches: Approach[] = [];
  const reasons: string[] = [];
  for (const step of plan) {
    const file = step.place.kind === 'config' ? root : step.place.kind === 'global' ? (root ? globalOf(files, root) : null) : findingFile;
    if (!file || files[file] === undefined) {
      reasons.push(step.place.kind === 'global' ? 'There is no Global.asax.cs beside the application\'s web.config.' : 'The application\'s web.config is not in the upload.');
      continue;
    }
    const content = files[file];
    const language = /\.cs$/i.test(file) ? 'cs' : 'config';
    const vulnClass: VulnClass = language === 'cs' && step.vulnClass === 'config-cors-any-origin' ? 'code-cors-any-origin' : step.vulnClass;
    const span = language === 'config' ? configScope(content, step.place.kind === 'config' ? step.place.section : 'system.webServer') : { start: 0, end: content.length };
    if (!span) {
      reasons.push(`${file} has no <configuration> element.`);
      continue;
    }
    const index = new LineIndex(content);
    approaches.push({
      file,
      content,
      context: {
        filePath: file,
        language,
        content,
        scope: { start: span.start, end: span.end, startLine: index.lineOf(span.start), endLine: index.lineOf(Math.max(span.start, span.end - 1)) },
        vulnClass,
        match: { start: span.start, end: span.start },
        project: { npmDependencies: new Set() },
        ...(options ? { options } : {}),
      },
    });
  }
  return { approaches, reason: approaches.length ? null : reasons.join(' ') || `There is no place to fix ${key}.` };
}
