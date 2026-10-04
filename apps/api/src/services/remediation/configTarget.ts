/**
 * Turning a web.config finding into something the fix engine can act on (Remediate search, 4 Oct 2026).
 *
 * The analyzer records a setting (such as compilation.debug) and the line it found it on. This finds
 * that element's start tag in the file as it is now, and the attribute value inside it, and hands the
 * fix engine exactly that: the tag as the only region it may edit, the value as what to change.
 */
import { LineIndex, type FixContext, type VulnClass } from '@aisecurity/fix-adapters';
import { CONFIG_FIX_CLASSES } from './search/fixability';

/** The element and attribute each setting lives on (see analyzers/dotnetConfig.ts). */
const SETTING_AT: Readonly<Record<string, { elements: string[]; attribute: string }>> = {
  'compilation.debug': { elements: ['compilation'], attribute: 'debug' },
  'customErrors.mode': { elements: ['customErrors'], attribute: 'mode' },
  'httpCookies.httpOnlyCookies': { elements: ['httpCookies'], attribute: 'httpOnlyCookies' },
  'cookies.requireSSL': { elements: ['httpCookies', 'forms'], attribute: 'requireSSL' },
  'forms.protection': { elements: ['forms'], attribute: 'protection' },
  'machineKey.validation': { elements: ['machineKey'], attribute: 'validation' },
  directoryBrowse: { elements: ['directoryBrowse'], attribute: 'enabled' },
  'trace.enabled': { elements: ['trace'], attribute: 'enabled' },
};

export type ConfigTarget =
  | { ok: true; vulnClass: VulnClass; context: FixContext }
  | { ok: false; reason: string };

/**
 * The fix context for one configuration finding. The start tag nearest the recorded line that has the
 * setting's attribute is chosen, so a file with several such elements is fixed where the finding is.
 */
export function configTarget(filePath: string, content: string, key: string, line: number | null): ConfigTarget {
  const vulnClass = CONFIG_FIX_CLASSES[key];
  const at = SETTING_AT[key];
  if (!vulnClass || !at) return { ok: false, reason: `There is no fix pattern for the ${key} setting.` };

  const index = new LineIndex(content);
  const tags: Array<{ start: number; end: number; valueStart: number; valueEnd: number; line: number }> = [];
  const tagRe = new RegExp(`<\\s*(?:${at.elements.join('|')})\\b[^>]*>`, 'gi');
  const attrRe = new RegExp(`\\b${at.attribute}\\s*=\\s*(["'])([^"']*)\\1`, 'i');
  for (let m = tagRe.exec(content); m; m = tagRe.exec(content)) {
    const attr = attrRe.exec(m[0]);
    if (!attr) continue;
    const valueEnd = m.index + attr.index + attr[0].length - 1;
    tags.push({ start: m.index, end: m.index + m[0].length, valueStart: valueEnd - attr[2].length, valueEnd, line: index.lineOf(m.index) });
  }
  if (!tags.length) return { ok: false, reason: `The ${key} setting is no longer in ${filePath}.` };
  const tag = tags.reduce((best, t) => (Math.abs(t.line - (line ?? t.line)) < Math.abs(best.line - (line ?? best.line)) ? t : best), tags[0]);

  return {
    ok: true,
    vulnClass,
    context: {
      filePath,
      language: 'config',
      content,
      scope: { start: tag.start, end: tag.end, startLine: tag.line, endLine: index.lineOf(Math.max(tag.start, tag.end - 1)) },
      vulnClass,
      match: { start: tag.valueStart, end: tag.valueEnd },
      project: { npmDependencies: new Set() },
    },
  };
}
