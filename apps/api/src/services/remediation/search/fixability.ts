/**
 * Can SPECTRA fix this finding automatically, and how? (Remediate search, 4 Oct 2026)
 *
 * "Automatic" only means a fix pattern exists for this kind. Whether a fix is kept is decided later,
 * when it has passed every check that could run; until then nothing is called fixed.
 */
import { createDefaultRegistry, type VulnClass } from '@aisecurity/fix-adapters';
import { missingFixClass } from '../missingTargets';

export type FixMethod = 'code-pattern' | 'config-setting' | 'library-upgrade';

export interface Fixability {
  automatic: boolean;
  method: FixMethod | null;
  detail: string;
}

const registry = createDefaultRegistry();

function patternsFor(vulnClass: VulnClass): number {
  return registry.all().filter((s) => s.vulnClasses.includes(vulnClass)).length;
}

/**
 * Configuration findings (analyzers/dotnetConfig.ts) whose setting a fix pattern can correct. A
 * connection-string password and a request size limit are left out on purpose: a secret has to move
 * to a secret store, and a size limit is a decision about the application, not a mistake.
 */
export const CONFIG_FIX_CLASSES: Readonly<Record<string, VulnClass>> = {
  'compilation.debug': 'config-compilation-debug',
  'customErrors.mode': 'config-custom-errors',
  'httpCookies.httpOnlyCookies': 'config-cookie-httponly',
  'cookies.requireSSL': 'config-cookie-secure',
  'forms.protection': 'config-forms-protection',
  'machineKey.validation': 'config-machinekey-validation',
  directoryBrowse: 'config-directory-browse',
  'trace.enabled': 'config-trace',
};

/**
 * The fix class of a configuration finding's rule id, when there is a pattern for it: a setting
 * switched off, or a protection that is missing (missingTargets.ts).
 */
export function configFixClass(ruleId: string): VulnClass | null {
  const key = /^aise\.dotnet\.config\.(.+)$/.exec(ruleId)?.[1];
  return key ? CONFIG_FIX_CLASSES[key] ?? missingFixClass(key) : null;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

export function fixabilityOfFixable(vulnClass: VulnClass): Fixability {
  const n = patternsFor(vulnClass);
  return n
    ? { automatic: true, method: 'code-pattern', detail: `SPECTRA has ${plural(n, 'fix pattern')} for this kind. A fix is kept only after it passes every check that can run.` }
    : { automatic: false, method: null, detail: 'No automatic fix pattern for this kind yet. The guide says how to fix it by hand.' };
}

export function fixabilityOfScan(f: { kind: string; ruleId: string; package?: { name: string; fixedVersion: string | null } | null }): Fixability {
  if (f.kind === 'dependency') {
    return {
      automatic: false,
      method: 'library-upgrade',
      detail: f.package?.fixedVersion
        ? `Upgrade ${f.package.name} to ${f.package.fixedVersion} or later. Automatic library upgrades are not built yet.`
        : `No fixed version of ${f.package?.name ?? 'this library'} is published yet. The guide says what to do meanwhile.`,
    };
  }
  const configClass = configFixClass(f.ruleId);
  if (configClass) {
    return { automatic: true, method: 'config-setting', detail: 'SPECTRA can correct this setting. The fix is kept only after it passes every check that can run.' };
  }
  if (f.kind === 'secret') {
    return { automatic: false, method: null, detail: 'A leaked secret cannot be fixed by editing code: revoke it, issue a new one, and load it from a secret store.' };
  }
  return { automatic: false, method: null, detail: 'No automatic fix pattern for this kind yet. The guide says how to fix it by hand.' };
}
