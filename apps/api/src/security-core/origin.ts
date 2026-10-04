/**
 * Where a weakness comes from (mandate section 7).
 *
 * The origin decides who fixes it and how: a CODE finding gets a source patch, a CONFIGURATION
 * finding gets a setting change that is never applied blindly, a DEPENDENCY finding gets a version
 * bump, a RUNTIME finding was only seen in traffic and needs correlation before anyone edits
 * anything. The classification reads the evidence, not the rule name, so a rule that ships with a
 * configuration-shaped sink lands in the right bucket.
 */
import type { EvidenceKind, FindingOrigin } from './models';

export interface OriginInput {
  /** The scanner family that produced it: `sast`, `secret`, `dependency`, `hygiene`, `runtime`, `config`. */
  kind: string;
  ruleId?: string;
  /** Path of the primary location, when there is one. */
  path?: string;
  evidenceKinds: readonly EvidenceKind[];
}

const CONFIG_FILE = /(^|\/)(?:web\.config|appsettings(?:\.[\w-]+)?\.json|applicationhost\.config|machine\.config|launchsettings\.json|\.env(?:\.\w+)?|nginx\.conf|httpd\.conf)$/i;
const CONFIG_RULE = /\.(?:config|transport|auth\.jwt-validation|cookie|cors|csrf|error-details|debug)\b/;
const ARCHITECTURE_RULE = /\b(?:missing-auth|missing-authorize|missing-authorization|missing-ownership|idor|bola|no-rate-limit|mass-assignment|entity-overposting|excessive-exposure)\b/;
const BUSINESS_RULE = /\b(?:business-logic|workflow|race)\b/;

export function classifyOrigin(input: OriginInput): FindingOrigin {
  const kinds = new Set(input.evidenceKinds);
  const rule = input.ruleId ?? '';

  if (input.kind === 'dependency' || kinds.has('dependency')) return 'DEPENDENCY';
  if (input.kind === 'config' || kinds.has('configuration')) return 'CONFIGURATION';
  if (input.path && CONFIG_FILE.test(input.path)) return 'CONFIGURATION';
  if (CONFIG_RULE.test(rule) && !kinds.has('data-flow')) return 'CONFIGURATION';
  if (BUSINESS_RULE.test(rule)) return 'BUSINESS_LOGIC';
  if (ARCHITECTURE_RULE.test(rule)) return 'ARCHITECTURE';
  // Only seen in traffic, with nothing in the code to pin it to.
  const runtimeOnly = (kinds.has('runtime-observation') || kinds.has('traffic-analysis')) && !kinds.has('static-analysis') && !kinds.has('data-flow');
  if (input.kind === 'runtime' || runtimeOnly) return 'RUNTIME';
  return 'CODE';
}

/** Words for the origin, for the finding page. */
export function describeOrigin(origin: FindingOrigin): string {
  switch (origin) {
    case 'CODE':
      return 'The weakness is in application code: a source patch fixes it.';
    case 'CONFIGURATION':
      return 'The weakness is a setting. The fix is a configuration change, proposed for review and never applied automatically.';
    case 'DEPENDENCY':
      return 'The weakness is in a package the application uses. The fix is a version change, checked for compatibility.';
    case 'RUNTIME':
      return 'The weakness was seen in live behaviour and is not yet tied to a line of code. Correlation with the source is needed before a fix.';
    case 'ARCHITECTURE':
      return 'The weakness is a missing control across the design (authentication, authorization, limits) rather than one unsafe line.';
    case 'BUSINESS_LOGIC':
      return 'The weakness is in what the application allows a user to do, which only the owners of the workflow can judge.';
  }
}
