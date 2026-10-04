/**
 * Angular (Phase 15). Reuses the script-frameworks rules (bypassSecurityTrust, DOM XSS, storage,
 * JWT, secrets, CORS, cleartext HTTP) plus the Angular-specific rules added for source maps,
 * route guards and unsafe URLs. Shares evidence, findings, remediation and the dashboard with the
 * rest of the engine; it does not invent a second pipeline.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { candidateOf, chain, possibleImpact } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

const ANGULAR_RULES = [
  'aise.javascript.xss.angular-trust-bypass',
  'aise.javascript.xss.library-html-sink',
  'aise.javascript.xss.tainted-url-attribute',
  'aise.javascript.storage.sensitive-web-storage',
  'aise.javascript.auth.jwt-decode-unverified',
  'aise.javascript.angular.source-maps-enabled',
  'aise.javascript.angular.missing-route-guard',
  'aise.javascript.angular.unsafe-url',
  'aise.javascript.angular.env-secret',
  'aise.generic.transport.cleartext-url',
  'aise.generic.config.cors-any-origin-credentials',
];

export class AngularAnalyzer extends BaseAnalyzer {
  readonly id = 'angular';
  readonly name = 'Angular';
  readonly cwe = [79, 922, 347, 829] as const;
  readonly priority = 300;
  protected readonly ruleIds = ANGULAR_RULES;

  override canAnalyze(target: AnalysisTarget): boolean {
    if (super.canAnalyze(target)) return true;
    const files = target.files ?? {};
    return Object.entries(files).some(([path, content]) => /angular\.json$/i.test(path) || /@angular\/core/.test(content));
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const fromRules = await super.analyze(target);
    const extra: Candidate[] = [];
    for (const [file, content] of Object.entries(target.files ?? {})) {
      if (!/angular\.json$/i.test(file)) continue;
      if (!/"sourceMap"\s*:\s*true/.test(content)) continue;
      extra.push(
        candidateOf(
          this.id,
          'aise.javascript.angular.source-maps-enabled',
          'Production source maps enabled in angular.json',
          'medium',
          [540],
          { file, startLine: lineOf(content, 'sourceMap'), configuration: { file, key: 'sourceMap' } },
        ),
      );
    }
    return [...fromRules, ...extra];
  }

  override async collectEvidence(candidate: Candidate, target: AnalysisTarget): Promise<Evidence[]> {
    if (candidate.raw) return super.collectEvidence(candidate, target);
    return [
      makeEvidence({
        kind: 'configuration',
        summary: candidate.title,
        detail: { file: candidate.where.file },
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.7,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'A value from a template, the router, storage or an environment file reaches Angular code.', location: loc },
        { stage: 'missing_control', text: missingControl(candidate.ruleId), location: loc },
        { stage: 'unsafe_processing', text: candidate.title, location: loc },
        { stage: 'sensitive_sink', text: 'The browser or the bundle consumes the value.', location: loc },
        { stage: 'weakness', text: weaknessOf(candidate.ruleId), location: loc },
      ],
      candidate.title,
    );
  }

  protected override impact(candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: candidate.title,
      application: 'A front-end control Angular is supposed to provide is missing or switched off.',
      data: 'Tokens in storage, source maps, or HTML sinks can expose session or source.',
      business: 'Client-side compromise that then calls the API as the user.',
    });
  }
}

function missingControl(ruleId: string): string {
  if (ruleId.includes('trust-bypass')) return 'bypassSecurityTrust* marks the value as safe, so Angular stops sanitising it.';
  if (ruleId.includes('source-maps')) return 'Production source maps ship the original TypeScript next to the bundle.';
  if (ruleId.includes('route-guard')) return 'A route that should be signed-in has no canActivate / canMatch guard.';
  if (ruleId.includes('unsafe-url')) return 'A javascript: or data: URL is bound to href/src.';
  if (ruleId.includes('env-secret')) return 'A secret is committed in environment.ts, which ships to every browser.';
  if (ruleId.includes('storage')) return 'A token is written to localStorage / sessionStorage, readable by any script on the origin.';
  return 'The Angular sanitiser, a route guard, or HTTPS is not applied.';
}

function weaknessOf(ruleId: string): string {
  if (ruleId.includes('xss') || ruleId.includes('trust') || ruleId.includes('unsafe-url')) return 'DOM XSS (CWE-79).';
  if (ruleId.includes('storage') || ruleId.includes('env-secret')) return 'Sensitive data in client storage or the bundle (CWE-922).';
  if (ruleId.includes('jwt')) return 'JWT accepted without verification (CWE-347).';
  if (ruleId.includes('source-maps')) return 'Source disclosure through maps (CWE-540).';
  return 'Client-side security control missing.';
}

function lineOf(content: string, key: string): number {
  const idx = content.indexOf(key);
  return idx >= 0 ? content.slice(0, idx).split(/\n/).length : 1;
}
