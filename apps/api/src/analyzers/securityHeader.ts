/**
 * Security headers (Phase 6, priority 130). Missing HSTS, HTTPS redirection, or a restrictive
 * cookie policy in Program/Startup, plus the error-details-exposed rule.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { candidateOf, chain, csharpFiles, possibleImpact, semanticsOf } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

const HEADER_APIS = new Set(['UseHsts', 'UseHttpsRedirection']);

export class SecurityHeaderAnalyzer extends BaseAnalyzer {
  readonly id = 'security-header';
  readonly name = 'Security headers';
  readonly cwe = [693, 319, 209] as const;
  readonly priority = 130;
  protected readonly ruleIds = ['aise.generic.config.error-details-exposed', 'aise.generic.transport.cleartext-url'];

  override canAnalyze(target: AnalysisTarget): boolean {
    return super.canAnalyze(target) || csharpFiles(target);
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const fromRules = await super.analyze(target);
    const doc = semanticsOf(target);
    if (!doc) return fromRules;
    const program = Object.keys(target.files ?? {}).find((f) => /(^|\/)Program\.cs$/i.test(f) || /(^|\/)Startup\.cs$/i.test(f));
    if (!program) return fromRules;
    const apis = new Set(doc.startup.middleware.map((m) => m.api));
    const extra: Candidate[] = [];
    for (const missing of HEADER_APIS) {
      if (apis.has(missing)) continue;
      extra.push(
        candidateOf(
          this.id,
          `aise.dotnet.header.missing-${missing.toLowerCase()}`,
          `${missing} is not in the middleware pipeline`,
          missing === 'UseHsts' ? 'medium' : 'low',
          [693, 319],
          { file: program, startLine: 1, configuration: { file: program, key: missing } },
          { ruleConfidence: 'low', data: { missing } },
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
        summary: `${String(candidate.data?.missing ?? candidate.title)} is absent from the ASP.NET Core pipeline`,
        detail: candidate.data ?? {},
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.4,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'A browser talks to the application over HTTP or stores a session cookie.', location: loc },
        { stage: 'missing_control', text: candidate.title, location: loc },
        { stage: 'unsafe_processing', text: 'The response has no Strict-Transport-Security (or HTTPS is not forced).', location: loc },
        { stage: 'sensitive_sink', text: 'The browser keeps using HTTP, or a cookie travels in the clear.', location: loc },
        { stage: 'weakness', text: 'Missing security control (CWE-693).', location: loc },
      ],
      candidate.title,
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'Browsers are not told to insist on HTTPS, so a network attacker can stay in the middle.',
      application: 'Logins and cookies may travel on plain HTTP after a first visit.',
      data: 'Session cookies and tokens on the wire.',
      business: 'Interception of user sessions on shared networks.',
    });
  }
}
