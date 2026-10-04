/**
 * CORS (Phase 6, priority 110). Reuses the any-origin-with-credentials rule, and also flags
 * AllowAnyOrigin declared in Startup / Program from the semantics document.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { candidateOf, chain, csharpFiles, possibleImpact, semanticsOf } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

export class CorsAnalyzer extends BaseAnalyzer {
  readonly id = 'cors';
  readonly name = 'Cross-origin resource sharing';
  readonly cwe = [942, 346] as const;
  readonly priority = 110;
  protected readonly ruleIds = ['aise.generic.config.cors-any-origin-credentials'];

  override canAnalyze(target: AnalysisTarget): boolean {
    return super.canAnalyze(target) || csharpFiles(target);
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const fromRules = await super.analyze(target);
    const doc = semanticsOf(target);
    if (!doc) return fromRules;
    const extra: Candidate[] = [];
    for (const policy of doc.startup.cors) {
      if (!policy.allowAnyOrigin) continue;
      extra.push(
        candidateOf(
          this.id,
          'aise.dotnet.cors.allow-any-origin',
          policy.allowCredentials
            ? 'CORS allows any origin and credentials, so a foreign page can call this API as the user'
            : 'CORS allows any origin',
          policy.allowCredentials ? 'high' : 'medium',
          [942],
          {
            file: policy.location.file,
            startLine: policy.location.line,
            endLine: policy.location.endLine,
            configuration: { file: policy.location.file, key: policy.policyName ?? 'AllowAnyOrigin' },
          },
          { data: { allowCredentials: policy.allowCredentials, origins: policy.origins } },
        ),
      );
    }
    const seen = new Set(fromRules.map((c) => `${c.where.file}:${c.where.startLine}`));
    return [...fromRules, ...extra.filter((c) => !seen.has(`${c.where.file}:${c.where.startLine}`))];
  }

  override async collectEvidence(candidate: Candidate, target: AnalysisTarget): Promise<Evidence[]> {
    if (candidate.raw) return super.collectEvidence(candidate, target);
    return [
      makeEvidence({
        kind: 'configuration',
        summary: candidate.data?.allowCredentials
          ? 'AddCors / AddPolicy calls AllowAnyOrigin together with AllowCredentials'
          : 'AddCors / AddPolicy calls AllowAnyOrigin',
        detail: candidate.data ?? {},
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.8,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'A browser on another origin sends a credentialed request.', location: loc },
        { stage: 'missing_control', text: 'The CORS policy names `*` (AllowAnyOrigin) instead of the fronts that should talk to this API.', location: loc },
        { stage: 'unsafe_processing', text: 'The preflight succeeds and Access-Control-Allow-Origin reflects any caller.', location: loc },
        { stage: 'sensitive_sink', text: 'The browser hands the response (and, with credentials, cookies) to that foreign page.', location: loc },
        { stage: 'weakness', text: 'Overly permissive CORS (CWE-942).', location: loc },
      ],
      'The API tells every origin it may read responses (and, when credentials are on, cookies).',
      [
        { stage: 'input', text: 'A foreign origin still tries.', location: loc },
        { stage: 'missing_control', text: 'WithOrigins lists the exact fronts; AllowCredentials stays only with named origins, never `*`.' },
        { stage: 'unsafe_processing', text: 'A preflight from anywhere else is refused.' },
        { stage: 'sensitive_sink', text: 'Only the named fronts can read the response in a browser.' },
        { stage: 'weakness', text: 'A random site can no longer call this API as the user.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'Any website the user visits can read this API\'s responses in their browser.',
      application: 'With credentials, that site acts as the signed-in user.',
      data: 'Whatever the API returns for that user is readable by the foreign page.',
      business: 'Session riding from advertising and compromised third-party scripts.',
    });
  }
}
