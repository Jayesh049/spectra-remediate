/**
 * CSRF (Phase 6, priority 90). Reuses the antiforgery-disabled rule. An API that only accepts
 * bearer tokens is not this finding; the rule already asks for an explicit exemption.
 */
import type { ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { chain, possibleImpact } from './helpers';
import type { Candidate } from './types';

export class CsrfAnalyzer extends BaseAnalyzer {
  readonly id = 'csrf';
  readonly name = 'Cross-site request forgery';
  readonly cwe = [352] as const;
  readonly priority = 90;
  protected readonly ruleIds = ['aise.generic.config.csrf-disabled'];

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'A signed-in browser is induced to submit a request from another site.', location: loc },
        { stage: 'missing_control', text: '[IgnoreAntiforgeryToken] / DisableAntiforgery skips the token check on a cookie-authenticated action.', location: loc },
        { stage: 'unsafe_processing', text: 'The action runs because the browser attached the session cookie.', location: loc },
        { stage: 'sensitive_sink', text: 'State the user did not intend is changed.', location: loc },
        { stage: 'weakness', text: 'Cross-site request forgery (CWE-352).', location: loc },
      ],
      'Anti-forgery checks are skipped on a cookie-authenticated action.',
      [
        { stage: 'input', text: 'A cross-site form still tries to submit.', location: loc },
        { stage: 'missing_control', text: 'ValidateAntiForgeryToken (or AutoValidateAntiforgeryToken) rejects requests without the token the page issued.' },
        { stage: 'unsafe_processing', text: 'Only same-site, token-bearing posts proceed.' },
        { stage: 'sensitive_sink', text: 'Cookie-authenticated mutations stay under the user\'s intent.' },
        { stage: 'weakness', text: 'A third-party page can no longer drive this action.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'A page on another origin can cause the victim\'s browser to submit this action with their cookies.',
      application: 'State-changing features (transfer, change email, delete) run without the user meaning to.',
      data: 'The affected records change under the victim\'s identity.',
      business: 'Integrity of user-driven actions, and the audit trail that then names the victim.',
    });
  }
}
