/**
 * JWT (Phase 6, priority 100). Signature and lifetime checks switched off, or jwt.decode used as
 * if it were verify. Reuses the shared JWT rules.
 */
import type { ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { chain, possibleImpact } from './helpers';
import type { Candidate } from './types';

export class JwtAnalyzer extends BaseAnalyzer {
  readonly id = 'jwt';
  readonly name = 'JSON Web Token';
  readonly cwe = [347] as const;
  readonly priority = 100;
  protected readonly ruleIds = ['aise.generic.auth.jwt-validation-disabled', 'aise.javascript.auth.jwt-decode-unverified'];

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'A caller sends a JWT in Authorization or a cookie.', location: loc },
        { stage: 'missing_control', text: 'ValidateIssuerSigningKey / ValidateLifetime is false, or jwt.decode is used instead of jwt.verify.', location: loc },
        { stage: 'unsafe_processing', text: 'The token is parsed and its claims are trusted.', location: loc },
        { stage: 'sensitive_sink', text: 'The claims become the request principal.', location: loc },
        { stage: 'weakness', text: 'Improper verification of a cryptographic signature (CWE-347).', location: loc },
      ],
      'A JWT is accepted without checking its signature or its lifetime.',
      [
        { stage: 'input', text: 'The caller still sends a JWT.', location: loc },
        { stage: 'missing_control', text: 'TokenValidationParameters keep signature and lifetime checks on; jwt.verify names the algorithm.' },
        { stage: 'unsafe_processing', text: 'A forged or expired token is rejected before claims are read.' },
        { stage: 'sensitive_sink', text: 'Only a verified principal is attached to the request.' },
        { stage: 'weakness', text: 'Anyone can no longer mint a token for any user.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'A caller writes a JWT that names any subject and the server accepts it.',
      application: 'Every [Authorize] check that trusts the token is bypassed.',
      data: 'Any record any user can reach is reachable by forging their id.',
      business: 'Universal account takeover for every token-protected API.',
    });
  }
}
