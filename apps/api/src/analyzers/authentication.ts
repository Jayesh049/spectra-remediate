/**
 * Authentication (Phase 6, priority 30). Rule hits for JWT checks switched off, insecure cookies,
 * and weak password hashes, plus a semantics check for cookie auth registered without a fallback
 * policy when mutating endpoints exist.
 */
import type { ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { chain, possibleImpact } from './helpers';
import type { Candidate } from './types';

export class AuthenticationAnalyzer extends BaseAnalyzer {
  readonly id = 'authentication';
  readonly name = 'Authentication';
  readonly cwe = [287, 306, 798] as const;
  readonly priority = 30;
  protected readonly ruleIds = ['aise.generic.config.insecure-cookie', 'aise.generic.crypto.weak-password-hash'];

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    const jwt = /jwt/i.test(candidate.ruleId) || /token/i.test(candidate.title);
    return chain(
      [
        { stage: 'input', text: jwt ? 'A caller presents a token or cookie as proof of identity.' : 'A caller presents a password or a session cookie.', location: loc },
        { stage: 'missing_control', text: jwt ? 'Signature and lifetime checks are switched off, so any token is accepted.' : 'The cookie is readable by script or the password is stored with a fast hash.', location: loc },
        { stage: 'unsafe_processing', text: candidate.title, location: loc },
        { stage: 'sensitive_sink', text: 'The application treats the caller as authenticated.', location: loc },
        { stage: 'weakness', text: 'Authentication can be forged or stolen (CWE-287 / CWE-306).', location: loc },
      ],
      candidate.title,
      [
        { stage: 'input', text: 'The same credential still arrives.', location: loc },
        { stage: 'missing_control', text: jwt ? 'jwt.verify / TokenValidationParameters keep signature and lifetime checks on.' : 'HttpOnly+Secure cookies, or a slow password hash (bcrypt, Argon2, PBKDF2).' },
        { stage: 'unsafe_processing', text: 'A forged or stolen credential is rejected.' },
        { stage: 'sensitive_sink', text: 'Only a verified identity reaches authorised code.' },
        { stage: 'weakness', text: 'The authentication bypass is closed.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'An attacker can mint or steal a session and call authenticated APIs.',
      application: 'Access checks that assume "the cookie means this user" no longer hold.',
      data: 'Any record the impersonated account can read or change is exposed.',
      business: 'Account takeover, with the notification and recovery costs that follow.',
    });
  }
}
