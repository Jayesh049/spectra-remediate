/**
 * Authorization (Phase 6, priority 40). Looks at what the code declares: an API action that mutates
 * state (POST/PUT/PATCH/DELETE) with no [Authorize], no policy, and no fallback requiring a user.
 * Public catalog controllers (Products, health) are left alone.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { candidateOf, chain, csharpFiles, possibleImpact, semanticsOf } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

const PUBLIC = /^(Products|Reports|Health|Comments)Controller$/i;
const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export class AuthorizationAnalyzer extends BaseAnalyzer {
  readonly id = 'authorization';
  readonly name = 'Authorization';
  readonly cwe = [285, 862] as const;
  readonly priority = 40;
  protected readonly ruleIds: string[] = [];

  override canAnalyze(target: AnalysisTarget): boolean {
    return csharpFiles(target);
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const doc = semanticsOf(target);
    if (!doc) return [];
    if (doc.startup.fallbackPolicyRequiresAuthentication) return [];
    const out: Candidate[] = [];
    for (const controller of doc.controllers) {
      if (PUBLIC.test(controller.name)) continue;
      for (const action of controller.actions) {
        if (action.authorization.effective === 'required' || action.authorization.allowAnonymous) continue;
        if (/^(Login|Logout|Register|Health|Index)$/i.test(action.name)) continue;
        const mutating = action.httpMethods.some((m) => MUTATING.has(m.toUpperCase()));
        if (!mutating) continue;
        const method = action.httpMethods[0] ?? 'POST';
        const route = action.routeTemplates[0] ?? `/${controller.name}/${action.name}`;
        out.push(
          candidateOf(
            this.id,
            'aise.dotnet.authz.missing-authorize',
            `${method} ${route} is reachable without authorization`,
            'high',
            [862],
            {
              file: action.location.file,
              startLine: action.location.line,
              endLine: action.location.endLine,
              className: controller.name,
              methodName: action.name,
              endpoint: { method: method as 'POST', routeTemplate: route },
            },
            { data: { policies: action.authorization.policies, roles: action.authorization.roles } },
          ),
        );
      }
    }
    return out;
  }

  override async collectEvidence(candidate: Candidate, _target: AnalysisTarget): Promise<Evidence[]> {
    return [
      makeEvidence({
        kind: 'static-analysis',
        summary: `${candidate.where.className}.${candidate.where.methodName} declares no [Authorize] and the application has no fallback policy requiring a user`,
        detail: { ...(candidate.data ?? {}), http: candidate.where.endpoint },
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.8,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    const endpoint = candidate.where.endpoint ? `${candidate.where.endpoint.method} ${candidate.where.endpoint.routeTemplate}` : 'this action';
    return chain(
      [
        { stage: 'input', text: `A caller reaches ${endpoint} with no credential.`, location: loc },
        { stage: 'missing_control', text: 'The action, its controller and the application fallback policy do not require an authenticated user or a role.', location: loc },
        { stage: 'unsafe_processing', text: 'The handler runs for whoever can send the HTTP request.', location: loc },
        { stage: 'sensitive_sink', text: 'State the action mutates is changed without an access check.', location: loc },
        { stage: 'weakness', text: 'Missing authorization (CWE-862).', location: loc },
      ],
      `${endpoint} has no authorization requirement.`,
      [
        { stage: 'input', text: `A caller still reaches ${endpoint}.`, location: loc },
        { stage: 'missing_control', text: '[Authorize] (or a fallback policy) rejects anonymous callers; a role or policy further restricts who may proceed.' },
        { stage: 'unsafe_processing', text: 'The handler runs only for an identity that passed the requirement.' },
        { stage: 'sensitive_sink', text: 'Mutations happen under a known principal.' },
        { stage: 'weakness', text: 'Anonymous callers can no longer change this resource.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'Anyone who can reach the endpoint can invoke a write that was meant for a signed-in role.',
      application: 'Business rules that assume "only staff can POST here" are not enforced by the framework.',
      data: 'Records the action creates, updates or deletes can be changed by a stranger.',
      business: 'Integrity of the affected records, and the audit trail that should name who changed them.',
    });
  }
}
