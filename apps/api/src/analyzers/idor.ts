/**
 * IDOR / BOLA (Phase 6, priority 50). A route with an object identifier ({id}, {orderId}, ...)
 * whose handler body never compares that identifier to the current user. Public catalog lookups
 * (Products by sku) are excluded.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { candidateOf, chain, csharpFiles, fileText, hasOwnershipCheck, methodBodyAround, possibleImpact, semanticsOf } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

const ID_PARAM = /^(id|userId|orderId|accountId|customerId|documentId|fileId|ownerId)$/i;
const RESOURCE = /(Users|Orders|Accounts|Profiles|Documents|Files|Customers|Invoices|Payments|Messages)Controller$/i;

export class IdorAnalyzer extends BaseAnalyzer {
  readonly id = 'idor';
  readonly name = 'Insecure direct object reference';
  readonly cwe = [639, 285] as const;
  readonly priority = 50;
  protected readonly ruleIds: string[] = [];

  override canAnalyze(target: AnalysisTarget): boolean {
    return csharpFiles(target);
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const doc = semanticsOf(target);
    if (!doc) return [];
    const out: Candidate[] = [];
    for (const controller of doc.controllers) {
      if (!RESOURCE.test(controller.name)) continue;
      for (const action of controller.actions) {
        const id = action.parameters.find((p) => ID_PARAM.test(p.name) && (p.location === 'path' || p.location === 'query'));
        if (!id) continue;
        const source = fileText(target, action.location.file);
        const body = methodBodyAround(source, action.location.line);
        if (hasOwnershipCheck(body)) continue;
        const method = (action.httpMethods[0] ?? 'GET').toUpperCase();
        const route = action.routeTemplates[0] ?? `/${controller.name}/{${id.name}}`;
        out.push(
          candidateOf(
            this.id,
            'aise.dotnet.access.missing-ownership-check',
            `${method} ${route} returns or changes a record by id without checking who owns it`,
            'high',
            [639],
            {
              file: action.location.file,
              startLine: action.location.line,
              endLine: action.location.endLine,
              className: controller.name,
              methodName: action.name,
              endpoint: { method: method as 'GET', routeTemplate: route },
              parameter: { name: id.name, location: id.location === 'query' ? 'query' : 'path' },
            },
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
        summary: `Parameter ${candidate.where.parameter?.name} selects a record and the handler never compares it to the current user`,
        detail: { parameter: candidate.where.parameter, endpoint: candidate.where.endpoint },
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.85,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    const param = candidate.where.parameter?.name ?? 'id';
    return chain(
      [
        { stage: 'input', text: `The caller supplies ${param} in the URL.`, location: loc },
        { stage: 'missing_control', text: 'The handler never checks that the record belongs to the current user (or that the user is staff).', location: loc },
        { stage: 'unsafe_processing', text: 'The identifier is used as a primary key lookup.', location: loc },
        { stage: 'sensitive_sink', text: 'The matching record is returned or changed.', location: loc },
        { stage: 'weakness', text: 'Insecure direct object reference / BOLA (CWE-639).', location: loc },
      ],
      `A caller-controlled ${param} selects a record with no ownership check.`,
      [
        { stage: 'input', text: `The caller still supplies ${param}.`, location: loc },
        { stage: 'missing_control', text: 'The query is scoped to the current user (AND owner_id = User.GetUserId()) or an explicit staff policy.' },
        { stage: 'unsafe_processing', text: 'A record that is not theirs is not found (404) or is refused (403).' },
        { stage: 'sensitive_sink', text: 'Only authorised rows leave the database.' },
        { stage: 'weakness', text: 'Guessing another id no longer discloses or changes someone else\'s record.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'Any id the caller can guess is readable or writable under their session, or with no session at all.',
      application: 'Horizontal privilege: user A reads user B\'s order, profile or file.',
      data: 'Personal or business records keyed by that identifier leak or are altered.',
      business: 'Confidentiality (and, on writes, integrity) of customer data, with notification duties.',
    });
  }
}
