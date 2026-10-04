/**
 * API security (Phase 6, priority 120). Mass assignment (whole entity bound from the body) and
 * over-posting via TryUpdateModel / [FromBody] of an EF entity type.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { candidateOf, chain, csharpFiles, possibleImpact, semanticsOf } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

const ENTITY = /^(Product|Order|User|Account|Comment|Customer|Invoice)$/i;

export class ApiSecurityAnalyzer extends BaseAnalyzer {
  readonly id = 'api-security';
  readonly name = 'API security';
  readonly cwe = [915, 204] as const;
  readonly priority = 120;
  protected readonly ruleIds = ['aise.generic.massassign.whole-request'];

  override canAnalyze(target: AnalysisTarget): boolean {
    return super.canAnalyze(target) || csharpFiles(target);
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const fromRules = await super.analyze(target);
    const doc = semanticsOf(target);
    if (!doc) return fromRules;
    const extra: Candidate[] = [];
    for (const controller of doc.controllers) {
      for (const action of controller.actions) {
        const body = action.parameters.find((p) => p.location === 'body' && ENTITY.test(p.type.replace(/\[\]$/, '').split('.').pop() ?? ''));
        if (!body) continue;
        extra.push(
          candidateOf(
            this.id,
            'aise.dotnet.api.entity-overposting',
            `${action.name} binds the ${body.type} entity from the request body, so hidden fields such as role or owner can be set`,
            'medium',
            [915],
            {
              file: action.location.file,
              startLine: action.location.line,
              endLine: action.location.endLine,
              className: controller.name,
              methodName: action.name,
              parameter: { name: body.name, location: 'body' },
            },
          ),
        );
      }
    }
    return [...fromRules, ...extra];
  }

  override async collectEvidence(candidate: Candidate, target: AnalysisTarget): Promise<Evidence[]> {
    if (candidate.raw) return super.collectEvidence(candidate, target);
    return [
      makeEvidence({
        kind: 'static-analysis',
        summary: `Action parameter ${candidate.where.parameter?.name} is an entity type bound from the body rather than a DTO`,
        detail: { parameter: candidate.where.parameter },
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.7,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'The caller sends a JSON body with every field they choose.', location: loc },
        { stage: 'missing_control', text: 'A DTO that lists allowed fields is not used; the entity (or TryUpdateModel without an include list) is bound instead.', location: loc },
        { stage: 'unsafe_processing', text: 'The binder copies every matching property, including role, isAdmin, ownerId, price.', location: loc },
        { stage: 'sensitive_sink', text: 'The record is saved.', location: loc },
        { stage: 'weakness', text: 'Mass assignment / over-posting (CWE-915).', location: loc },
      ],
      'The whole request body is written onto a persisted entity.',
      [
        { stage: 'input', text: 'The caller still sends a body.', location: loc },
        { stage: 'missing_control', text: 'A DTO or an explicit include list (TryUpdateModelAsync(..., m => m.Name)) names the fields that may change.' },
        { stage: 'unsafe_processing', text: 'Unknown fields are ignored.' },
        { stage: 'sensitive_sink', text: 'Only intended columns are written.' },
        { stage: 'weakness', text: 'A hidden field can no longer be set by the caller.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'The caller sets properties the form never showed, such as role or owner.',
      application: 'Privilege and ownership become client-controlled.',
      data: 'Authorisation fields on the row change, so later checks see the attacker as owner or admin.',
      business: 'Integrity of access control data, which then unlocks everything else.',
    });
  }
}
