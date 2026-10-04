/**
 * WHAT CHANGES AFTER FIXING (mandate section 12), written once per class of change and shared by every
 * analyzer that proposes it. Each section is a plain statement; the compatibility list names the
 * areas a person should look at and how much can go wrong in each.
 */
import type { ChangeExplanation, CompatibilityArea, CompatibilityRisk } from '../models';

export interface CompatibilityNote {
  area: CompatibilityArea;
  effect: string;
  risk: CompatibilityRisk;
}

export interface ChangeSections {
  before: string;
  after: string;
  securityBehaviour: string;
  functionalBehaviour: string;
  userExperience: string;
  compatibility: CompatibilityNote[];
}

/** The generic builder: the sections as given, compatibility sorted worst-first so the page leads with it. */
export function explainChange(sections: ChangeSections): ChangeExplanation {
  const rank: Record<CompatibilityRisk, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };
  return {
    before: sections.before,
    after: sections.after,
    securityBehaviour: sections.securityBehaviour,
    functionalBehaviour: sections.functionalBehaviour,
    userExperience: sections.userExperience,
    compatibility: [...sections.compatibility].sort((a, b) => rank[a.risk] - rank[b.risk]),
  };
}

/** The highest risk named in an explanation, which is the change's compatibility risk. */
export function overallRisk(explanation: ChangeExplanation): CompatibilityRisk {
  if (explanation.compatibility.some((c) => c.risk === 'HIGH')) return 'HIGH';
  if (explanation.compatibility.some((c) => c.risk === 'MEDIUM')) return 'MEDIUM';
  return 'LOW';
}

export interface SqlParameterisationFacts {
  /** The API the code uses: "EF Core FromSqlRaw", "SqliteCommand", "Dapper Query". */
  api: string;
  /** Parameter names or expressions that now travel as parameters. */
  values: string[];
  /** True when the statement invokes a stored procedure as text (EXEC ...), whose parameter types are its own. */
  procedureCall?: boolean;
}

/** The explanation for turning concatenated SQL into a fixed statement with bound parameters. */
export function sqlParameterisationExplanation(facts: SqlParameterisationFacts): ChangeExplanation {
  const values = facts.values.length ? facts.values.join(', ') : 'the caller value';
  const compatibility: CompatibilityNote[] = [
    {
      area: 'database',
      effect: facts.procedureCall
        ? 'The procedure now receives a bound parameter whose type is inferred from the C# value. If the procedure declares a different type, the conversion happens in the database and can fail for malformed input.'
        : 'The provider infers each parameter type from the C# value. A value that was compared as text keeps comparing as text; nothing about the schema changes.',
      risk: facts.procedureCall ? 'MEDIUM' : 'LOW',
    },
    {
      area: 'api-consumers',
      effect: 'The response shape is unchanged. Callers that relied on SQL syntax passing through the parameter (quotes, comments, OR clauses) now get a literal match or an empty result instead.',
      risk: 'LOW',
    },
    {
      area: 'performance',
      effect: 'A constant statement text lets the database reuse its plan across calls; no slowdown is expected.',
      risk: 'LOW',
    },
  ];
  return explainChange({
    before: `${facts.api} ran SQL text assembled from ${values}; the database parsed whatever the caller sent as part of the statement.`,
    after: `${facts.api} runs a constant statement; ${values} travel separately as typed parameters and can only ever be data.`,
    securityBehaviour: 'Input can no longer change the structure of the query, so SQL injection through this code path is closed. Other paths are unaffected and need their own findings.',
    functionalBehaviour: 'The same valid input returns the same rows. Input that only "worked" because it broke out of the SQL string no longer does.',
    userExperience: 'No visible change for ordinary use.',
    compatibility,
  });
}

/** The explanation for a change the engine will not make itself: an allow-list or a typed rewrite a person applies. */
export function manualSqlRemediationExplanation(guidance: string | null): ChangeExplanation {
  return explainChange({
    before: 'A caller value is used as part of the SQL structure (an identifier, a keyword or a whole clause), so the database parses whatever the caller sends.',
    after: guidance ?? 'A person restructures the statement so that caller values are either bound as parameters or mapped through a fixed allow-list.',
    securityBehaviour: 'Once applied, the caller can only select among values the code already permits; the statement text never contains caller-controlled SQL.',
    functionalBehaviour: 'Values outside the allow-list are refused (typically with a 400) instead of being passed to the database.',
    userExperience: 'Callers that sent unexpected values, for example a sort column that does not exist, now receive a validation error instead of a database error or an empty page.',
    compatibility: [
      { area: 'api-consumers', effect: 'Clients sending values outside the allow-list are rejected; the permitted set must cover every value they legitimately use.', risk: 'MEDIUM' },
      { area: 'database', effect: 'No schema change; the statements that run are a fixed set.', risk: 'LOW' },
    ],
  });
}
