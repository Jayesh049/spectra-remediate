/**
 * Dependencies (Phase 8). Reuses parseNugetProject / OSV snapshot matching, then adds
 * TargetFramework EOL and a per-package record (CVE/CWE, recommended version, compatibility risk).
 * Freshness is the snapshot's generatedAt; "checked against current intelligence" is only claimed
 * when SPECTRA_OSV_REFRESHED is set for this session (set by osv:refresh).
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { parseNugetProject, scanDependencies, type Dependency } from '../services/scan/dependencies';
import { loadSnapshot, matchAdvisories, type AdvisorySnapshot, type DependencyFinding } from '../services/scan/osv';
import { BaseAnalyzer } from './base';
import { candidateOf, chain, possibleImpact } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

/** STS/LTS end dates published by Microsoft. Compared to today; a future date is not reported. */
const TFM_EOL: Record<string, string> = {
  'netcoreapp2.1': '2021-08-21',
  'netcoreapp2.2': '2019-12-23',
  'netcoreapp3.0': '2020-03-03',
  'netcoreapp3.1': '2022-12-13',
  'net5.0': '2022-05-10',
  'net6.0': '2024-11-12',
  'net7.0': '2024-05-14',
  'net9.0': '2026-05-12',
};

export interface PackageRecord {
  package: string;
  version: string;
  weakness: string;
  cve: string[];
  cwe: number[];
  severity: Candidate['severity'];
  affected: string;
  recommended: string | null;
  compatibilityRisk: 'LOW' | 'MEDIUM' | 'HIGH';
  snapshotGeneratedAt: string;
  intelligence: 'snapshot' | 'refreshed-this-session';
}

export function intelligenceFreshness(snapshot: AdvisorySnapshot): PackageRecord['intelligence'] {
  return process.env.SPECTRA_OSV_REFRESHED === '1' ? 'refreshed-this-session' : 'snapshot';
}

export class DependencyAnalyzer extends BaseAnalyzer {
  readonly id = 'dependency';
  readonly name = 'Dependency security';
  readonly cwe = [1395, 1104] as const;
  readonly priority = 210;
  protected readonly ruleIds: string[] = [];

  override canAnalyze(target: AnalysisTarget): boolean {
    return Boolean(target.files && Object.keys(target.files).some((f) => /\.(?:cs|fs|vb)proj$|(^|\/)packages\.(?:config|lock\.json)$/i.test(f)));
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const files = target.files ?? {};
    const out: Candidate[] = [];
    const snapshot = loadSnapshot() ?? { generatedAt: 'unavailable', source: 'none', advisories: [] };
    const deps = scanDependencies(files as Record<string, string>).dependencies.filter((d) => d.ecosystem === 'NuGet');
    const matches = matchAdvisories(deps, snapshot.advisories.length ? snapshot : null).findings;

    for (const finding of matches) {
      out.push(fromAdvisory(finding, snapshot));
    }

    for (const [file, content] of Object.entries(files)) {
      if (!/\.(?:cs|fs|vb)proj$/i.test(file)) continue;
      const tfm = /<TargetFrameworks?>([^<]+)<\/TargetFrameworks?>/i.exec(content)?.[1];
      if (!tfm) continue;
      for (const framework of tfm.split(';').map((s) => s.trim().toLowerCase())) {
        const end = TFM_EOL[framework];
        if (!end || new Date(end).getTime() > Date.now()) continue;
        out.push(
          candidateOf(
            this.id,
            'aise.dotnet.dep.target-framework-eol',
            `TargetFramework ${framework} reached end of support on ${end}`,
            'high',
            [1104],
            { file, startLine: lineOf(content, 'TargetFramework'), dependency: { name: framework, version: framework, ecosystem: 'NuGet' } },
            { data: { framework, end, recommended: recommendedTfm() } },
          ),
        );
      }
      // Also record packages from the project even when OSV has nothing, so the inventory exists.
      for (const dep of parseNugetProject(file, content)) {
        if (matches.some((m) => m.package === dep.name && m.manifest === file)) continue;
        out.push(inventoryCandidate(dep, snapshot));
      }
    }
    return out.filter((c) => c.ruleId !== 'aise.dotnet.dep.inventory');
  }

  override async collectEvidence(candidate: Candidate, _target: AnalysisTarget): Promise<Evidence[]> {
    const record = candidate.data as Partial<PackageRecord> | undefined;
    return [
      makeEvidence({
        kind: 'dependency',
        summary: record?.cve?.length
          ? `${candidate.where.dependency?.name}@${candidate.where.dependency?.version} matches ${record.cve.join(', ')} in the OSV snapshot from ${record.snapshotGeneratedAt}`
          : candidate.title,
        detail: {
          package: record,
          freshness: record?.intelligence === 'refreshed-this-session'
            ? 'checked against current intelligence (osv:refresh ran in this session)'
            : `offline snapshot generated at ${record?.snapshotGeneratedAt ?? 'unknown'}; not a live advisory check`,
        },
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: record?.cve?.length ? 0.9 : 0.5,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    const pkg = candidate.where.dependency ? `${candidate.where.dependency.name}@${candidate.where.dependency.version}` : 'this component';
    return chain(
      [
        { stage: 'input', text: `The project references ${pkg}.`, location: loc },
        { stage: 'missing_control', text: 'The version is in an affected range, or the target framework is past its support date.', location: loc },
        { stage: 'unsafe_processing', text: candidate.title, location: loc },
        { stage: 'sensitive_sink', text: 'The component runs inside the process.', location: loc },
        { stage: 'weakness', text: 'Vulnerable and outdated component (CWE-1395).', location: loc },
      ],
      candidate.title,
    );
  }

  protected override impact(candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: String(candidate.data?.weakness ?? 'A known weakness in this version is present in the process.'),
      application: 'Whatever the advisory describes (RCE, disclosure, DoS) becomes possible through this dependency.',
      data: 'Depends on the advisory; treated as possible until a verifier confirms it.',
      business: 'Patch lag against a published CVE, which auditors and insurers treat as known-exploitable.',
    });
  }
}

function fromAdvisory(finding: DependencyFinding, snapshot: AdvisorySnapshot): Candidate {
  const risk: PackageRecord['compatibilityRisk'] = finding.malicious ? 'HIGH' : finding.severity === 'critical' || finding.severity === 'high' ? 'MEDIUM' : 'LOW';
  const record: PackageRecord = {
    package: finding.package,
    version: finding.version,
    weakness: finding.title,
    cve: finding.aliases.filter((a) => /^CVE-/i.test(a)),
    cwe: [1395],
    severity: finding.severity,
    affected: finding.version,
    recommended: finding.fixedVersion,
    compatibilityRisk: risk,
    snapshotGeneratedAt: snapshot.generatedAt,
    intelligence: intelligenceFreshness(snapshot),
  };
  return candidateOf(
    'dependency',
    finding.ruleId,
    finding.title,
    finding.severity,
    [1395],
    {
      file: finding.manifest,
      startLine: 1,
      dependency: { name: finding.package, version: finding.version, ecosystem: finding.ecosystem },
    },
    { data: { ...record } as Record<string, unknown>, ruleConfidence: 'high' },
  );
}

function inventoryCandidate(dep: Dependency, snapshot: AdvisorySnapshot): Candidate {
  return candidateOf(
    'dependency',
    'aise.dotnet.dep.inventory',
    `${dep.name}@${dep.version}`,
    'info',
    [],
    { file: dep.manifest, startLine: 1, dependency: { name: dep.name, version: dep.version, ecosystem: dep.ecosystem } },
    { data: { package: dep.name, version: dep.version, snapshotGeneratedAt: snapshot.generatedAt, intelligence: intelligenceFreshness(snapshot) } },
  );
}

function recommendedTfm(): string {
  return 'net10.0';
}

function lineOf(content: string, tag: string): number {
  const idx = content.search(new RegExp(`<${tag}`, 'i'));
  return idx >= 0 ? content.slice(0, idx).split(/\n/).length : 1;
}
