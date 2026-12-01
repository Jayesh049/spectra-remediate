'use client';

/**
 * "What we check" (coverage wave 1, 28 Sep 2026): every check the scanner runs, per technology, and
 * how that measures up against OWASP Top 10:2025 and the CWE Top 25. Read from the API, which builds
 * it from the rules themselves, so the numbers here are never typed by hand. What the scanner cannot
 * decide from code is listed with where it is handled instead, rather than left out.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '@/lib/api';
import { TARGET_STATE_LABEL, TARGET_STATE_PILL, type Catalogue, type TargetCoverage } from '@/lib/security';

const SHORT: Record<string, string> = {
  'JavaScript / TypeScript': 'JS/TS',
  'C# / .NET': 'C#',
  'Java / Kotlin': 'Java',
};

function listed(names: string[]): string {
  if (names.length <= 1) return names.join('');
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/** "Java / Kotlin and Python in wave 2; PHP, Go and Ruby in wave 3" */
function plannedText(target: TargetCoverage): string | null {
  if (!target.planned.length) return null;
  const byWave = new Map<number, string[]>();
  for (const p of target.planned) byWave.set(p.wave, [...(byWave.get(p.wave) ?? []), p.technology]);
  return [...byWave.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([wave, names]) => `${listed(names)} in wave ${wave}`)
    .join('; ');
}

function TargetRow({ target }: { target: TargetCoverage }) {
  const planned = plannedText(target);
  return (
    <div className="check-row" data-testid="check-target">
      <div className="check-row-head">
        <span className="mono check-code">{target.code}</span>
        <span className="check-name">{target.name}</span>
        <span className={TARGET_STATE_PILL[target.state]} data-testid="check-state">
          {TARGET_STATE_LABEL[target.state]}
        </span>
      </div>
      <div className="check-detail">
        {target.technologies.length > 0 && (
          <span>
            Checked in {listed(target.technologies.map((t) => SHORT[t] ?? t))}
            {target.rules.length ? ` by ${target.rules.length} ${target.rules.length === 1 ? 'check' : 'checks'}` : ''}
            {target.scanners.length ? `${target.rules.length ? ' and' : ' by'} the ${listed(target.scanners)} scanner${target.scanners.length > 1 ? 's' : ''}` : ''}.
          </span>
        )}
        {planned && <span> Coming: {planned}.</span>}
        {target.elsewhere && <span className="muted"> {target.elsewhere.how}</span>}
        {target.notApplicable && <span className="muted"> {target.notApplicable}</span>}
      </div>
    </div>
  );
}

export function ChecksPanel() {
  const [catalogue, setCatalogue] = useState<Catalogue | null>(null);
  const [error, setError] = useState('');
  const [technology, setTechnology] = useState('');
  const panel = useRef<HTMLDetailsElement>(null);

  // A browser can reopen the panel on reload (it remembers <details> state), without a toggle event.
  useEffect(() => {
    if (panel.current?.open) load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function load() {
    if (catalogue || error) return;
    api<Catalogue>('/security/rules')
      .then(setCatalogue)
      .catch((err: Error) => setError(err.message));
  }

  const rules = useMemo(
    () => (catalogue?.rules ?? []).filter((rule) => !technology || rule.technologies.includes(technology)),
    [catalogue, technology]
  );

  return (
    <details
      ref={panel}
      className="panel checks-panel"
      data-testid="checks-panel"
      // The browser, not the server, decides whether it starts open after a reload.
      suppressHydrationWarning
      onToggle={(e) => (e.currentTarget.open ? load() : undefined)}
    >
      <summary className="panel-head checks-summary">
        <div>
          <div className="metric-label">What we check</div>
          <div className="metric-note">
            {catalogue
              ? `${catalogue.totals.codeRules} code checks for ${catalogue.totals.weaknessClasses} kinds of weakness, ${catalogue.totals.secretDetectors} kinds of secret, and known-vulnerable libraries in ${catalogue.totals.ecosystems} ecosystems`
              : 'Every check, per technology, against OWASP Top 10:2025 and the CWE Top 25'}
          </div>
        </div>
        <span className="chip">Open</span>
      </summary>

      {error && <div className="error">{error}</div>}
      {!catalogue && !error && <p className="muted">Loading…</p>}

      {catalogue && (
        <div className="stack-gap">
          <div className="grid grid-4">
            <div>
              <div className="metric-label">Code checks</div>
              <div className="metric-value" style={{ fontSize: 32 }} data-testid="checks-total">
                {catalogue.totals.codeRules}
              </div>
              <div className="metric-note">{catalogue.totals.weaknessClasses} kinds of weakness</div>
            </div>
            <div>
              <div className="metric-label">Secret detectors</div>
              <div className="metric-value" style={{ fontSize: 32 }}>{catalogue.totals.secretDetectors}</div>
              <div className="metric-note">in every text file</div>
            </div>
            <div>
              <div className="metric-label">Dependency files</div>
              <div className="metric-value" style={{ fontSize: 32 }}>{catalogue.totals.dependencyFiles}</div>
              <div className="metric-note">{catalogue.totals.ecosystems} ecosystems, offline advisories</div>
            </div>
            <div>
              <div className="metric-label">Fixed automatically</div>
              <div className="metric-value" style={{ fontSize: 32 }}>{catalogue.totals.remediationFixClasses}</div>
              <div className="metric-note">kinds, on the Remediate page</div>
            </div>
          </div>

          <div className="meta-list" data-testid="checks-technologies">
            {catalogue.technologies.map((t) => (
              <div className="meta-row" key={t.name}>
                <span>{t.name}</span>
                <span style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <span className="mono">
                    {t.rules} {t.rules === 1 ? 'check' : 'checks'}, {t.weaknessClasses} {t.weaknessClasses === 1 ? 'kind' : 'kinds'}
                  </span>
                  <span className={t.wave <= catalogue.currentWave ? 'pill pill-fixed' : 'pill'}>
                    {t.wave <= catalogue.currentWave ? `Done in wave ${t.wave}` : `More in wave ${t.wave}`}
                  </span>
                </span>
              </div>
            ))}
          </div>

          {(['OWASP Top 10:2025', 'CWE Top 25 (2025)'] as const).map((list) => (
            <section key={list} aria-label={list}>
              <div className="metric-label" style={{ marginBottom: 'var(--space-2)' }}>
                {list}
              </div>
              {catalogue.targets
                .filter((t) => t.list === list)
                .map((t) => (
                  <TargetRow key={t.code} target={t} />
                ))}
            </section>
          ))}

          <details className="checks-all">
            <summary className="metric-label">Every check ({catalogue.rules.length})</summary>
            <div className="filters" role="group" aria-label="Technology" style={{ padding: 'var(--space-3) 0' }}>
              {['', ...catalogue.technologies.filter((t) => t.rules).map((t) => t.name)].map((name) => (
                <button key={name || 'all'} type="button" className="chip" aria-pressed={technology === name} onClick={() => setTechnology(name)}>
                  {name ? SHORT[name] ?? name : 'All'}
                </button>
              ))}
            </div>
            {rules.map((rule) => (
              <div className="check-row" key={rule.id} data-testid="check-rule">
                <div className="check-row-head">
                  <span className="check-name">{rule.title}</span>
                  <span className={`sev-${rule.severity}`}>{rule.severity}</span>
                </div>
                <div className="check-detail muted">
                  <span className="mono">{rule.id}</span> · {rule.cwe.map((c) => `CWE-${c}`).join(', ')} · {listed(rule.technologies.map((t) => SHORT[t] ?? t))}
                </div>
              </div>
            ))}
          </details>
        </div>
      )}
    </details>
  );
}
