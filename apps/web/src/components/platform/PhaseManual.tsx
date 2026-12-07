'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useDialog } from '@/components/apiClient/useDialog';
import type { PhaseManualContent } from '@/lib/consoleManuals';

type TipProps = {
  variant?: 'first-run' | 'empty' | 'info';
  showWhen: boolean;
  dismissKey?: string;
  summary?: string;
  primaryAction?: { label: string; href: string };
};

type Props = {
  content: PhaseManualContent;
  tip?: TipProps;
  testIdPrefix?: string;
  /** Controlled help open (optional). */
  helpOpen?: boolean;
  onHelpOpenChange?: (open: boolean) => void;
};

function dismissStorageKey(manualRoute: string, dismissKey: string) {
  return `spectra.manual.dismiss.${manualRoute}.${dismissKey}`;
}

export function PhaseManualHelpButton({
  onClick,
  testId,
}: {
  onClick: () => void;
  testId?: string;
}) {
  return (
    <button type="button" className="ghost-btn btn-small" onClick={onClick} data-testid={testId ?? 'phase-manual-help'}>
      Help
    </button>
  );
}

export function PhaseManual(props: Props) {
  const { content, tip, testIdPrefix = 'manual' } = props;
  const [internalOpen, setInternalOpen] = useState(false);
  const open = props.helpOpen ?? internalOpen;
  const setOpen = props.onHelpOpenChange ?? setInternalOpen;
  const [dismissed, setDismissed] = useState(false);

  const tipSummary = tip?.summary ?? content.tipSummary;
  const tipAction = tip?.primaryAction ?? content.tipAction;
  const showTipBase = tip?.showWhen ?? true;

  useEffect(() => {
    if (!tip?.dismissKey || typeof window === 'undefined') return;
    setDismissed(window.localStorage.getItem(dismissStorageKey(content.route, tip.dismissKey)) === '1');
  }, [content.route, tip?.dismissKey]);

  const showTip = showTipBase && !dismissed;

  const dialogRef = useDialog<HTMLDivElement>(() => setOpen(false));

  const sections = useMemo(() => content.walkthrough, [content.walkthrough]);

  return (
    <>
      {showTip ? (
        <div className="manual-tip" data-testid={`${testIdPrefix}-tip`}>
          <div>
            <div className="muted" style={{ fontSize: 12, marginBottom: 4, textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              How to use
            </div>
            <p style={{ margin: 0, fontSize: 13 }}>{tipSummary}</p>
            {content.prerequisites.length ? (
              <p className="muted" style={{ margin: '6px 0 0', fontSize: 12 }}>
                Need: {content.prerequisites.join(' · ')}
              </p>
            ) : null}
          </div>
          <div className="manual-tip-actions">
            {tipAction ? (
              <Link href={tipAction.href} className="ghost-btn btn-small">
                {tipAction.label}
              </Link>
            ) : null}
            <button type="button" className="ghost-btn btn-small" onClick={() => setOpen(true)} data-testid={`${testIdPrefix}-open-help`}>
              Manual
            </button>
            {tip?.dismissKey ? (
              <button
                type="button"
                className="ghost-btn btn-small"
                onClick={() => {
                  window.localStorage.setItem(dismissStorageKey(content.route, tip.dismissKey!), '1');
                  setDismissed(true);
                }}
              >
                Dismiss
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      {open ? (
        <div className="drawer-backdrop" onClick={() => setOpen(false)} data-testid={`${testIdPrefix}-drawer-backdrop`}>
          <div
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-label={content.job}
            tabIndex={-1}
            ref={dialogRef}
            onClick={(e) => e.stopPropagation()}
            data-testid={`${testIdPrefix}-drawer`}
          >
            <div className="drawer-head" style={{ display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'flex-start' }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 18 }}>How to use</h2>
                <p className="muted" style={{ margin: '6px 0 0', fontSize: 13 }}>
                  {content.job}
                </p>
              </div>
              <button type="button" className="ghost-btn btn-small" onClick={() => setOpen(false)}>
                Close
              </button>
            </div>
            <div className="drawer-body" style={{ marginTop: 16, display: 'grid', gap: 16 }}>
              {content.prerequisites.length ? (
                <section>
                  <h3 style={{ margin: '0 0 8px', fontSize: 12, letterSpacing: '0.06em', textTransform: 'uppercase' }}>Prerequisites</h3>
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {content.prerequisites.map((p) => (
                      <li key={p}>{p}</li>
                    ))}
                  </ul>
                </section>
              ) : null}
              {sections.map((section, idx) => {
                if (section.type === 'steps') {
                  return (
                    <section key={idx}>
                      <h3 style={{ margin: '0 0 8px', fontSize: 12, letterSpacing: '0.06em', textTransform: 'uppercase' }}>{section.title}</h3>
                      <ol style={{ margin: 0, paddingLeft: 18 }}>
                        {section.steps.map((s) => (
                          <li key={s}>{s}</li>
                        ))}
                      </ol>
                    </section>
                  );
                }
                if (section.type === 'failures') {
                  return (
                    <section key={idx}>
                      <h3 style={{ margin: '0 0 8px', fontSize: 12, letterSpacing: '0.06em', textTransform: 'uppercase' }}>If something fails</h3>
                      <div className="table-wrap">
                        <table className="table">
                          <thead>
                            <tr>
                              <th>Symptom</th>
                              <th>Check</th>
                            </tr>
                          </thead>
                          <tbody>
                            {section.rows.map((r) => (
                              <tr key={r.symptom}>
                                <td>{r.symptom}</td>
                                <td>{r.check}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </section>
                  );
                }
                if (section.type === 'honesty') {
                  return (
                    <section key={idx} className="panel muted" style={{ fontSize: 13 }}>
                      {section.body}
                    </section>
                  );
                }
                return (
                  <section key={idx}>
                    <ul style={{ margin: 0, paddingLeft: 18 }}>
                      {section.items.map((item) => (
                        <li key={item.href}>
                          <Link href={item.href}>{item.label}</Link>
                        </li>
                      ))}
                    </ul>
                  </section>
                );
              })}
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}

/** Convenience header Help control bound to PhaseManual open state. */
export function usePhaseManualHelp() {
  const [helpOpen, setHelpOpen] = useState(false);
  return { helpOpen, setHelpOpen, openHelp: () => setHelpOpen(true) };
}
