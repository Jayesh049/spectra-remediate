/**
 * SPECTRA design tokens, sampled from theme2.mp4.
 *
 * Values are measured off 21 extracted frames with
 * `.claude/skills/repo-site-brief/scripts/sample-theme.py`, not chosen by eye.
 * Keep this in sync with `tokens.css`, which carries the per-token provenance.
 *
 * Two rules the sampler established, worth keeping:
 *  - saturated pixels are 2.6% of the footage, so `amber` is RARE by design:
 *    calls to action, focus states, one or two emphases, nothing else.
 *  - `verify` (cyan) is 0.4% of the footage and marks exactly one selected
 *    node in it. Reserve it here for exactly one meaning too: verified.
 */
export const spectraTokens = {
  void: '#070605',
  bg: '#0b0a09',
  bgRaised: '#100e0d',
  bgElevated: '#161413',
  bgPanel: 'rgba(32, 29, 27, 0.72)',
  border: 'rgba(232, 224, 214, 0.09)',
  borderStrong: 'rgba(232, 224, 214, 0.18)',
  /** interactive borders need 3:1 against bg; hairlines do not reach it */
  borderInteractive: '#6b635a',
  text: '#f2ede6',
  textSecondary: '#b8b0a6',
  textMuted: '#8b8379',
  amber: '#dbb498',
  amberHot: '#f0d2b4',
  copper: '#8a6a4b',
  alert: '#e57f81',
  verify: '#6bcff2',
  /** not present in the footage; the console's own semantics */
  success: '#3d9a6a',
  warning: '#d4a017',
} as const;

export type SpectraTokens = typeof spectraTokens;
