/**
 * Strip planning / diligence wording that must not appear on operator console pages.
 * Returns null when the whole string is planning-only noise.
 */
const FORBIDDEN =
  /PHASE\s*\d|PARTNER\s*\/\s*OPS\s*FOLLOW-UP|Next:\s*follow-up evidence|opsEvidenceFiled|Live IdP soak/i;

export function scrubConsoleCopy(text: string | null | undefined): string | null {
  if (text == null) return null;
  const s = String(text).trim();
  if (!s) return null;
  if (FORBIDDEN.test(s)) return null;
  return s;
}

/** Deep-clone JSON for debug panels without leaking planning fields. */
export function scrubConsoleJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(scrubConsoleJson);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/opsEvidenceFiled/i.test(k)) continue;
      if (typeof v === 'string') {
        const scrubbed = scrubConsoleCopy(v);
        if (scrubbed == null) continue;
        out[k] = scrubbed;
        continue;
      }
      out[k] = scrubConsoleJson(v);
    }
    return out;
  }
  if (typeof value === 'string') return scrubConsoleCopy(value) ?? '';
  return value;
}
