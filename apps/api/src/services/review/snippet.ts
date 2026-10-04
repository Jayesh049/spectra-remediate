/** Pure helper — Single Responsibility: code window formatting only. */
export function snippetAround(
  content: string,
  line: number,
  radius = 2
): { snippet: string; lineContent: string } {
  const lines = content.split(/\r?\n/);
  const idx = Math.max(0, (line || 1) - 1);
  const start = Math.max(0, idx - radius);
  const end = Math.min(lines.length, idx + radius + 1);
  const snippet = lines
    .slice(start, end)
    .map((text, i) => {
      const n = start + i + 1;
      const mark = n === line ? '>' : ' ';
      return `${mark} ${String(n).padStart(4, ' ')} | ${text}`;
    })
    .join('\n');
  return { snippet, lineContent: lines[idx] || '' };
}
