/**
 * CODEOWNERS-style ownership (Phase 2 Slice D, WP-2.8).
 *
 * Last matching pattern wins (GitHub rules). Patterns are treated as simple path globs:
 * `*` within a segment, `**` across segments. Comments and blank lines are ignored.
 */
export interface CodeOwnerRule {
  pattern: string;
  owners: string[];
}

export function parseCodeOwners(text: string): CodeOwnerRule[] {
  const rules: CodeOwnerRule[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    const pattern = parts[0];
    const owners = parts.slice(1).filter(Boolean);
    if (!pattern || !owners.length) continue;
    rules.push({ pattern, owners });
  }
  return rules;
}

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '::DOUBLE::')
    .replace(/\*/g, '[^/]*')
    .replace(/::DOUBLE::/g, '.*');
  return new RegExp(`^${escaped}$`);
}

/** Return owners for a relative path, or [] when nothing matches. */
export function ownersForPath(rules: readonly CodeOwnerRule[], relPath: string): string[] {
  const path = relPath.replace(/\\/g, '/').replace(/^\.\//, '');
  let matched: string[] = [];
  for (const rule of rules) {
    const pat = rule.pattern.replace(/^\//, '');
    if (globToRegExp(pat).test(path) || globToRegExp(`**/${pat}`).test(path)) {
      matched = [...rule.owners];
    }
  }
  return matched;
}
