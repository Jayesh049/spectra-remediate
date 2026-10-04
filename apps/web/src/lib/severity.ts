/** Badge class for a severity, shared by review and remediation cards. */
export function sevClass(severity: string): string {
  if (severity === 'critical') return 'badge-critical';
  if (severity === 'high') return 'badge-high';
  if (severity === 'medium') return 'badge-alert';
  return 'badge';
}
