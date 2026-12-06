/**
 * T-P6-TRACE — alert → approver → change → providerRef chain helper.
 * Eng asserts optional alertId flows into change_records.detail; partner game-day still owns witness.
 */

export type ActionTrace = {
  alertId: string | null;
  approvalId: string | null;
  providerRef: string | null;
  complete: boolean;
};

export function extractActionTrace(detail: unknown): ActionTrace {
  const d = detail != null && typeof detail === 'object' && !Array.isArray(detail)
    ? (detail as Record<string, unknown>)
    : {};
  const alertId = typeof d.alertId === 'string' && d.alertId.trim() ? d.alertId.trim() : null;
  const approvalId =
    typeof d.approvalId === 'string' && d.approvalId.trim() ? d.approvalId.trim() : null;
  const providerRef =
    typeof d.providerRef === 'string' && d.providerRef.trim() ? d.providerRef.trim() : null;
  return {
    alertId,
    approvalId,
    providerRef,
    complete: Boolean(alertId && approvalId && providerRef),
  };
}
