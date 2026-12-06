/**
 * Dump live phase gates for phase:status / phase:next (same source as GET /platform/phase-gates).
 */
import { listPhaseGates } from '../apps/api/src/services/platform/phaseGates.ts';

const { phases: rows, previewOpen, note } = listPhaseGates();
const built = rows.filter((p) => p.status === 'built').map((p) => p.id);
const phases: Record<
  number,
  {
    status: string;
    partnerBlockers: string[];
    partnerHandoff: string | null;
    chatStarter: string | null;
    partnerEvidence: string | null;
    nextPartnerAction: string | null;
  }
> = {};

for (const p of rows.filter((r) => r.id >= 2)) {
  phases[p.id] = {
    status: p.status,
    partnerBlockers: p.partnerBlockers,
    partnerHandoff: p.partnerHandoff ?? null,
    chatStarter: p.chatStarter ?? null,
    partnerEvidence: p.partnerEvidence ?? null,
    nextPartnerAction: p.nextPartnerAction ?? null,
  };
}

console.log(JSON.stringify({ previewOpen, note, built, phases }));
