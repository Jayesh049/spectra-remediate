/**
 * Phase 4 eng compression floor — synthetic ≥10 alerts/incident via CONSTELLATE.
 * Partner ≥10:1 on design-partner data remains out of eng (exitClaim always false).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '../..');
const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixture.json'), 'utf8'));

const { correlate } = await import(
  pathToFileURL(path.join(root, 'apps/api/src/services/constellate/correlate.ts')).href
);

const threshold = fixture.threshold ?? 10;
const { clusters } = correlate(fixture.alerts);
const alertCount = fixture.alerts.length;
const incidentCount = clusters.length;
const ratio = incidentCount === 0 ? 0 : alertCount / incidentCount;

const split = correlate(fixture.splitControl ?? []);
const splitOk = (fixture.splitControl?.length ?? 0) === 0 || split.clusters.length >= 2;

const engFloorMet = ratio >= threshold && incidentCount === 1 && splitOk;

const report = {
  id: 'T-P4-COMP-labelled',
  alertCount,
  incidentCount,
  alertsPerIncident: ratio,
  threshold,
  splitClusters: split.clusters.length,
  engFloorMet,
  exitClaim: false,
  note: 'Synthetic eng compression floor only — partner ≥10:1 on design-partner data remains open.',
};

console.log(JSON.stringify(report, null, 2));
if (!engFloorMet) {
  console.error(
    `compression eval failed: ratio=${ratio} (need ≥${threshold} in 1 cluster; splitClusters=${split.clusters.length})`,
  );
  process.exit(1);
}
console.log('Phase 4 labelled compression floor ok (≥10:1 synthetic; partner compression still open)');
