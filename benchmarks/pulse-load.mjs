/**
 * Pulse-load harness — Phase 3 Preview.
 *
 * L1 (default): synthetic stripped-event baseline + spike throughput on this host.
 * L2-local (`PULSE_LOAD_LEVEL=L2`): in-process detectEvents soak with duration/EPS/drop/p99 gates.
 *
 * Neither mode claims the partner live ClickHouse 5k eps × 10 min exit or flips Phase 3 to built.
 */
import { performance } from 'node:perf_hooks';
import { detectEvents } from '../apps/api/src/services/edgemap/detectors.ts';
import { buildPulseBaselines, pulseSpike } from '../apps/api/src/services/edgemap/pulse.ts';

const wantL2 =
  process.argv.includes('--l2') ||
  /^(L2|L2-LOCAL)$/i.test(String(process.env.PULSE_LOAD_LEVEL ?? ''));

if (wantL2) {
  runL2();
} else {
  runL1();
}

function runL1() {
  const TARGET_EVENTS = Number(process.env.PULSE_LOAD_EVENTS ?? 50_000);
  const methods = ['GET', 'POST', 'PUT', 'DELETE'];
  const paths = ['/api/a', '/api/b', '/api/c', '/health', '/login'];

  const events = [];
  const t0 = performance.now();
  for (let i = 0; i < TARGET_EVENTS; i += 1) {
    events.push({
      method: methods[i % methods.length],
      path: paths[i % paths.length],
      status: i % 97 === 0 ? 500 : i % 53 === 0 ? 404 : 200,
      ts: i,
    });
  }
  const buildStart = performance.now();
  const baselines = buildPulseBaselines(events);
  const buildMs = performance.now() - buildStart;
  const elapsedMs = performance.now() - t0;
  const eps = TARGET_EVENTS / (elapsedMs / 1000);

  let spikes = 0;
  for (const [, row] of baselines) {
    if (pulseSpike({ requests: Math.max(1, Math.floor(row.requests / 10)) }, row.requests, { floor: 10 })) {
      spikes += 1;
    }
  }

  const report = {
    level: 'L1',
    events: TARGET_EVENTS,
    routes: baselines.size,
    spikes,
    build_ms: Math.round(buildMs * 100) / 100,
    elapsed_ms: Math.round(elapsedMs * 100) / 100,
    eps: Math.round(eps),
    note: 'Synthetic in-process L1 only; AttackLab / 5k-eps×10min exit remains partner+infra.',
  };

  console.log(JSON.stringify(report, null, 2));
  if (baselines.size < 1 || eps < 1) process.exit(1);
}

function percentile(sortedAsc, p) {
  if (sortedAsc.length === 0) return 0;
  const idx = Math.min(sortedAsc.length - 1, Math.ceil((p / 100) * sortedAsc.length) - 1);
  return sortedAsc[Math.max(0, idx)];
}

function runL2() {
  const durationS = Number(process.env.PULSE_SOAK_DURATION_S ?? 5);
  const targetEps = Number(process.env.PULSE_SOAK_TARGET_EPS ?? 5000);
  const maxDropRatio = Number(process.env.PULSE_SOAK_MAX_DROP_RATIO ?? 0);
  const p99BudgetMs = Number(process.env.PULSE_SOAK_P99_MS ?? 60_000);
  const probeEvery = Math.max(1, Number(process.env.PULSE_SOAK_PROBE_EVERY ?? 500));

  const methods = ['GET', 'POST', 'PUT', 'DELETE'];
  const benignPaths = ['/api/a', '/api/b', '/api/c', '/health', '/login'];
  const attackPaths = [
    "/search?q=1' union select",
    '/comment?text=<script>alert(1)</script>',
    '/static/../../etc/passwd',
  ];

  let offered = 0;
  let accepted = 0;
  let dropped = 0;
  let detectorHits = 0;
  const detectionLatencies = [];
  const batch = [];
  const batchSize = 500;
  const start = performance.now();
  const endAt = start + durationS * 1000;
  let nextProbeAt = start;

  const goalOffered = Math.floor(targetEps * durationS);

  function pushEvent() {
    offered += 1;
    const isProbe = offered % probeEvery === 0;
    const event = isProbe
      ? {
          method: 'GET',
          path: attackPaths[offered % attackPaths.length],
          status: 200,
          ua: offered % (probeEvery * 3) === 0 ? 'sqlmap/1.7' : 'Mozilla/5.0',
          ts: Date.now(),
          _probeAt: performance.now(),
        }
      : {
          method: methods[offered % methods.length],
          path: benignPaths[offered % benignPaths.length],
          status: offered % 97 === 0 ? 500 : 200,
          ua: 'Mozilla/5.0',
          ts: Date.now(),
        };
    if (!event.path || typeof event.status !== 'number') {
      dropped += 1;
      return;
    }
    batch.push(event);
    accepted += 1;
    if (batch.length >= batchSize) {
      flushBatch(batch, detectionLatencies, (n) => {
        detectorHits += n;
      });
      batch.length = 0;
    }
  }

  while (performance.now() < endAt) {
    const elapsedS = Math.max(0.001, (performance.now() - start) / 1000);
    const targetOffered = Math.min(goalOffered, Math.floor(targetEps * elapsedS));
    while (offered < targetOffered) pushEvent();
    // Pace lightly so we do not spin hotter than target on very fast hosts.
    if (offered >= targetOffered && offered < goalOffered) {
      const sleepMs = Math.min(5, Math.max(0, endAt - performance.now()));
      if (sleepMs > 0) {
        const wake = performance.now() + sleepMs;
        while (performance.now() < wake) {
          /* spin */
        }
      }
    }
    if (performance.now() >= nextProbeAt + 1000) nextProbeAt = performance.now();
  }
  // Catch up to the planned offer count after the timed window (still L2-local, not partner CH).
  while (offered < goalOffered) pushEvent();
  if (batch.length) {
    flushBatch(batch, detectionLatencies, (n) => {
      detectorHits += n;
    });
  }

  const elapsedMs = performance.now() - start;
  const achievedEps = offered / Math.max(durationS, elapsedMs / 1000);
  const dropRatio = offered === 0 ? 1 : dropped / offered;
  const latSorted = [...detectionLatencies].sort((a, b) => a - b);
  const p99 = percentile(latSorted, 99);
  const p50 = percentile(latSorted, 50);

  const epsOk = offered >= goalOffered && achievedEps >= targetEps * 0.9;
  const dropOk = dropRatio <= maxDropRatio;
  const p99Ok = detectionLatencies.length === 0 ? false : p99 <= p99BudgetMs;
  const pass = epsOk && dropOk && p99Ok && detectorHits > 0;

  const report = {
    level: 'L2-local',
    duration_s: durationS,
    target_eps: targetEps,
    offered,
    accepted,
    dropped,
    drop_ratio: Math.round(dropRatio * 1e6) / 1e6,
    achieved_eps: Math.round(achievedEps),
    detector_hits: detectorHits,
    probe_latencies: detectionLatencies.length,
    p50_detection_ms: Math.round(p50 * 100) / 100,
    p99_detection_ms: Math.round(p99 * 100) / 100,
    p99_budget_ms: p99BudgetMs,
    gates: { epsOk, dropOk, p99Ok, detectorHitsOk: detectorHits > 0 },
    pass,
    note: 'L2-local in-process detectEvents soak only — not live ClickHouse partner exit; Phase 3 stays Preview.',
  };

  console.log(JSON.stringify(report, null, 2));
  if (!pass) process.exit(1);
}

function flushBatch(batch, latencies, onHits) {
  const t0 = performance.now();
  const hits = detectEvents(
    batch.map(({ method, path, status, ua, ts }) => ({ method, path, status, ua, ts })),
  );
  const t1 = performance.now();
  onHits(hits.length);
  for (const ev of batch) {
    if (ev._probeAt != null) {
      latencies.push(t1 - ev._probeAt);
    }
  }
  // Also record batch detect wall time as an upper bound sample when no probe stamp.
  if (batch.every((e) => e._probeAt == null)) {
    latencies.push(t1 - t0);
  }
}
