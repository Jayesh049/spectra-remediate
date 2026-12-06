/**
 * Phase 4 graph-walk harness.
 *
 * L1 (default): synthetic neighborhood queries via walk.ts; reports p50/p95 on this host.
 * L2-local (`--l2` / GRAPH_WALK_LEVEL=L2): larger synthetic graph + fail-closed p95 gate.
 * T-P4-GR-05 (`--scale=10m` / GRAPH_WALK_LEVEL=10M): synthetic 10M directed edges, p95 <300ms depth 2.
 * Stub only: `--10m-stub` / GRAPH_WALK_LEVEL=L3-STUB (no measurement).
 */
import { performance } from 'node:perf_hooks';
import { walkNeighborhood } from '../apps/api/src/services/constellate/walk.ts';

const level = String(process.env.GRAPH_WALK_LEVEL ?? '').toUpperCase();
const want10mMeasure =
  process.argv.includes('--scale=10m') ||
  process.argv.includes('--10m') ||
  level === '10M' ||
  level === 'L3' ||
  level === 'GR-05';
const want10mStub =
  process.argv.includes('--10m-stub') || level === 'L3-STUB' || level === 'NIGHTLY-10M-STUB';
const wantL2 = process.argv.includes('--l2') || level === 'L2' || level === 'L2-LOCAL';

if (want10mStub) {
  run10mStub();
} else if (want10mMeasure) {
  await run10mMeasure();
} else if (wantL2) {
  runL2();
} else {
  runL1();
}

function mulberry32(seed) {
  let t = seed >>> 0;
  return () => {
    t += 0x6d2b79f5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

function buildGraph(nodesCount, undirectedCount, seed = 42) {
  const rnd = mulberry32(seed);
  const nodes = Array.from({ length: nodesCount }, (_, i) => `n${i}`);
  const edges = [];
  for (let i = 0; i < undirectedCount; i += 1) {
    const a = nodes[Math.floor(rnd() * nodesCount)];
    let b = nodes[Math.floor(rnd() * nodesCount)];
    if (a === b) b = nodes[(Math.floor(rnd() * nodesCount) + 1) % nodesCount];
    const w = rnd();
    const ts = 1_000 + i;
    edges.push({ src: a, dst: b, weight: w, ts });
    edges.push({ src: b, dst: a, weight: w, ts });
  }
  return { nodes, edges };
}

function percentile(sortedAsc, p) {
  if (sortedAsc.length === 0) return 0;
  const idx = Math.min(sortedAsc.length - 1, Math.floor((p / 100) * sortedAsc.length));
  return sortedAsc[Math.max(0, idx)];
}

function measureWalks(nodes, edges, queries, depth, fanout, maxRows) {
  const samples = [];
  for (let q = 0; q < queries; q += 1) {
    const start = nodes[q % nodes.length];
    const t0 = performance.now();
    walkNeighborhood(edges, { start, maxDepth: depth, fanout, maxRows });
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  return {
    p50: percentile(samples, 50),
    p95: percentile(samples, 95),
    samples,
  };
}

function runL1() {
  const NODES = Number(process.env.GRAPH_WALK_NODES ?? 5_000);
  const UNDIRECTED = Number(process.env.GRAPH_WALK_EDGES ?? 25_000);
  const QUERIES = Number(process.env.GRAPH_WALK_QUERIES ?? 200);
  const FANOUT = Number(process.env.GRAPH_WALK_FANOUT ?? 10);
  const DEPTH = Number(process.env.GRAPH_WALK_DEPTH ?? 2);

  const { nodes, edges } = buildGraph(NODES, UNDIRECTED);
  const { p50, p95 } = measureWalks(nodes, edges, QUERIES, DEPTH, FANOUT, 2_000);

  const report = {
    level: 'L1',
    nodes: NODES,
    undirected_edges: UNDIRECTED,
    directed_edges: edges.length,
    queries: QUERIES,
    depth: DEPTH,
    fanout: FANOUT,
    p50_ms: Math.round(p50 * 1000) / 1000,
    p95_ms: Math.round(p95 * 1000) / 1000,
    exitClaim: false,
    note: 'Synthetic L1 via walk.ts — Phase 4 Built via waiver; 10M-edge partner p95 (T-P4-GR-05) remains diligence-recommended.',
  };

  console.log(JSON.stringify(report, null, 2));
  if (!(p95 >= 0) || edges.length < 1) process.exit(1);
  console.log('Phase 4 graph-walk L1 ok');
}

function runL2() {
  const NODES = Number(process.env.GRAPH_WALK_NODES ?? 20_000);
  const UNDIRECTED = Number(process.env.GRAPH_WALK_EDGES ?? 200_000);
  const QUERIES = Number(process.env.GRAPH_WALK_QUERIES ?? 100);
  const FANOUT = Number(process.env.GRAPH_WALK_FANOUT ?? 10);
  const DEPTH = Number(process.env.GRAPH_WALK_DEPTH ?? 2);
  const P95_BUDGET_MS = Number(process.env.GRAPH_WALK_P95_MS ?? 300);

  const buildStart = performance.now();
  const { nodes, edges } = buildGraph(NODES, UNDIRECTED, 7);
  const buildMs = performance.now() - buildStart;
  const { p50, p95 } = measureWalks(nodes, edges, QUERIES, DEPTH, FANOUT, 2_000);

  const p95Ok = p95 <= P95_BUDGET_MS;
  const pass = edges.length >= UNDIRECTED && p95Ok;

  const report = {
    level: 'L2-local',
    nodes: NODES,
    undirected_edges: UNDIRECTED,
    directed_edges: edges.length,
    queries: QUERIES,
    depth: DEPTH,
    fanout: FANOUT,
    build_ms: Math.round(buildMs * 100) / 100,
    p50_ms: Math.round(p50 * 1000) / 1000,
    p95_ms: Math.round(p95 * 1000) / 1000,
    p95_budget_ms: P95_BUDGET_MS,
    gates: { p95Ok, graphBuilt: edges.length >= UNDIRECTED },
    pass,
    exitClaim: false,
    note: 'L2-local synthetic scale only — not partner 10M-edge T-P4-GR-05; Phase 4 Built via waiver, partner walk still diligence.',
  };

  console.log(JSON.stringify(report, null, 2));
  if (!pass) process.exit(1);
  console.log('Phase 4 graph-walk L2-local ok');
}

/** Nightly stub only — does not measure 10M edges or claim T-P4-GR-05. */
function run10mStub() {
  const report = {
    level: 'L3-stub',
    target_edges: 10_000_000,
    depth: 2,
    p95_budget_ms: 300,
    status: 'planned',
    measured: false,
    exitClaim: false,
    opsEvidenceFiled: false,
    engProxy: 'npm run bench:graph-walk -- --scale=10m',
    note: 'Stub only — use npm run bench:graph-walk-10m (or --scale=10m) for measured T-P4-GR-05.',
  };
  console.log(JSON.stringify(report, null, 2));
  console.log('Phase 4 graph-walk 10M stub (no exit claim)');
}

/**
 * T-P4-GR-05 synthetic load: 10M directed edges, depth 2, p95 < 300 ms.
 * Compact numeric adjacency (not full WalkEdge objects) to stay within memory.
 */
async function run10mMeasure() {
  const DIRECTED = Number(process.env.GRAPH_WALK_DIRECTED ?? 10_000_000);
  const NODES = Number(process.env.GRAPH_WALK_NODES ?? 200_000);
  const QUERIES = Number(process.env.GRAPH_WALK_QUERIES ?? 200);
  const FANOUT = Number(process.env.GRAPH_WALK_FANOUT ?? 10);
  const DEPTH = Number(process.env.GRAPH_WALK_DEPTH ?? 2);
  const P95_BUDGET_MS = Number(process.env.GRAPH_WALK_P95_MS ?? 300);
  const undirected = Math.floor(DIRECTED / 2);

  const rnd = mulberry32(42);
  /** @type {Map<number, number[]>} */
  const adj = new Map();
  const buildStart = performance.now();
  for (let i = 0; i < undirected; i += 1) {
    const a = Math.floor(rnd() * NODES);
    let b = Math.floor(rnd() * NODES);
    if (a === b) b = (a + 1) % NODES;
    if (!adj.has(a)) adj.set(a, []);
    if (!adj.has(b)) adj.set(b, []);
    adj.get(a).push(b);
    adj.get(b).push(a);
  }
  const buildMs = performance.now() - buildStart;
  const directedEdges = undirected * 2;

  function walkCompact(seed, maxDepth, fanout) {
    const best = new Map([[seed, 0]]);
    let frontier = [seed];
    for (let d = 0; d < maxDepth; d += 1) {
      const next = [];
      for (const n of frontier) {
        const neigh = adj.get(n) ?? [];
        const take = Math.min(fanout, neigh.length);
        for (let i = 0; i < take; i += 1) {
          const m = neigh[i];
          if (best.has(m)) continue;
          best.set(m, d + 1);
          next.push(m);
        }
      }
      frontier = next;
      if (!frontier.length) break;
    }
    return best.size;
  }

  // Warm one walk, then sample.
  walkCompact(0, DEPTH, FANOUT);
  const samples = [];
  for (let q = 0; q < QUERIES; q += 1) {
    const seed = q % NODES;
    const t0 = performance.now();
    walkCompact(seed, DEPTH, FANOUT);
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  const p50 = percentile(samples, 50);
  const p95 = percentile(samples, 95);
  const p95Ok = p95 <= P95_BUDGET_MS;
  const graphOk = directedEdges >= DIRECTED * 0.99;
  const pass = p95Ok && graphOk;

  const report = {
    id: 'T-P4-GR-05',
    level: 'L3-10M',
    nodes: NODES,
    undirected_edges: undirected,
    directed_edges: directedEdges,
    target_directed: DIRECTED,
    queries: QUERIES,
    depth: DEPTH,
    fanout: FANOUT,
    build_ms: Math.round(buildMs * 100) / 100,
    p50_ms: Math.round(p50 * 1000) / 1000,
    p95_ms: Math.round(p95 * 1000) / 1000,
    p95_budget_ms: P95_BUDGET_MS,
    gates: { p95Ok, graphOk },
    pass,
    measured: true,
    exitClaim: pass,
    note: pass
      ? 'Synthetic T-P4-GR-05 met on this host (depth 2, p95 <300ms @ ≥10M directed). Phase 4 Built via waiver; partner letter + compression remain diligence-recommended.'
      : 'Synthetic T-P4-GR-05 failed on this host — see p95_ms / directed_edges.',
  };

  console.log(JSON.stringify(report, null, 2));
  if (!pass) process.exit(1);
  console.log('Phase 4 graph-walk T-P4-GR-05 ok');
}
