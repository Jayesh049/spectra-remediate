'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  useEdgesState,
  useNodesState,
  MarkerType,
  type Node,
  type Edge,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';

export type GraphEntity = {
  id: string;
  kind?: string;
  key?: string;
  label?: string;
};

export type GraphEdge = { src: string; dst: string; weight?: number; reason?: string | null };

export type NeighborhoodHit = { entityId?: string; depth?: number };

type Props = {
  startId: string;
  neighborhood: NeighborhoodHit[];
  edges: GraphEdge[];
  entitiesById: Map<string, GraphEntity>;
  /** Single click: focus/dim in place (BloodHound-style). */
  onFocus?: (entityId: string) => void;
  /** Double click: re-root the neighborhood walk. */
  onSelect?: (entityId: string) => void;
};

function labelFor(id: string, entitiesById: Map<string, GraphEntity>) {
  const e = entitiesById.get(id);
  return e?.label || e?.key || id.slice(0, 10);
}

function edgeVerb(e: GraphEdge) {
  const reason = e.reason?.trim();
  if (reason) return reason.length > 28 ? `${reason.slice(0, 26)}…` : reason;
  if (e.weight != null && e.weight > 0) return `w${e.weight}`;
  return 'related';
}

/** Nodes/edges incident to focus (paths through selection in the current subgraph). */
function incidentIds(focusId: string, edges: Edge[]) {
  const nodes = new Set<string>([focusId]);
  const edgeIds = new Set<string>();
  for (const e of edges) {
    if (e.source === focusId || e.target === focusId) {
      nodes.add(e.source);
      nodes.add(e.target);
      edgeIds.add(e.id);
    }
  }
  return { nodes, edgeIds };
}

export function EntityNeighborhoodGraph({ startId, neighborhood, edges, entitiesById, onFocus, onSelect }: Props) {
  const [focusId, setFocusId] = useState<string | null>(null);

  const built = useMemo(() => {
    const ids = Array.from(new Set([startId, ...neighborhood.map((h) => h.entityId).filter(Boolean) as string[]]));
    const depthById = new Map<string, number>();
    depthById.set(startId, 0);
    for (const h of neighborhood) {
      if (h.entityId) depthById.set(h.entityId, h.depth ?? 1);
    }

    const byDepth = new Map<number, string[]>();
    for (const id of ids) {
      const d = depthById.get(id) ?? 1;
      const list = byDepth.get(d) ?? [];
      list.push(id);
      byDepth.set(d, list);
    }

    const nodes: Node[] = [];
    for (const [depth, list] of byDepth) {
      list.forEach((id, i) => {
        const ent = entitiesById.get(id);
        const isStart = id === startId;
        nodes.push({
          id,
          position: { x: depth * 220, y: i * 78 },
          data: { label: `${labelFor(id, entitiesById)}${ent?.kind ? ` · ${ent.kind}` : ''}` },
          style: {
            background: isStart ? '#2a221c' : '#1a1613',
            color: '#f2ebe3',
            border: `1px solid ${isStart ? '#dbb498' : '#3a342e'}`,
            borderRadius: 8,
            fontSize: 12,
            padding: 8,
            width: 168,
            opacity: 1,
            transition: 'opacity 120ms ease, border-color 120ms ease, box-shadow 120ms ease',
          },
        });
      });
    }

    const edgeIds = new Set<string>();
    const flowEdges: Edge[] = [];
    for (const e of edges) {
      if (!ids.includes(e.src) || !ids.includes(e.dst)) continue;
      const eid = `${e.src}->${e.dst}`;
      if (edgeIds.has(eid)) continue;
      edgeIds.add(eid);
      const verb = edgeVerb(e);
      const hypothesis = !e.reason;
      flowEdges.push({
        id: eid,
        source: e.src,
        target: e.dst,
        label: verb,
        markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: '#8a8278' },
        style: {
          stroke: '#8a8278',
          strokeDasharray: hypothesis ? '5 4' : undefined,
        },
        labelStyle: { fill: '#a8988c', fontSize: 10 },
        labelBgStyle: { fill: '#12100e', fillOpacity: 0.85 },
        labelBgPadding: [3, 5] as [number, number],
        labelBgBorderRadius: 3,
      });
    }

    if (!flowEdges.length) {
      for (const h of neighborhood) {
        if (!h.entityId) continue;
        flowEdges.push({
          id: `${startId}->${h.entityId}`,
          source: startId,
          target: h.entityId,
          label: 'reach?',
          markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: '#8a8278' },
          style: { stroke: '#555', strokeDasharray: '4 3' },
          labelStyle: { fill: '#8a8278', fontSize: 10 },
        });
      }
    }

    return { nodes, edges: flowEdges };
  }, [startId, neighborhood, edges, entitiesById]);

  const [nodes, setNodes, onNodesChange] = useNodesState(built.nodes);
  const [flowEdges, setEdges, onEdgesChange] = useEdgesState(built.edges);

  useEffect(() => {
    setFocusId(null);
    setNodes(built.nodes);
    setEdges(built.edges);
  }, [built, setNodes, setEdges]);

  useEffect(() => {
    if (!focusId) {
      setNodes(built.nodes);
      setEdges(built.edges);
      return;
    }
    const { nodes: keepNodes, edgeIds } = incidentIds(focusId, built.edges);
    setNodes(
      built.nodes.map((n) => ({
        ...n,
        style: {
          ...n.style,
          opacity: keepNodes.has(n.id) ? 1 : 0.18,
          border:
            n.id === focusId
              ? '1px solid #dbb498'
              : keepNodes.has(n.id)
                ? '1px solid #c8a37a'
                : String((n.style as { border?: string } | undefined)?.border ?? '1px solid #3a342e'),
          boxShadow: n.id === focusId ? '0 0 0 1px rgba(219,180,152,0.35)' : undefined,
        },
      })),
    );
    setEdges(
      built.edges.map((e) => ({
        ...e,
        style: {
          ...e.style,
          opacity: edgeIds.has(e.id) ? 1 : 0.12,
          stroke: edgeIds.has(e.id) ? '#dbb498' : '#8a8278',
          strokeWidth: edgeIds.has(e.id) ? 2 : 1,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 14,
          height: 14,
          color: edgeIds.has(e.id) ? '#dbb498' : '#8a8278',
        },
        labelStyle: {
          ...e.labelStyle,
          fill: edgeIds.has(e.id) ? '#f0d2b4' : '#a8988c',
          opacity: edgeIds.has(e.id) ? 1 : 0.25,
        },
      })),
    );
  }, [focusId, built, setNodes, setEdges]);

  const handleNodeClick = useCallback(
    (_: unknown, node: Node) => {
      setFocusId(node.id);
      onFocus?.(node.id);
    },
    [onFocus],
  );

  const handleNodeDoubleClick = useCallback(
    (_: unknown, node: Node) => {
      onSelect?.(node.id);
    },
    [onSelect],
  );

  if (!neighborhood.length && edges.length === 0) {
    return <p className="muted">Run a neighborhood walk to populate the graph.</p>;
  }

  return (
    <div className="entity-graph-wrap entity-graph-wrap--bleed" data-testid="entity-neighborhood-graph">
      <div className="entity-graph-toolbar">
        <span className="muted">Click to focus · double-click to re-root</span>
        {focusId ? (
          <button type="button" className="ghost-btn btn-small" onClick={() => setFocusId(null)}>
            Clear focus
          </button>
        ) : null}
      </div>
      <ReactFlow
        nodes={nodes}
        edges={flowEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        fitView
        deleteKeyCode={null}
        proOptions={{ hideAttribution: true }}
        onNodeClick={handleNodeClick}
        onNodeDoubleClick={handleNodeDoubleClick}
        onPaneClick={() => setFocusId(null)}
      >
        <Background color="#2a2a2a" gap={18} />
        <MiniMap nodeColor={() => '#dbb498'} maskColor="rgba(0,0,0,0.6)" style={{ background: '#141414' }} />
        <Controls />
      </ReactFlow>
    </div>
  );
}
