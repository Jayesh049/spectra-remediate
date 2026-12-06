'use client';

import { useEffect, useMemo } from 'react';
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

export type GraphEdge = { src: string; dst: string; weight?: number };

export type NeighborhoodHit = { entityId?: string; depth?: number };

type Props = {
  startId: string;
  neighborhood: NeighborhoodHit[];
  edges: GraphEdge[];
  entitiesById: Map<string, GraphEntity>;
  onSelect?: (entityId: string) => void;
};

function labelFor(id: string, entitiesById: Map<string, GraphEntity>) {
  const e = entitiesById.get(id);
  return e?.label || e?.key || id.slice(0, 10);
}

export function EntityNeighborhoodGraph({ startId, neighborhood, edges, entitiesById, onSelect }: Props) {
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
        nodes.push({
          id,
          position: { x: depth * 220, y: i * 72 },
          data: { label: `${labelFor(id, entitiesById)}${ent?.kind ? ` · ${ent.kind}` : ''}` },
          style: {
            background: id === startId ? '#2a221c' : '#1a1a1a',
            color: '#f2ebe3',
            border: `1px solid ${id === startId ? '#dbb498' : '#333'}`,
            borderRadius: 8,
            fontSize: 12,
            padding: 8,
            width: 160,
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
      flowEdges.push({
        id: eid,
        source: e.src,
        target: e.dst,
        label: e.weight != null ? String(e.weight) : undefined,
        markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: '#8a8278' },
        style: { stroke: '#8a8278' },
        labelStyle: { fill: '#8a8278', fontSize: 10 },
      });
    }

    // If API returned no edges, connect start → each hit by depth as a tree fallback.
    if (!flowEdges.length) {
      for (const h of neighborhood) {
        if (!h.entityId) continue;
        flowEdges.push({
          id: `${startId}->${h.entityId}`,
          source: startId,
          target: h.entityId,
          markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: '#8a8278' },
          style: { stroke: '#555', strokeDasharray: '4 3' },
        });
      }
    }

    return { nodes, edges: flowEdges };
  }, [startId, neighborhood, edges, entitiesById]);

  const [nodes, setNodes, onNodesChange] = useNodesState(built.nodes);
  const [flowEdges, setEdges, onEdgesChange] = useEdgesState(built.edges);

  useEffect(() => {
    setNodes(built.nodes);
    setEdges(built.edges);
  }, [built, setNodes, setEdges]);

  if (!neighborhood.length && edges.length === 0) {
    return <p className="muted">Run a neighborhood walk to populate the graph.</p>;
  }

  return (
    <div className="entity-graph-wrap" data-testid="entity-neighborhood-graph">
      <ReactFlow
        nodes={nodes}
        edges={flowEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        fitView
        proOptions={{ hideAttribution: true }}
        onNodeClick={(_, node) => onSelect?.(node.id)}
      >
        <Background color="#2a2a2a" gap={18} />
        <MiniMap
          nodeColor={() => '#dbb498'}
          maskColor="rgba(0,0,0,0.6)"
          style={{ background: '#141414' }}
        />
        <Controls />
      </ReactFlow>
    </div>
  );
}
