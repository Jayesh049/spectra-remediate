'use client';

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { defaultPhaseStatus } from '@/lib/phases';

export type PhaseRow = {
  id: number;
  status: string;
  name?: string;
  partnerBlockers?: string[];
  partnerHandoff?: string;
  chatStarter?: string;
};

let phasesCache: Map<number, PhaseRow> | null = null;
let loadPromise: Promise<Map<number, PhaseRow>> | null = null;

function fetchPhaseMap(): Promise<Map<number, PhaseRow>> {
  if (phasesCache) return Promise.resolve(phasesCache);
  if (!loadPromise) {
    loadPromise = api<{ phases?: PhaseRow[] }>('/platform/settings')
      .then((r) => {
        phasesCache = new Map((r.phases ?? []).map((p) => [p.id, p]));
        return phasesCache;
      })
      .catch(() => {
        phasesCache = new Map();
        return phasesCache;
      });
  }
  return loadPromise;
}

/** Full phase → row map from GET /platform/settings (shared cache). */
export function usePhasesMap(): Map<number, string> {
  const [map, setMap] = useState<Map<number, string>>(() => {
    const out = new Map<number, string>();
    phasesCache?.forEach((row, id) => out.set(id, row.status));
    return out;
  });

  useEffect(() => {
    let active = true;
    fetchPhaseMap().then((next) => {
      if (!active) return;
      const out = new Map<number, string>();
      next.forEach((row, id) => out.set(id, row.status));
      setMap(out);
    });
    return () => {
      active = false;
    };
  }, []);

  return map;
}

/** Resolve status from endpoint phaseStatus when present, else /platform/settings. */
export function usePhaseStatus(phaseId: number, endpointStatus?: string | null): string {
  const [status, setStatus] = useState(
    () => endpointStatus ?? defaultPhaseStatus(phaseId),
  );

  useEffect(() => {
    if (endpointStatus) {
      setStatus(endpointStatus);
      return;
    }
    let active = true;
    fetchPhaseMap().then((map) => {
      if (!active) return;
      setStatus(map.get(phaseId)?.status ?? defaultPhaseStatus(phaseId));
    });
    return () => {
      active = false;
    };
  }, [phaseId, endpointStatus]);

  return status;
}

/** Partner/ops blockers for tooltip honesty (Preview blockers or Built follow-up evidence). */
export function usePhasePartnerBlockers(phaseId: number): string[] {
  const [blockers, setBlockers] = useState<string[]>([]);

  useEffect(() => {
    let active = true;
    fetchPhaseMap().then((map) => {
      if (!active) return;
      setBlockers(map.get(phaseId)?.partnerBlockers ?? []);
    });
    return () => {
      active = false;
    };
  }, [phaseId]);

  return blockers;
}

/** Handoff + chat-starter paths for closeout / diligence tooltips. */
export function usePhaseCloseoutPaths(phaseId: number): { handoff?: string; chatStarter?: string } {
  const [paths, setPaths] = useState<{ handoff?: string; chatStarter?: string }>({});

  useEffect(() => {
    let active = true;
    fetchPhaseMap().then((map) => {
      if (!active) return;
      const row = map.get(phaseId);
      setPaths({ handoff: row?.partnerHandoff, chatStarter: row?.chatStarter });
    });
    return () => {
      active = false;
    };
  }, [phaseId]);

  return paths;
}
