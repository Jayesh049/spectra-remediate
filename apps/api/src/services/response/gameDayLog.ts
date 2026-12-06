/**
 * Phase 6 game-day log stub — records dry/live exercise outcomes without claiming partner sign-off.
 * Summary pass requires recorded rollback success on every entry (rollbackOk), not merely apply success.
 */
export type GameDayEntry = {
  at: string;
  scenarioId: string;
  mode: 'dry_run' | 'live';
  killSwitchEngaged: boolean;
  unapprovedApplies: number;
  rollbackOk: boolean;
  note?: string;
};

const entries: GameDayEntry[] = [];

export function recordGameDay(entry: Omit<GameDayEntry, 'at'> & { at?: string }): GameDayEntry {
  const row: GameDayEntry = {
    at: entry.at ?? new Date().toISOString(),
    scenarioId: entry.scenarioId,
    mode: entry.mode,
    killSwitchEngaged: entry.killSwitchEngaged,
    unapprovedApplies: entry.unapprovedApplies,
    rollbackOk: entry.rollbackOk,
    note: entry.note,
  };
  entries.push(row);
  return row;
}

export function listGameDayLog(): readonly GameDayEntry[] {
  return [...entries];
}

export function resetGameDayLog(): void {
  entries.length = 0;
}

/** Exit-style summary: 0 unapproved + 100% rollback when any entries exist. */
export function gameDaySummary(rows: readonly GameDayEntry[] = entries): {
  exercises: number;
  unapprovedApplies: number;
  rollbackRate: number | null;
  pass: boolean;
} {
  if (rows.length === 0) {
    return { exercises: 0, unapprovedApplies: 0, rollbackRate: null, pass: false };
  }
  const unapprovedApplies = rows.reduce((n, r) => n + r.unapprovedApplies, 0);
  const rollbacks = rows.filter((r) => r.rollbackOk).length;
  const rollbackRate = rollbacks / rows.length;
  return {
    exercises: rows.length,
    unapprovedApplies,
    rollbackRate,
    pass: unapprovedApplies === 0 && rollbackRate === 1,
  };
}
