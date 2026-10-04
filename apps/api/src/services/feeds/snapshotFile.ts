/**
 * Writing the scanner's snapshot file safely.
 *
 * The running API reads this file whenever it changes (loadSnapshot in scan/osv.ts), so it is never
 * written in place: the new snapshot goes to a temporary file first and is renamed over the old one,
 * and the previous snapshot is kept once, as osv-snapshot.json.bak, so a bad import can be undone by
 * hand. On Windows a rename can briefly fail while another process has the file open; it is retried.
 */
import fs from 'node:fs';
import type { AdvisorySnapshot } from '../scan/osv';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function retry<T>(fn: () => T, attempts = 10): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return fn();
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (i >= attempts || (code !== 'EPERM' && code !== 'EBUSY' && code !== 'EACCES')) throw error;
      await sleep(200 * i);
    }
  }
}

export async function writeSnapshotAtomically(file: string, snapshot: AdvisorySnapshot): Promise<{ bytes: number; backup: string | null }> {
  const temp = `${file}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(snapshot));
  const bytes = fs.statSync(temp).size;
  let backup: string | null = null;
  if (fs.existsSync(file)) {
    backup = `${file}.bak`;
    await retry(() => fs.copyFileSync(file, backup as string));
  }
  await retry(() => fs.renameSync(temp, file));
  return { bytes, backup };
}
