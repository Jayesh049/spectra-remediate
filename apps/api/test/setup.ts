/**
 * Loaded before every test file (`node --import ./test/setup.ts`).
 *
 * Tests match dependencies against the small seed snapshot in the repository, never against a real
 * OSV snapshot that `npm run osv:refresh` may have built on this machine: the expected findings must
 * not change with the day's advisory data.
 */
import path from 'node:path';

process.env.AISE_OSV_SNAPSHOT = path.resolve(process.cwd(), '../../data/osv/snapshot.json');
