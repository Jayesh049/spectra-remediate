/**
 * Loaded before every test file (`node --import ./test/setup.ts`).
 *
 * Tests match dependencies against the small seed snapshot in the repository, never against a real
 * OSV snapshot that `npm run osv:refresh` may have built on this machine: the expected findings must
 * not change with the day's advisory data.
 */
import path from 'node:path';

process.env.AISE_OSV_SNAPSHOT = path.resolve(process.cwd(), '../../data/osv/snapshot.json');

// Tests never build and run a project in containers by accident: that takes minutes and would make
// the result depend on whether a container engine happens to be installed. The one file that does
// exercise the real engine, container-live.test.ts, asks for it directly.
process.env.SPECTRA_CONTAINERS ??= 'off';
// Nor under IIS Express on this computer; iis-live.test.ts drives the real IIS Express directly.
process.env.SPECTRA_HOST_RUN ??= 'off';

// The algorithm programme's flags stay off under every existing suite, whatever a developer's .env
// says; the alg-*.test.ts files switch them on themselves (P2, 22 October 2026).
process.env.ALG_QUARANTINE_GATE_ENABLED ??= 'false';
process.env.ALG_CLEANSE_INFER_ENABLED ??= 'false';
process.env.ALG_VERDICT_MEMORY_ENABLED ??= 'false';
