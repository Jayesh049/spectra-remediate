/**
 * T-P8-KEY-01 — bus-factor score lives under gitignored diligence/ (fundraising).
 * Public CI only asserts the product surface no longer wires that hook.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { diligenceScriptHooks } from '../src/services/exit/metricsGate';

const script = fileURLToPath(new URL('../../../scripts/bus_factor.py', import.meta.url));

describe('T-P8-KEY-01 bus_factor', () => {
  test('public tree does not ship bus_factor.py; diligence hooks omit it', () => {
    assert.equal(fs.existsSync(script), false);
    assert.equal(
      diligenceScriptHooks().some((h) => h.id === 'bus-factor'),
      false,
    );
  });
});
