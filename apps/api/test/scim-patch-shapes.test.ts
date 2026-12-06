/**
 * Phase 7 B11: Okta / Entra SCIM PATCH shapes (T-P7-SCIM-01..03 subset).
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { applyScimPatch, scimDictToDbPatch } from '../src/services/scim/applyPatch';

describe('T-P7-SCIM-01..03 SCIM patch shapes', () => {
  const base = {
    active: true,
    userName: 'user@example.com',
    displayName: 'User',
    emails: [{ value: 'user@example.com', type: 'work', primary: true }],
  };

  test('T-P7-SCIM-01 Okta-style replace active path', () => {
    const out = applyScimPatch(base, [{ op: 'replace', path: 'active', value: false }]);
    assert.equal(out.active, false);
    assert.equal(scimDictToDbPatch(out).deactivated, true);
  });

  test('T-P7-SCIM-02 Entra-style Replace with string False', () => {
    const out = applyScimPatch(base, [{ op: 'Replace', path: 'active', value: 'False' }]);
    assert.equal(out.active, false);
  });

  test('T-P7-SCIM-03 value object without path deactivates', () => {
    const out = applyScimPatch(base, [{ op: 'replace', value: { active: false } }]);
    assert.equal(out.active, false);
  });

  test('filtered email patch updates work address', () => {
    const out = applyScimPatch(base, [
      {
        op: 'replace',
        path: 'emails[type eq "work"].value',
        value: 'new@example.com',
      },
    ]);
    const patch = scimDictToDbPatch(out);
    assert.equal(patch.email, 'new@example.com');
  });
});