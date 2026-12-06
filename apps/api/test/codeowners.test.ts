import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ownersForPath, parseCodeOwners } from '../src/services/ownership/codeowners';

describe('T-P2-OWN CODEOWNERS', () => {
  test('T-P2-OWN-02 last matching rule wins', () => {
    const rules = parseCodeOwners(`
# owners
* @org/default
apps/api/** @org/backend
apps/api/src/routes/** @alice @bob
`);
    assert.deepEqual(ownersForPath(rules, 'README.md'), ['@org/default']);
    assert.deepEqual(ownersForPath(rules, 'apps/api/package.json'), ['@org/backend']);
    assert.deepEqual(ownersForPath(rules, 'apps/api/src/routes/security.ts'), ['@alice', '@bob']);
  });
});
