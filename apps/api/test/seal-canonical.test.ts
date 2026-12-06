/**
 * SEAL canonical JSON (RFC 8785-style) + args hashing stability.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { canonicalStringify } from '../src/services/seal/canonical';
import { hashArgs } from '../src/services/seal/approvals';

describe('seal canonical', () => {
  test('object keys are sorted recursively', () => {
    const a = { z: 1, a: { c: 3, b: 2 }, m: [1, 2] };
    const b = { m: [1, 2], a: { b: 2, c: 3 }, z: 1 };
    assert.equal(canonicalStringify(a), canonicalStringify(b));
    assert.equal(canonicalStringify(a), '{"a":{"b":2,"c":3},"m":[1,2],"z":1}');
  });

  test('array order is preserved', () => {
    assert.notEqual(canonicalStringify([1, 2]), canonicalStringify([2, 1]));
  });

  test('hashArgs is order-independent for object keys', () => {
    assert.equal(hashArgs({ ip: '1.2.3.4', ttl: 60 }), hashArgs({ ttl: 60, ip: '1.2.3.4' }));
    assert.notEqual(hashArgs({ ip: '1.2.3.4' }), hashArgs({ ip: '1.2.3.5' }));
  });

  test('null and primitives stringify like JSON', () => {
    assert.equal(canonicalStringify(null), 'null');
    assert.equal(canonicalStringify('x'), '"x"');
    assert.equal(canonicalStringify(true), 'true');
  });
});
