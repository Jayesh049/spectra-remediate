/**
 * B4: edgemap_drift_events persistence on computeEdgemap.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec, q } from '../src/db/pg';
import { computeEdgemap, listDriftEvents } from '../src/services/edgemap/store';

describe('edgemap drift persist', () => {
  let tenant: TestTenant;
  let projectId = '';

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('edrift');
    projectId = `p-drift-${randomBytes(3).toString('hex')}`;
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
         VALUES ($1, $2, 'drift', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
        [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/z.zip`, now],
      );
    });
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('computeEdgemap writes undocumented/method_mismatch/stale rows', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const result = await computeEdgemap({
        tenantId: tenant.tenantId,
        projectId,
        files: {
          'a.ts': `app.get('/x', h);\napp.post('/y', h);\n`,
        },
        openapi: {
          paths: {
            '/y': { get: {} },
            '/gone': { get: {} },
          },
        },
      });
      assert.ok(result.driftPersisted >= 3);
      const rows = await listDriftEvents(tenant.tenantId, projectId);
      const kinds = new Set(rows.map((r: { kind: string }) => r.kind));
      assert.ok(kinds.has('undocumented'));
      assert.ok(kinds.has('method_mismatch'));
      assert.ok(kinds.has('stale'));
      assert.ok((await q(`SELECT id FROM edgemap_drift_events WHERE project_id = $1`, [projectId])).length >= 3);
    });
  });
});
