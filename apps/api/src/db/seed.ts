/**
 * Demo data (Phase 0).
 *
 * Two tenants, not one: isolation can only be tried by hand when there is a second tenant to try
 * against. Seeding runs as the owning role, so it is the one place that writes across tenants.
 */
import bcrypt from 'bcryptjs';
import { nanoid } from 'nanoid';
import { closePools, withAdmin } from './pg';
import { migrate } from './migrate';

interface SeedTenant {
  name: string;
  slug: string;
  ownerEmail: string;
  ownerName: string;
  password: string;
  projectName: string;
}

const TENANTS: SeedTenant[] = [
  {
    name: 'Demo Corp',
    slug: 'demo',
    ownerEmail: 'owner@demo.aisecurity',
    ownerName: 'Demo Owner',
    password: 'demo-password',
    projectName: 'shop-api',
  },
  {
    name: 'Acme Ltd',
    slug: 'acme',
    ownerEmail: 'owner@acme.aisecurity',
    ownerName: 'Acme Owner',
    password: 'acme-password',
    projectName: 'acme-portal',
  },
];

export async function seed(): Promise<void> {
  await migrate();

  await withAdmin(async (client) => {
    for (const t of TENANTS) {
      const existing = await client.query('SELECT id FROM spectra.tenants WHERE slug = $1', [t.slug]);
      if (existing.rowCount) {
        console.log(`Tenant "${t.slug}" already seeded`);
        continue;
      }

      const now = new Date().toISOString();
      const tenantId = nanoid();
      const userId = nanoid();
      const projectId = nanoid();
      const hash = bcrypt.hashSync(t.password, 10);

      await client.query('INSERT INTO spectra.tenants (id, name, slug, created_at) VALUES ($1, $2, $3, $4)', [
        tenantId,
        t.name,
        t.slug,
        now,
      ]);
      await client.query(
        `INSERT INTO spectra.users (id, tenant_id, email, password_hash, name, role, created_at)
         VALUES ($1, $2, $3, $4, $5, 'owner', $6)`,
        [userId, tenantId, t.ownerEmail, hash, t.ownerName, now]
      );
      await client.query(
        `INSERT INTO spectra.projects
           (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, created_at, updated_at)
         VALUES ($1, $2, $3, 'upload', 'folder_bundle', 'node', 'react', $4, $4)`,
        [projectId, tenantId, t.projectName, now]
      );
      await client.query(
        `INSERT INTO spectra.findings
           (id, tenant_id, project_id, delivery_mode, type, severity, cwe_id, title, description,
            file, line, stack_backend, stack_frontend, source, status, created_at, updated_at)
         VALUES ($1, $2, $3, 'folder_bundle', 'sql_injection', 'high', 'CWE-89',
                 'SQL injection in user lookup',
                 'The user name is joined straight into the query text.',
                 'src/auth.js', 23, 'node', 'react', 'sast', 'open', $4, $4)`,
        [nanoid(), tenantId, projectId, now]
      );
      await client.query(
        `INSERT INTO spectra.audit_log (tenant_id, actor_type, actor_id, action, target_type, target_id, details)
         VALUES ($1, 'system', 'seed', 'tenant.seeded', 'tenant', $1, '{}'::jsonb)`,
        [tenantId]
      );

      console.log(`Seeded tenant "${t.slug}": ${t.ownerEmail} / ${t.password}`);
    }
  });
}

if (require.main === module) {
  seed()
    .then(() => closePools())
    .catch(async (error) => {
      console.error(error instanceof Error ? error.message : error);
      await closePools();
      process.exit(1);
    });
}
