import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { discoverRoutes, edgemapFromFiles, openApiDrift } from '../src/services/edgemap/service';

describe('EDGEMAP service', () => {
  test('T-P3-EDG-01 Dockerfile EXPOSE 80 → exposed', () => {
    const v = edgemapFromFiles({ Dockerfile: 'FROM nginx\nEXPOSE 80\n' });
    assert.equal(v.kind, 'exposed');
    assert.ok(v.evidence.some((e) => /EXPOSE 80/.test(e)));
    assert.ok(v.confidence >= 0.5);
  });

  test('no artifacts → unknown', () => {
    const v = edgemapFromFiles({ 'README.md': '# hi' });
    assert.equal(v.kind, 'unknown');
  });

  test('source routes without deploy → not_deployed', () => {
    const v = edgemapFromFiles({
      'src/app.ts': `app.get('/health', handler);\n`,
    });
    assert.equal(v.kind, 'not_deployed');
  });

  test('ClusterIP service → internal', () => {
    const v = edgemapFromFiles({
      'k8s/svc.yaml': `apiVersion: v1\nkind: Service\nmetadata:\n  name: api\nspec:\n  type: ClusterIP\n  ports:\n    - port: 8080\n`,
    });
    assert.equal(v.kind, 'internal');
  });

  test('T-P3-EDG-02 discover Express routes', () => {
    const routes = discoverRoutes({
      'src/app.ts': `app.get('/health', handler);\napp.post('/login', auth, handler);\n`,
    });
    assert.ok(routes.some((r) => r.method === 'GET' && r.path === '/health'));
    assert.ok(routes.some((r) => r.method === 'POST' && r.path === '/login'));
  });

  test('discover NestJS controller routes', () => {
    const routes = discoverRoutes({
      'users.controller.ts': `
@Controller('users')
export class UsersController {
  @Get(':id')
  getOne() {}
  @Post()
  create() {}
}
`,
    });
    assert.ok(routes.some((r) => r.method === 'GET' && r.path.includes('users')));
    assert.ok(routes.some((r) => r.method === 'POST' && r.path.includes('users')));
  });

  test('discover Django urlpatterns', () => {
    const routes = discoverRoutes({
      'urls.py': `
from django.urls import path
urlpatterns = [
    path('accounts/login/', views.login),
    path('api/items/', views.items),
]
`,
    });
    assert.ok(routes.some((r) => r.path === '/accounts/login'));
    assert.ok(routes.some((r) => r.path === '/api/items'));
  });

  test('T-P3-EDG-03 OpenAPI drift undocumented + method_mismatch', () => {
    const discovered = discoverRoutes({
      'a.ts': `app.get('/x', h);\napp.post('/y', h);\n`,
    });
    const drift = openApiDrift(discovered, {
      paths: {
        '/y': { get: {} },
        '/gone': { get: {} },
      },
    });
    assert.ok(drift.some((d) => d.kind === 'undocumented' && d.path === '/x'));
    assert.ok(drift.some((d) => d.kind === 'method_mismatch' && d.path === '/y'));
    assert.ok(drift.some((d) => d.kind === 'stale' && d.path === '/gone'));
  });

  test('OpenAPI drift auth_mismatch when source requires auth', () => {
    const discovered = discoverRoutes({
      'sec.ts': `
app.get('/private', requireAuth, handler);
`,
    });
    assert.ok(discovered.some((r) => r.path === '/private' && r.authHint === 'required'));
    const drift = openApiDrift(discovered, {
      paths: {
        '/private': { get: { security: [] } },
      },
    });
    assert.ok(drift.some((d) => d.kind === 'auth_mismatch' && d.path === '/private'));
  });
});
