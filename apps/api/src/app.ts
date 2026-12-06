/**
 * Builds the API. Kept apart from `index.ts` so tests can drive the same app without a port.
 */
import Fastify, { type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import jwt from '@fastify/jwt';
import multipart from '@fastify/multipart';
import { maxUploadBytes } from './services/scan/limits';
import { MAX_FOLDER_FILES } from './services/uploadIntake';
import { decorateAuth, registerAuth } from './plugins/auth';
import { registerTenantScope } from './plugins/tenantScope';
import { loggerOptions, requestLogFields } from './plugins/logging';
import { registerRoutes } from './routes';
import { registerGithubRoutes } from './routes/github';
import { registerSecurityRoutes } from './routes/security';
import { registerRawWebhookRoutes } from './routes/rawWebhooks';
import { registerRemediationRoutes } from './routes/remediation';
import { registerTrafficRoutes, stopAllProxies } from './routes/traffic';
import { registerApiClientRoutes } from './routes/apiClient';
import { registerAlgorithmRoutes } from './routes/algorithms';
import { registerPlatformRoutes } from './routes/platform';
import { registerIngestRoutes } from './routes/ingest';
import { registerRunnerRoutes } from './routes/runners';
import { stopAllAppRuns } from './services/apiClient/runSessions';

export async function buildApp(opts: { logger?: boolean } = {}): Promise<FastifyInstance> {
  const app = Fastify({ logger: opts.logger === false ? false : loggerOptions() });

  // CORS_ORIGIN may list several origins, separated by commas: the console runs on one port in
  // development and another when that one is taken, and both need to reach the API.
  const origins = (process.env.CORS_ORIGIN ?? '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);

  await app.register(cors, {
    origin: origins.length === 0 ? true : origins.length === 1 ? origins[0] : origins,
    credentials: true,
  });
  await app.register(jwt, {
    secret: process.env.JWT_SECRET || 'dev-only-change-me',
  });
  // Uploads stream to disk (services/uploadIntake.ts), so the ceiling is the upload limit itself:
  // 10 GB unless AISE_MAX_UPLOAD_BYTES says otherwise.
  await app.register(multipart, {
    // A folder upload sends two parts per file (its path, then the file), and the console leaves
    // vendored folders out, but a client that does not may send many more: the plugin's default of
    // 1,000 parts refused any folder of more than about 500 files (29 Sep 2026).
    limits: { fileSize: maxUploadBytes(), files: MAX_FOLDER_FILES * 20, parts: MAX_FOLDER_FILES * 40 + 1000, fieldSize: 64 * 1024 },
    // Past the size limit the part is cut short rather than failed, so the intake can read the rest
    // of the request and answer with the reason (see services/uploadIntake.ts).
    throwFileSizeLimit: false,
  });

  // Who is asking, on every line of the log: request id, tenant, user, module.
  app.addHook('onResponse', async (req, reply) => {
    req.log.info(requestLogFields(req, reply), 'request');
  });

  decorateAuth(app);
  // Registered before the routes: it wraps each handler in one tenant transaction.
  registerTenantScope(app);
  await registerAuth(app);
  await registerRoutes(app);
  await registerGithubRoutes(app);
  await registerRemediationRoutes(app);
  await registerSecurityRoutes(app);
  await app.register(registerRawWebhookRoutes);
  await registerTrafficRoutes(app);
  await registerApiClientRoutes(app);
  await registerAlgorithmRoutes(app);
  await registerPlatformRoutes(app);
  await registerIngestRoutes(app);
  await registerRunnerRoutes(app);

  // Copies of uploads and proxies this process is running stop with it: nothing of SPECTRA's outlives the API.
  app.addHook('onClose', async () => {
    await stopAllAppRuns('api_shutdown').catch(() => undefined);
    await stopAllProxies().catch(() => undefined);
  });

  return app;
}
