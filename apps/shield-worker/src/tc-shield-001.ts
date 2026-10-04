/**
 * TC-SHIELD-001 — One bad IP among thousands of good ones
 * Run: npm run test:shield -w @aisecurity/shield-worker
 */
import { ShieldEngine } from './engine';

function assert(cond: boolean, msg: string) {
  if (!cond) throw new Error(msg);
}

async function main() {
  const engine = new ShieldEngine();
  const tenantId = 'tenant-demo';
  const SAFE_COUNT = 1000;
  let allowed = 0;
  let blockedSafe = 0;

  for (let i = 0; i < SAFE_COUNT; i++) {
    const ip = `10.0.${Math.floor(i / 250)}.${i % 250}`;
    const r = engine.inspect({
      tenantId,
      ip,
      path: '/api/health',
      body: 'ok',
    });
    if (r.allowed) allowed += 1;
    else blockedSafe += 1;
  }

  const attacker = '203.0.113.66';
  const attack = engine.inspect({
    tenantId,
    ip: attacker,
    path: '/api/users',
    body: "name=' OR '1'='1",
  });
  // May need second hit depending on score — send XSS too
  const attack2 = engine.inspect({
    tenantId,
    ip: attacker,
    path: '/search',
    body: '<script>alert(1)</script>',
  });

  const blocked = !attack.allowed || !attack2.allowed;
  const retry = engine.inspect({
    tenantId,
    ip: attacker,
    path: '/api/health',
    body: 'ok',
  });

  // Continue benign traffic after block
  let stillOk = 0;
  for (let i = 0; i < 50; i++) {
    const ip = `10.0.0.${i}`;
    const r = engine.inspect({ tenantId, ip, path: '/api/health' });
    if (r.allowed) stillOk += 1;
  }

  const audit = engine.getAudit().filter((a) => a.action === 'ip_blocked');

  console.log(
    JSON.stringify(
      {
        safeAllowed: allowed,
        safeBlockedCollateral: blockedSafe,
        attackerBlocked: blocked,
        attackerRetryDenied: !retry.allowed,
        benignAfterBlock: stillOk,
        auditEvents: audit.length,
      },
      null,
      2
    )
  );

  assert(allowed === SAFE_COUNT, `Expected ${SAFE_COUNT} safe allows, got ${allowed}`);
  assert(blockedSafe === 0, `Collateral blocks: ${blockedSafe}`);
  assert(blocked, 'Attacker was not blocked');
  assert(!retry.allowed, 'Attacker retry should remain denied');
  assert(stillOk === 50, 'Benign traffic disrupted after block');
  assert(audit.length >= 1, 'Missing ip_blocked audit');

  console.log('TC-SHIELD-001 PASSED');
}

main().catch((e) => {
  console.error('TC-SHIELD-001 FAILED', e);
  process.exit(1);
});
