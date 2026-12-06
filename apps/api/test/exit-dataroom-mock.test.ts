/**
 * T-P8-DR inventory hash + T-P8-MOCK-01 planned scorecard.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import {
  booksConnectivityStub,
  buildDataroomIndex,
  compareContractInventories,
  contractInventory,
  dataroomGapReport,
  dealMathStub,
  financeIdentityStub,
  gitleaksInvokeOrSkip,
  mockDiligenceScorecard,
  verifyDataroomInventory,
} from '../src/services/exit/dataroom';

describe('T-P8-DR / MOCK', () => {
  test('T-P8-DR-01 inventory SHA256 stable for same tree', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-dr-'));
    try {
      fs.writeFileSync(path.join(dir, 'a.md'), 'alpha');
      fs.mkdirSync(path.join(dir, 'sub'));
      fs.writeFileSync(path.join(dir, 'sub', 'b.md'), 'beta');
      const a = buildDataroomIndex(dir);
      const b = buildDataroomIndex(dir);
      assert.equal(a.files.length, 2);
      assert.equal(a.inventorySha256, b.inventorySha256);
      assert.equal(a.inventorySha256.length, 64);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('T-P8-MOCK-01 scorecard stays planned', () => {
    const card = mockDiligenceScorecard();
    assert.equal(card.status, 'planned');
    assert.ok(card.checks.every((c) => c.status === 'planned'));
  });

  test('T-P8-MOCK-02 game-day numbers mirror without flipping planned', () => {
    const card = mockDiligenceScorecard({
      exercises: 2,
      unapprovedApplies: 0,
      rollbackRate: 1,
      pass: true,
    });
    assert.equal(card.status, 'planned');
    assert.ok(card.checks.some((c) => c.id === 'partner-game-day-signoff' && c.status === 'planned'));
    assert.equal(card.gameDayMirror?.source, 'eng-game-day-log');
    assert.equal(card.gameDayMirror?.exercises, 2);
    assert.equal(card.gameDayMirror?.pass, true);
    assert.match(card.gameDayMirror?.note ?? '', /partner/i);
  });

  test('T-P8-BOOKS-STUB never claims live books connected', () => {
    const stub = booksConnectivityStub();
    assert.ok(stub.status === 'not_connected' || stub.status === 'env_present_probe_only');
    assert.equal(stub.vendor, null);
    assert.match(stub.note, /Isolation probes/);
    assert.ok(!/connected\/live|live OK/i.test(JSON.stringify(stub)));
  });

  test('T-P8-FIN-01 identity stub never exposes amounts/MRR', () => {
    const fin = financeIdentityStub();
    assert.equal(fin.id, 'T-P8-FIN-01');
    assert.equal(fin.status, 'planned');
    assert.equal(fin.partnerExitClaim, false);
    const raw = JSON.stringify(fin);
    assert.ok(!/"mrr"\s*:/i.test(raw));
    assert.ok(!/"arr"\s*:/i.test(raw));
    assert.ok(!/"amounts"\s*:/i.test(raw));
    assert.ok(!raw.includes('mrr_minor'));
  });

  test('T-P8-DEAL-01 synthetic winRate stays planned', () => {
    const idle = dealMathStub(null);
    assert.equal(idle.id, 'T-P8-DEAL-01');
    assert.equal(idle.winRate, null);
    assert.equal(idle.partnerExitClaim, false);
    const scored = dealMathStub({ pipelineCount: 10, closedWonCount: 4 });
    assert.equal(scored.winRate, 0.4);
    assert.equal(scored.status, 'planned');
    assert.equal(scored.partnerExitClaim, false);
  });

  test('T-P8-CON-01 contract slots inventory never claims counsel clearance', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-con-'));
    try {
      fs.writeFileSync(path.join(dir, 'customer-nda.pdf'), 'nda');
      fs.writeFileSync(path.join(dir, 'msa-v1.docx'), 'msa');
      const inv = contractInventory(dir);
      assert.equal(inv.id, 'T-P8-CON-01');
      assert.equal(inv.partnerExitClaim, false);
      assert.ok(inv.present.includes('nda'));
      assert.ok(inv.present.includes('msa'));
      assert.ok(inv.missing.includes('dpa'));
      assert.ok(inv.missing.includes('soc2'));
      assert.match(inv.note, /counsel/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('T-P8-CON-02 inventory compare stays partnerExitClaim false', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-con2-'));
    try {
      fs.writeFileSync(path.join(dir, 'nda.pdf'), 'nda');
      const base = contractInventory(dir);
      fs.writeFileSync(path.join(dir, 'dpa.pdf'), 'dpa');
      const cur = contractInventory(dir);
      const diff = compareContractInventories(base, cur);
      assert.equal(diff.id, 'T-P8-CON-02');
      assert.equal(diff.partnerExitClaim, false);
      assert.ok(diff.added.includes('dpa'));
      assert.ok(diff.stillMissing.includes('soc2'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('T-P8-DR-02 gap report never claims completeness', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-dr2-'));
    try {
      fs.writeFileSync(path.join(dir, 'README.md'), 'hi');
      const gaps = dataroomGapReport(dir);
      assert.equal(gaps.id, 'T-P8-DR-02');
      assert.equal(gaps.partnerExitClaim, false);
      assert.ok(gaps.present.includes('readme'));
      assert.ok(gaps.missing.includes('contracts'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('T-P8-DR-03 verify detects content drift', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-dr3-'));
    try {
      fs.writeFileSync(path.join(dir, 'a.md'), 'alpha');
      const idx = buildDataroomIndex(dir);
      const ok = verifyDataroomInventory(dir, idx.inventorySha256);
      assert.equal(ok.id, 'T-P8-DR-03');
      assert.equal(ok.match, true);
      assert.equal(ok.partnerExitClaim, false);
      fs.writeFileSync(path.join(dir, 'a.md'), 'changed');
      const drift = verifyDataroomInventory(dir, idx.inventorySha256);
      assert.equal(drift.match, false);
      assert.equal(drift.partnerExitClaim, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('T-P8-DR-04 gitleaks stub never claims clean scan', () => {
    const stub = gitleaksInvokeOrSkip('gitleaks-not-installed-spectra');
    assert.equal(stub.id, 'T-P8-DR-04');
    assert.equal(stub.status, 'skipped_no_binary');
    assert.equal(stub.partnerExitClaim, false);
    assert.match(stub.note, /skipped|must run/i);
  });
});
