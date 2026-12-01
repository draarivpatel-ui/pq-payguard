'use strict';

/* End-to-end payment walkthrough against local Anvil. */

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');

const ROOT = join(__dirname, '..');

test('WALK 01: local anvil payment walkthrough separates simulation from mined failure', { timeout: 180000 }, () => {
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'payment-walkthrough.mjs'), '--local-anvil', '--json'], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 170000
  });
  assert.equal(r.status, 0, r.stderr || r.stdout);
  const out = JSON.parse(r.stdout);
  assert.equal(out.mode, 'local-anvil');
  assert.equal(out.chainId, 44005);
  assert.equal(out.tokenSource, 'MockTUSD8 local verification token');
  assert.match(out.session.sessionId, /^\d+$/);
  assert.match(out.low.escrowId, /^\d+$/);
  assert.match(out.critical.escrowId, /^\d+$/);
  assert.match(out.approval.txHash, /^0x[0-9a-f]{64}$/);
  assert.equal(out.approval.amount, '4000000');
  assert.equal(out.approval.receipt.status, '0x1');
  assert.equal(out.session.receipt.status, '0x1');
  assert.equal(out.low.fundingReceipt.status, '0x1');
  assert.equal(out.low.releaseReceipt.status, '0x1');
  assert.equal(out.checks.lowFundingPayerDecrease, '1500000');
  assert.equal(out.checks.lowFundingEscrowIncrease, '1500000');
  assert.equal(out.checks.lowReleaseRecipientIncrease, '1500000');
  assert.equal(out.checks.lowRecipientDelta, '1500000');
  assert.equal(out.checks.criticalFundingPayerDecrease, '2500000');
  assert.equal(out.checks.criticalFundingEscrowIncrease, '2500000');
  assert.equal(out.checks.criticalRefundPayerIncrease, '2500000');
  assert.equal(out.checks.criticalRefundDelta, '2500000');
  assert.equal(out.checks.allowanceEnd, '0');
  assert.equal(out.critical.quarantinedEvidence.releaseBlocker, 'quarantined');
  assert.equal(out.critical.releaseSimulation.reverted, true);
  assert.equal(out.critical.releaseSimulation.txHash, null);
  assert.match(out.critical.releaseSimulation.note, /no transaction hash exists/);
  assert.equal(out.critical.releaseSimulation.releaseBlocker, 'quarantined');
  assert.equal(out.critical.releaseMined.status, '0x0');
  assert.equal(out.critical.releaseMined.reverted, true);
  assert.match(out.critical.releaseMined.txHash, /^0x[0-9a-f]{64}$/);
  assert.equal(out.critical.releaseMined.receipt.status, '0x0');
  assert.equal(out.critical.releaseMined.receipt.logCount, 0);
  assert.match(out.critical.payerRefundTxHash, /^0x[0-9a-f]{64}$/);
  assert.equal(out.critical.payerRefundReceipt.status, '0x1');
});
