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


const CH = require('../src/chain.js');
const A = require('../src/abi.js');
const K = require('../src/keccak.js');

let WT;
let eth;
test.before(async () => {
  WT = await import('../scripts/payment-walkthrough.mjs');
  eth = await import('../scripts/lib/eth.mjs');
});

function selector(signature) {
  return '0x' + A.selector(signature);
}

function topic(signature) {
  return '0x' + K.bytesToHex(K.keccak256(K.utf8Bytes(signature)));
}

function indexedWord(value) {
  return '0x' + BigInt(value).toString(16).padStart(64, '0');
}

function encodedArgs(types, values) {
  return '0x' + A.encodeArgs(types, values);
}

function bytes32Text(text) {
  return '0x' + Buffer.from(text, 'utf8').toString('hex').padEnd(64, '0');
}

function rawTxHash(raw) {
  return '0x' + K.bytesToHex(K.keccak256(K.hexToBytes(raw)));
}

const TUSD8_SYMBOL_MEMORY = '0x' +
  '20'.padStart(64, '0') +
  '5'.padStart(64, '0') +
  '7455534438'.padEnd(64, '0');
const SESSION_TOPIC_MEMORY = topic('SessionUpdated(uint256,address,address,address,uint256,uint256,uint64,bool)').toLowerCase();
const ESCROW_TOPIC_MEMORY = topic('EscrowCreated(uint256,uint256,address,address,uint256,uint8,uint8,uint64,uint64,bytes32,bytes32)').toLowerCase();

class MemoryChain {
  constructor(options) {
    const o = options || {};
    this.options = o;
    this.token = '0x' + '11'.repeat(20);
    this.escrow = '0x' + '22'.repeat(20);
    this.payer = eth.privateKeyToAddress(1n);
    this.operator = eth.privateKeyToAddress(2n);
    this.recipient = eth.privateKeyToAddress(3n);
    this.escrowToken = o.escrowToken || this.token;
    this.code = new Map([
      [this.token, o.tokenCode === undefined ? '0x6001' : o.tokenCode],
      [this.escrow, o.escrowCode === undefined ? '0x6000' : o.escrowCode]
    ]);
    this.balances = new Map([
      [this.payer, 50_000_000n],
      [this.recipient, 0n],
      [this.escrow, 0n]
    ]);
    this.allowance = 0n;
    this.escrows = new Map();
    this.nextSession = 1n;
    this.nextEscrow = 1n;
    this.nonceCounter = 0n;
    this.block = 0n;
    this.pending = [];
    this.sent = [];
    this.receipts = new Map();
  }

  async chainId() { return 44005; }
  async gasPrice() { return 1n; }
  async nonce() { return this.nonceCounter++; }
  async getCode(address) { return this.code.get(String(address).toLowerCase()) || '0x'; }

  balanceOf(who) {
    return this.balances.get(String(who).toLowerCase()) || 0n;
  }

  move(from, to, amount) {
    const f = String(from).toLowerCase();
    const t = String(to).toLowerCase();
    this.balances.set(f, this.balanceOf(f) - amount);
    this.balances.set(t, this.balanceOf(t) + amount);
  }

  async ethCall(to, data) {
    const target = String(to).toLowerCase();
    const sel = data.slice(0, 10);
    if (target === this.token) {
      if (sel === selector(CH.TOKEN_ABI.balanceOf)) {
        const [who] = A.decodeCallArgs(CH.TOKEN_ABI.balanceOf, data);
        return encodedArgs(['uint256'], [this.balanceOf(who)]);
      }
      if (sel === selector(CH.TOKEN_ABI.allowance)) {
        return encodedArgs(['uint256'], [this.allowance]);
      }
      if (sel === selector(CH.TOKEN_ABI.decimals)) return encodedArgs(['uint8'], [6n]);
      if (sel === selector(CH.TOKEN_ABI.symbol)) return TUSD8_SYMBOL_MEMORY;
    }
    if (target === this.escrow) {
      if (sel === selector(CH.ESCROW_ABI.token)) return encodedArgs(['address'], [this.escrowToken]);
      if (sel === selector(CH.ESCROW_ABI.nextEscrowId)) return encodedArgs(['uint256'], [this.nextEscrow]);
      if (sel === selector(CH.ESCROW_ABI.nextSessionId)) return encodedArgs(['uint256'], [this.nextSession]);
      if (sel === selector(CH.ESCROW_ABI.releaseBlocker)) return bytes32Text('quarantined');
      if (sel === selector(CH.ESCROW_ABI.release)) {
        if (this.options.simulationMode === 'success') return '0x';
        if (this.options.simulationMode === 'transport') throw new Error('simulated transport failure');
        const err = new Error('execution reverted');
        err.revertData = this.options.simulationMode === 'wrong-selector'
          ? '0xdeadbeef'
          : WT.QUARANTINED_SELECTOR;
        throw err;
      }
    }
    throw new Error('unexpected memory eth_call');
  }

  async estimateGas(tx) {
    this.pending.push({ from: String(tx.from).toLowerCase(), to: String(tx.to).toLowerCase(), data: tx.data });
    return 100000n;
  }

  log(contract, topic0, id) {
    return { address: contract, topics: [topic0, indexedWord(id)] };
  }

  applyTx(tx) {
    if (!tx.data) return { status: '0x0', logs: [] };
    const sel = tx.data.slice(0, 10);
    if (sel === selector(CH.TOKEN_ABI.approve)) {
      const [, amount] = A.decodeCallArgs(CH.TOKEN_ABI.approve, tx.data);
      this.allowance = amount;
      return { status: '0x1', logs: [] };
    }
    if (sel === selector(CH.ESCROW_ABI.createSession)) {
      const id = this.nextSession++;
      return { status: '0x1', logs: [this.log(this.escrow, SESSION_TOPIC_MEMORY, id)] };
    }
    if (sel === selector(CH.ESCROW_ABI.createEscrow)) {
      const args = A.decodeCallArgs(CH.ESCROW_ABI.createEscrow, tx.data);
      const amount = args[2];
      const id = this.nextEscrow++;
      this.allowance -= amount;
      this.move(this.payer, this.escrow, amount);
      this.escrows.set(id, { amount, recipient: String(args[1]).toLowerCase() });
      const emitter = this.options.wrongEscrowEventAddress ? this.token : this.escrow;
      return { status: '0x1', logs: [this.log(emitter, ESCROW_TOPIC_MEMORY, id)] };
    }
    if (sel === selector(CH.ESCROW_ABI.release)) {
      const [id] = A.decodeCallArgs(CH.ESCROW_ABI.release, tx.data);
      const esc = this.escrows.get(id);
      if (!this.options.zeroLowPayout) this.move(this.escrow, esc.recipient, esc.amount);
      return { status: '0x1', logs: [] };
    }
    if (sel === selector(CH.ESCROW_ABI.revokeEscrow)) {
      const [id] = A.decodeCallArgs(CH.ESCROW_ABI.revokeEscrow, tx.data);
      const esc = this.escrows.get(id);
      if (!this.options.zeroCriticalRefund) this.move(this.escrow, this.payer, esc.amount);
      return { status: '0x1', logs: [] };
    }
    throw new Error('unexpected memory transaction');
  }

  async sendRaw(raw) {
    const hash = rawTxHash(raw);
    const pending = this.pending.shift();
    const tx = pending || { from: this.payer, to: this.escrow, data: null };
    const applied = this.applyTx(tx);
    const receipt = {
      transactionHash: hash,
      from: tx.from,
      to: tx.to,
      contractAddress: null,
      status: applied.status,
      blockNumber: '0x' + (++this.block).toString(16),
      gasUsed: '0x5208',
      logs: applied.logs
    };
    this.receipts.set(hash, receipt);
    this.sent.push({ hash, to: tx.to, status: applied.status });
    return hash;
  }

  async waitForReceipt(hash) {
    const receipt = this.receipts.get(hash);
    if (!receipt) throw new Error('memory receipt missing');
    return receipt;
  }
}

function memoryConfig(chain) {
  return {
    mode: 'memory',
    rpc: chain,
    rpcUrl: 'memory',
    payerKey: 1n,
    operatorKey: 2n,
    recipient: chain.recipient,
    token: chain.token,
    tokenSource: 'memory verification token',
    escrow: chain.escrow,
    expectedEscrowRuntime: '0x6000'
  };
}

test('WALK 02: in-memory walkthrough passes with exact evidence', async () => {
  const chain = new MemoryChain();
  const out = await WT.walkthrough(memoryConfig(chain));
  assert.equal(out.checks.lowReleaseRecipientIncrease, '1500000');
  assert.equal(out.checks.criticalRefundPayerIncrease, '2500000');
  assert.equal(out.critical.releaseSimulation.revertSelector, WT.QUARANTINED_SELECTOR);
  assert.equal(chain.sent.length, 7);
});

test('WALK 03: approval is refused when escrow code or runtime identity is wrong', async () => {
  for (const options of [
    { escrowCode: '0x' },
    { escrowCode: '0x6001' }
  ]) {
    const chain = new MemoryChain(options);
    await assert.rejects(WT.walkthrough(memoryConfig(chain)), /escrow (contract code is missing|runtime bytecode does not match)/);
    assert.equal(chain.sent.length, 0, 'approval or another transaction was sent');
  }
  const missingToken = new MemoryChain({ tokenCode: '0x' });
  await assert.rejects(WT.walkthrough(memoryConfig(missingToken)), /token contract code is missing/);
  assert.equal(missingToken.sent.length, 0, 'approval or another transaction was sent');
});

test('WALK 04: approval is refused when escrow token identity is wrong', async () => {
  const chain = new MemoryChain({ escrowToken: '0x' + '33'.repeat(20) });
  await assert.rejects(WT.walkthrough(memoryConfig(chain)), /escrow token\(\) does not match/);
  assert.equal(chain.sent.length, 0);
});

test('WALK 05: escrow events must be emitted by the intended escrow contract', async () => {
  const chain = new MemoryChain({ wrongEscrowEventAddress: true });
  await assert.rejects(WT.walkthrough(memoryConfig(chain)), /missing emitted EscrowCreated id from the intended contract/);
});

test('WALK 06: zero payout and zero refund cannot report a pass', async () => {
  const low = new MemoryChain({ zeroLowPayout: true });
  await assert.rejects(WT.walkthrough(memoryConfig(low)), /low release recipient payout was not positive/);
  const critical = new MemoryChain({ zeroCriticalRefund: true });
  await assert.rejects(WT.walkthrough(memoryConfig(critical)), /critical refund payer increase was not positive/);
});

test('WALK 07: simulation transport failure is not mislabeled as a contract revert', async () => {
  const chain = new MemoryChain({ simulationMode: 'transport' });
  await assert.rejects(
    WT.walkthrough(memoryConfig(chain)),
    /transport or RPC failure is not contract-revert evidence/
  );
});

test('WALK 08: unexpected or missing Quarantined revert data fails closed', async () => {
  const wrong = new MemoryChain({ simulationMode: 'wrong-selector' });
  await assert.rejects(WT.walkthrough(memoryConfig(wrong)), /reverted with unexpected data; expected Quarantined/);
  const success = new MemoryChain({ simulationMode: 'success' });
  await assert.rejects(WT.walkthrough(memoryConfig(success)), /simulation succeeded even though releaseBlocker returned quarantined/);
});
