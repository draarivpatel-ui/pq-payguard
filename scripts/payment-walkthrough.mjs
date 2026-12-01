#!/usr/bin/env node
/*
 * Runnable PQ PayGuard payment walkthrough.
 *
 * Local verification, the mode covered by the repo test suite:
 *   node scripts/payment-walkthrough.mjs --local-anvil --json
 *
 * Live Aevum use after deployment, with a dedicated testnet-only wallet:
 *   QDAY_PRIVATE_KEY=... QDAY_ESCROW=0x... QDAY_RECIPIENT=0x... node scripts/payment-walkthrough.mjs --live
 *
 * The live mode is intentionally not run by tests. It uses the official tUSD8
 * address unless QDAY_TUSD8 overrides it, and every amount is small and capped.
 */
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import CH from '../src/chain.js';
import A from '../src/abi.js';
import C from '../src/commit.js';
import { JsonRpc, privateKeyToAddress, isValidPrivateKey, deployContract, sendCall, signLegacyTransaction, normalizeHexData, K } from './lib/eth.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const ZERO = '0x0000000000000000000000000000000000000000';

function fail(msg) { throw new Error(msg); }
function argHas(name) { return process.argv.includes(name); }
function argValue(name) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : null;
}
function eventTopic(signature) {
  return '0x' + K.bytesToHex(K.keccak256(K.utf8Bytes(signature)));
}

const SESSION_UPDATED_TOPIC = eventTopic('SessionUpdated(uint256,address,address,address,uint256,uint256,uint64,bool)').toLowerCase();
const ESCROW_CREATED_TOPIC = eventTopic('EscrowCreated(uint256,uint256,address,address,uint256,uint8,uint8,uint64,uint64,bytes32,bytes32)').toLowerCase();

function emittedId(receipt, topic, label) {
  const log = (receipt.logs || []).find((x) =>
    Array.isArray(x.topics) && String(x.topics[0]).toLowerCase() === topic);
  if (!log || !log.topics[1]) fail('missing emitted ' + label + ' id in the transaction receipt');
  return BigInt(log.topics[1]);
}

function receiptEvidence(receipt) {
  return {
    status: receipt.status,
    blockNumber: Number(BigInt(receipt.blockNumber)),
    gasUsed: BigInt(receipt.gasUsed).toString(),
    logCount: Array.isArray(receipt.logs) ? receipt.logs.length : 0
  };
}

function bytes32String(hex) {
  const word = A.decodeArgs(['bytes32'], hex)[0];
  return Buffer.from(word.slice(2), 'hex').toString('utf8').replace(/\0+$/, '');
}

function compileArtifacts() {
  const build = spawnSync('forge', ['build'], { cwd: ROOT, encoding: 'utf8' });
  if (build.status !== 0) fail('forge build failed: ' + String(build.stderr || '').slice(-500));
  const read = (name) => JSON.parse(readFileSync(join(ROOT, 'out', name + '.sol', name + '.json'), 'utf8'));
  return { escrow: read('PQPayGuardEscrow'), token: read('MockTUSD8') };
}

async function startAnvil() {
  const port = 18545 + (process.pid % 1000);
  const proc = spawn('anvil', ['--port', String(port), '--chain-id', '44005', '--accounts', '8', '--balance', '10000'], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let buf = '';
  const keys = new Map();
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('anvil startup timeout')), 15000);
    proc.stdout.on('data', (d) => {
      buf += String(d);
      for (const m of buf.matchAll(/\((\d+)\)\s+0x([0-9a-f]{64})/g)) keys.set(Number(m[1]), '0x' + m[2]);
      if (/Listening on/.test(buf)) { clearTimeout(timer); resolve(); }
    });
    proc.stderr.on('data', (d) => { buf += String(d); });
    proc.on('exit', (c) => reject(new Error('anvil exited ' + c)));
  });
  return { proc, keys, rpcUrl: 'http://127.0.0.1:' + port };
}

async function rawBalance(rpc, token, who) {
  return A.decodeArgs(['uint256'], await rpc.ethCall(token, A.encodeCall(CH.TOKEN_ABI.balanceOf, [who])))[0];
}
async function rawAllowance(rpc, token, owner, spender) {
  return A.decodeArgs(['uint256'], await rpc.ethCall(token, A.encodeCall(CH.TOKEN_ABI.allowance, [owner, spender])))[0];
}

async function sendFixedMined(rpc, privKey, chainId, to, signature, args, gasLimit) {
  const sender = privateKeyToAddress(privKey);
  const data = A.encodeCall(signature, args || []);
  const [nonce, gasPrice] = await Promise.all([rpc.nonce(sender), rpc.gasPrice()]);
  const signed = await signLegacyTransaction(privKey, { nonce, gasPrice, gasLimit: BigInt(gasLimit), to, value: 0n, data, chainId });
  let txHash;
  try {
    txHash = await rpc.sendRaw(signed.raw);
  } catch (err) {
    const e = new Error('broadcast failed; signed transaction id ' + signed.hash);
    e.txHash = signed.hash;
    e.cause = err;
    throw e;
  }
  const receipt = await rpc.waitForReceipt(txHash);
  return { txHash, receipt };
}

async function commitmentFor(escrow, sessionId, payer, recipient, amount, score, attestationHash, deadline) {
  return C.computeCommitment({
    chainId: 44005, contractAddress: escrow, sessionId: Number(sessionId), payer,
    recipient, amountRaw: amount, riskScore: score, attestationHash, deadline
  });
}

async function walkthrough(cfg) {
  const rpc = new JsonRpc(cfg.rpcUrl, { safeErrors: true });
  const payer = privateKeyToAddress(cfg.payerKey);
  const recipient = cfg.recipient;
  const token = cfg.token.toLowerCase();
  const escrow = cfg.escrow.toLowerCase();
  const chainId = BigInt(await rpc.chainId());
  if (Number(chainId) !== 44005) fail('chain id mismatch: expected 44005, got ' + chainId);

  const payerToken0 = await rawBalance(rpc, token, payer);
  const allowance0 = await rawAllowance(rpc, token, payer, escrow);
  const lowAmount = 1_500_000n;
  const criticalAmount = 2_500_000n;
  const approveAmount = lowAmount + criticalAmount;
  if (payerToken0 < lowAmount + criticalAmount) fail('insufficient test token balance for the bounded walkthrough');

  const approval = await sendCall(rpc, cfg.payerKey, chainId, token, CH.TOKEN_ABI.approve, [escrow, approveAmount]);
  const allowanceAfterApprove = await rawAllowance(rpc, token, payer, escrow);
  if (allowanceAfterApprove < lowAmount + criticalAmount) fail('approval did not cover the walkthrough amount');

  const now = Math.floor(Date.now() / 1000);
  const operator = cfg.operatorKey ? privateKeyToAddress(cfg.operatorKey) : ZERO;
  const sessionTx = await sendCall(rpc, cfg.payerKey, chainId, escrow, CH.ESCROW_ABI.createSession, [
    operator, ZERO, 5_000_000n, 10_000_000n, BigInt(now + 7200), 0n, 0n
  ]);
  const sessionId = emittedId(sessionTx.receipt, SESSION_UPDATED_TOPIC, 'SessionUpdated');
  const deadline = now + 3600;

  async function fund(recip, amount, score) {
    const att = await C.buildAttestation({
      payer, recipient: recip, amountRaw: amount, score, tier: score >= 85 ? 'critical' : 'low',
      scheme: score >= 85 ? 'rsa-2048' : 'ml-dsa-65', factors: [], sessionId: String(sessionId), nonce: '0', issuedAt: now
    });
    const commitment = await commitmentFor(escrow, sessionId, payer, recip, amount, score, att.attestationHash, deadline);
    const tx = await sendCall(rpc, cfg.operatorKey || cfg.payerKey, chainId, escrow, CH.ESCROW_ABI.createEscrow, [
      sessionId, recip, amount, BigInt(score), att.attestationHash, commitment, BigInt(deadline)
    ]);
    return { tx, escrowId: emittedId(tx.receipt, ESCROW_CREATED_TOPIC, 'EscrowCreated'), attestationHash: att.attestationHash, commitment };
  }

  const recipient0 = await rawBalance(rpc, token, recipient);
  const payerBeforeLowFunding = await rawBalance(rpc, token, payer);
  const escrowBeforeLowFunding = await rawBalance(rpc, token, escrow);
  const low = await fund(recipient, lowAmount, 10);
  const payerAfterLowFunding = await rawBalance(rpc, token, payer);
  const escrowAfterLowFunding = await rawBalance(rpc, token, escrow);
  const recipientBeforeLowRelease = await rawBalance(rpc, token, recipient);
  const lowRelease = await sendCall(rpc, cfg.payerKey, chainId, escrow, CH.ESCROW_ABI.release, [low.escrowId]);
  const recipientAfterLow = await rawBalance(rpc, token, recipient);

  const payerBeforeCriticalFunding = await rawBalance(rpc, token, payer);
  const escrowBeforeCriticalFunding = await rawBalance(rpc, token, escrow);
  const critical = await fund(recipient, criticalAmount, 95);
  const payerAfterCriticalFunding = await rawBalance(rpc, token, payer);
  const escrowAfterCriticalFunding = await rawBalance(rpc, token, escrow);
  const blockerHex = await rpc.ethCall(escrow, A.encodeCall(CH.ESCROW_ABI.releaseBlocker, [critical.escrowId]));
  const releaseBlocker = bytes32String(blockerHex);
  if (releaseBlocker !== 'quarantined') {
    fail('critical releaseBlocker was ' + releaseBlocker + ', expected quarantined');
  }
  let simulation;
  try {
    await rpc.ethCall(escrow, A.encodeCall(CH.ESCROW_ABI.release, [critical.escrowId]));
    simulation = {
      attempted: true, reverted: false, txHash: null, releaseBlocker,
      note: 'read-only simulation unexpectedly did not revert even though releaseBlocker returned quarantined'
    };
  } catch {
    simulation = {
      attempted: true, reverted: true, txHash: null, releaseBlocker,
      note: 'read-only eth_call simulation reverted after releaseBlocker returned quarantined; no transaction hash exists for this simulation'
    };
  }
  const criticalReleaseMined = await sendFixedMined(rpc, cfg.payerKey, chainId, escrow, CH.ESCROW_ABI.release, [critical.escrowId], 180000n);
  const minedReverted = criticalReleaseMined.receipt.status === '0x0';
  if (!minedReverted) fail('critical release mined successfully; expected a mined revert');

  const payerBeforeRefund = await rawBalance(rpc, token, payer);
  const refund = await sendCall(rpc, cfg.payerKey, chainId, escrow, CH.ESCROW_ABI.revokeEscrow, [critical.escrowId]);
  const payerAfterRefund = await rawBalance(rpc, token, payer);
  const allowanceEnd = await rawAllowance(rpc, token, payer, escrow);
  if (allowanceEnd !== 0n) fail('limited walkthrough allowance was not fully consumed by the two fundings');

  return {
    mode: cfg.mode,
    chainId: Number(chainId),
    token,
    tokenSource: cfg.tokenSource,
    escrow,
    payer,
    recipient,
    checks: {
      payerTokenBefore: payerToken0.toString(),
      allowanceBefore: allowance0.toString(),
      allowanceAfterApprove: allowanceAfterApprove.toString(),
      allowanceEnd: allowanceEnd.toString(),
      lowFundingPayerDecrease: (payerBeforeLowFunding - payerAfterLowFunding).toString(),
      lowFundingEscrowIncrease: (escrowAfterLowFunding - escrowBeforeLowFunding).toString(),
      lowReleaseRecipientIncrease: (recipientAfterLow - recipientBeforeLowRelease).toString(),
      lowRecipientDelta: (recipientAfterLow - recipient0).toString(),
      criticalFundingPayerDecrease: (payerBeforeCriticalFunding - payerAfterCriticalFunding).toString(),
      criticalFundingEscrowIncrease: (escrowAfterCriticalFunding - escrowBeforeCriticalFunding).toString(),
      criticalRefundPayerIncrease: (payerAfterRefund - payerBeforeRefund).toString(),
      criticalRefundDelta: (payerAfterRefund - payerBeforeRefund).toString()
    },
    session: { sessionId: sessionId.toString(), txHash: sessionTx.txHash, receipt: receiptEvidence(sessionTx.receipt) },
    approval: { amount: approveAmount.toString(), txHash: approval.txHash, receipt: receiptEvidence(approval.receipt) },
    low: {
      escrowId: low.escrowId.toString(), fundingTxHash: low.tx.txHash, releaseTxHash: lowRelease.txHash,
      fundingReceipt: receiptEvidence(low.tx.receipt), releaseReceipt: receiptEvidence(lowRelease.receipt)
    },
    critical: {
      escrowId: critical.escrowId.toString(), fundingTxHash: critical.tx.txHash,
      fundingReceipt: receiptEvidence(critical.tx.receipt),
      quarantinedEvidence: {
        releaseBlocker,
        source: 'releaseBlocker view immediately before the release attempts'
      },
      releaseSimulation: simulation,
      releaseMined: {
        txHash: criticalReleaseMined.txHash, status: criticalReleaseMined.receipt.status,
        reverted: minedReverted, receipt: receiptEvidence(criticalReleaseMined.receipt)
      },
      payerRefundTxHash: refund.txHash,
      payerRefundReceipt: receiptEvidence(refund.receipt)
    }
  };
}

async function localConfig() {
  const anvil = await startAnvil();
  const arts = compileArtifacts();
  const rpcUrl = anvil.rpcUrl;
  const boot = new JsonRpc(rpcUrl, { safeErrors: true });
  const payerKey = BigInt(anvil.keys.get(0));
  const operatorKey = BigInt(anvil.keys.get(1));
  const recipient = privateKeyToAddress(BigInt(anvil.keys.get(3)));
  const tokenBytecode = normalizeHexData(arts.token.bytecode.object, 'MockTUSD8 creation bytecode');
  const escrowBytecode = normalizeHexData(arts.escrow.bytecode.object, 'PQPayGuardEscrow creation bytecode');
  const tokenDep = await deployContract(boot, payerKey, 44005n, tokenBytecode, [], []);
  const escrowDep = await deployContract(boot, payerKey, 44005n, escrowBytecode, ['address'], [tokenDep.address]);
  await sendCall(boot, payerKey, 44005n, tokenDep.address, 'mint(address,uint256)', [privateKeyToAddress(payerKey), 50_000_000n]);
  return {
    cleanup: () => { try { anvil.proc.kill('SIGKILL'); } catch {} },
    cfg: {
      mode: 'local-anvil', rpcUrl, payerKey, operatorKey, recipient,
      token: tokenDep.address, tokenSource: 'MockTUSD8 local verification token', escrow: escrowDep.address
    }
  };
}

function liveConfig() {
  const raw = process.env.QDAY_PRIVATE_KEY || '';
  const hex = raw.trim().replace(/^0x/, '');
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) fail('QDAY_PRIVATE_KEY is required for --live and must be 64 hex chars');
  const payerKey = BigInt('0x' + hex);
  if (!isValidPrivateKey(payerKey)) fail('QDAY_PRIVATE_KEY is outside the secp256k1 range');
  const escrow = process.env.QDAY_ESCROW || '';
  if (!CH.isValidAddress(escrow)) fail('QDAY_ESCROW must be the deployed escrow address for --live');
  const recipient = String(process.env.QDAY_RECIPIENT || '').toLowerCase();
  if (!CH.isValidAddress(recipient)) {
    fail('QDAY_RECIPIENT is required for --live and must be a dedicated testnet recipient address');
  }
  const operatorRaw = process.env.QDAY_OPERATOR_PRIVATE_KEY;
  let operatorKey = null;
  if (operatorRaw) {
    const oh = operatorRaw.trim().replace(/^0x/, '');
    if (!/^[0-9a-fA-F]{64}$/.test(oh)) fail('QDAY_OPERATOR_PRIVATE_KEY must be 64 hex chars when set');
    operatorKey = BigInt('0x' + oh);
    if (!isValidPrivateKey(operatorKey)) fail('QDAY_OPERATOR_PRIVATE_KEY is outside the secp256k1 range');
  }
  return {
    cleanup: () => {},
    cfg: {
      mode: 'live-aevum', rpcUrl: process.env.QDAY_RPC_URL || CH.NETWORK.rpcUrl,
      payerKey, operatorKey, recipient,
      token: (process.env.QDAY_TUSD8 || CH.TUSD8.address).toLowerCase(),
      tokenSource: process.env.QDAY_TUSD8 ? 'QDAY_TUSD8 override' : 'official tUSD8',
      escrow
    }
  };
}

async function main() {
  const local = argHas('--local-anvil');
  const live = argHas('--live');
  if (local === live) fail('usage: node scripts/payment-walkthrough.mjs --local-anvil [--json] | --live [--json]');
  const chosen = local ? await localConfig() : liveConfig();
  try {
    const result = await walkthrough(chosen.cfg);
    if (argHas('--json')) console.log(JSON.stringify(result, null, 2));
    else {
      console.log('payment walkthrough passed in ' + result.mode);
      console.log('session ' + result.session.sessionId + ' tx ' + result.session.txHash);
      console.log('low escrow ' + result.low.escrowId + ' release tx ' + result.low.releaseTxHash);
      console.log('critical escrow ' + result.critical.escrowId + ' mined revert tx ' + result.critical.releaseMined.txHash);
      console.log('critical releaseBlocker: ' + result.critical.quarantinedEvidence.releaseBlocker);
      console.log('critical read-only simulation: reverted=' + result.critical.releaseSimulation.reverted + ', txHash=null');
      console.log('payer refund tx ' + result.critical.payerRefundTxHash);
    }
  } finally {
    chosen.cleanup();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => { console.error(e.message || e); process.exit(1); });
}
