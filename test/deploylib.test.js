'use strict';

/*
 * Tests for scripts/lib/eth.mjs: secp256k1 key derivation against the well
 * known anvil accounts, RLP reference vectors, and EIP-155 signing verified
 * mathematically through public key recovery.
 */

const test = require('node:test');
const assert = require('node:assert/strict');

let eth;
test.before(async () => {
  eth = await import('../scripts/lib/eth.mjs');
});

const K = require('../src/keccak.js');

test('SECP 01: well known development account derivations', async () => {
  assert.equal(eth.privateKeyToAddress(1n), '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf');
  assert.equal(eth.privateKeyToAddress(2n), '0x2b5ad5c4795c026514f8317c7a215e218dccd6cf');
});

test('SECP 02: key validity range', async () => {
  assert.equal(eth.isValidPrivateKey(0n), false);
  assert.equal(eth.isValidPrivateKey(1n), true);
  assert.equal(eth.isValidPrivateKey(eth.ORDER_N), false);
  assert.equal(eth.isValidPrivateKey(eth.ORDER_N - 1n), true);
});

test('RLP 01: reference vectors from the ethereum docs', async () => {
  const B = K.utf8Bytes;
  const hex = (u8) => K.bytesToHex(u8);
  assert.equal(hex(eth.rlpEncode(B('dog'))), '83646f67');
  assert.equal(hex(eth.rlpEncode([B('cat'), B('dog')])), 'c88363617483646f67');
  assert.equal(hex(eth.rlpEncode(new Uint8Array(0))), '80');
  assert.equal(hex(eth.rlpEncode([])), 'c0');
  assert.equal(hex(eth.rlpEncode(1024n)), '820400');
  assert.equal(hex(eth.rlpEncode(0n)), '80'); // empty string encoding for zero
});

// Recover the secp256k1 public key point from (r, s, recid, z).
function recoverPoint(r, s, recid, zBytes) {
  const { pointMul, pointAdd, powMod, mod, G, ORDER_N, FIELD_P } = eth;
  const x = r + BigInt(recid >> 1) * ORDER_N;
  const alpha = mod(x * x % FIELD_P * x + 7n, FIELD_P);
  let y = powMod(alpha, (FIELD_P + 1n) / 4n, FIELD_P);
  if (Number(y & 1n) !== (recid & 1)) y = FIELD_P - y;
  const R = { x, y };
  const z = mod(BigInt('0x' + K.bytesToHex(zBytes)), ORDER_N);
  const rinv = powMod(r, ORDER_N - 2n, ORDER_N);
  const u1 = mod(-z * rinv, ORDER_N);
  const u2 = mod(s * rinv, ORDER_N);
  return pointAdd(pointMul(u1, G), pointMul(u2, R));
}

function addressOfPoint(q) {
  const buf = new Uint8Array(64);
  let x = q.x, y = q.y;
  for (let i = 31; i >= 0; i--) { buf[i] = Number(x & 0xffn); x >>= 8n; }
  for (let i = 63; i >= 32; i--) { buf[i] = Number(y & 0xffn); y >>= 8n; }
  return '0x' + K.bytesToHex(K.keccak256(buf).slice(12));
}

test('SECP 03: signature recovers the signer address (mathematical verify)', async () => {
  const priv = 0x4bd8n ** 2n + 0x12345n; // arbitrary deterministic test key
  const digest = K.keccak256(K.utf8Bytes('pq-payguard-sign-test'));
  const { r, s, recid } = await eth.signDigest(priv, digest);
  const q = recoverPoint(r, s, recid, digest);
  assert.equal(addressOfPoint(q), eth.privateKeyToAddress(priv));
});

test('SECP 04: low-s normalisation is applied', async () => {
  for (let i = 1; i <= 8; i++) {
    const digest = K.keccak256(K.utf8Bytes('low-s-' + i));
    const { s } = await eth.signDigest(BigInt(i * 977 + 1), digest);
    assert.ok(s <= eth.ORDER_N / 2n, 's above n/2 on iter ' + i);
  }
});

test('TX 01: EIP-155 legacy signing structure and strict hex data normalization', async () => {
  const priv = 1n;
  const signed = await eth.signLegacyTransaction(priv, {
    nonce: 0n, gasPrice: 1_000_000_000n, gasLimit: 21000n,
    to: '0x000000000000000000000000000000000000dead',
    value: 1n, data: '0x', chainId: 44005n
  });
  assert.match(signed.raw, /^0xf8/);
  // v must be chainId * 2 + 35 or 36
  const v = 44005n * 2n + 35n;
  assert.ok(signed.v === v || signed.v === v + 1n, 'v ' + signed.v);

  assert.equal(typeof eth.normalizeHexData, 'function');
  assert.equal(eth.normalizeHexData('0x0A0b', 'test bytecode'), '0x0a0b');
  assert.equal(eth.normalizeHexData('0A0b', 'test bytecode'), '0x0a0b');
  for (const bad of ['0x0x0a', '0xabc', '0xzz', '', '0x', null, 5]) {
    assert.throws(() => eth.normalizeHexData(bad, 'test bytecode'), undefined, String(bad));
  }
});

test('TX 02: same input produces identical signature (RFC 6979)', async () => {
  const priv = 42n;
  const tx = {
    nonce: 3n, gasPrice: 2_000_000_000n, gasLimit: 100000n,
    to: '0x0000000000000000000000000000000000000bb2',
    value: 0n, data: '0xa9059cbb', chainId: 44005n
  };
  const a = await eth.signLegacyTransaction(priv, tx);
  const b = await eth.signLegacyTransaction(priv, tx);
  assert.equal(a.raw, b.raw);
  assert.equal(a.hash, b.hash);
});

test('DEPLOYSEC 01: deployment RPC labels name only the public default', async () => {
  const pub = 'https://rpc-test.qday.info';
  assert.equal(eth.deploymentRpcLabel(pub, pub), pub);
  assert.equal(eth.deploymentRpcLabel('https://user:pass@example.invalid/secret?api_key=x', pub), 'custom RPC');
  assert.equal(eth.deploymentRpcLabel(pub + '/user:pass@example.invalid', pub), 'custom RPC');
});

test('DEPLOYSEC 02: safe RPC errors never echo synthetic credential-bearing URLs', async () => {
  const secretRpc = 'https://deployuser:deploypass@example.invalid:8443/v2/secret-path?api_key=secret99#fragsecret';
  for (const makeFetch of [
    async () => { throw new Error('upstream detail at ' + secretRpc); },
    async () => ({ ok: false, status: 401, json: async () => ({}) }),
    async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        jsonrpc: '2.0', id: 1,
        error: { code: -32000, message: 'server echoed ' + secretRpc, data: secretRpc }
      })
    })
  ]) {
    const rpc = new eth.JsonRpc(secretRpc, { safeErrors: true, fetch: makeFetch });
    let err = null;
    try { await rpc.chainId(); } catch (e) { err = e; }
    assert.ok(err, 'expected rpc failure');
    assert.match(err.message, /^RPC (request failed|HTTP 401|call failed \(JSON-RPC code -32000\))$/);
    for (const leak of [secretRpc, 'deployuser', 'deploypass', 'secret-path', 'secret99', 'fragsecret']) {
      assert.ok(!err.message.includes(leak), 'leaked ' + leak);
      assert.ok(!String(err.stack).includes(leak), 'stack leaked ' + leak);
    }
  }
});

test('DEPLOYSEC 03: creation gas estimation failure is fatal, never a fallback limit', async () => {
  const calls = [];
  const rpc = {
    nonce: async () => 0n,
    gasPrice: async () => 1n,
    estimateGas: async () => {
      calls.push('estimate');
      throw new Error('node detail with https://user:pass@example.invalid/secret');
    },
    sendRaw: async () => {
      calls.push('sendRaw');
      return '0x' + '00'.repeat(32);
    }
  };
  await assert.rejects(
    eth.deployContract(rpc, 1n, 44005n, '0x6000', [], []),
    /^Error: deployment gas estimation failed$/
  );
  assert.deepEqual(calls, ['estimate'], 'the transaction must never reach broadcast');
});

test('DEPLOYSEC 04: ambiguous broadcast failure preserves the signed transaction id', async () => {
  const rpc = {
    nonce: async () => 0n,
    gasPrice: async () => 1n,
    estimateGas: async () => 100000n,
    sendRaw: async () => { throw new Error('RPC request failed'); }
  };
  let err = null;
  try { await eth.deployContract(rpc, 1n, 44005n, '0x6000', [], []); } catch (e) { err = e; }
  assert.ok(err);
  assert.match(err.message, /deployment broadcast failed; signed transaction id 0x[0-9a-f]{64}/);
  assert.match(err.txHash, /^0x[0-9a-f]{64}$/);
});
