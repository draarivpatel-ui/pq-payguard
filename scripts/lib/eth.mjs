/*
 * Zero dependency Ethereum toolkit shared by the deploy script and the anvil
 * backed parity tests: secp256k1 key handling and RFC 6979 signing, RLP
 * encoding, legacy EIP-155 transaction signing, a minimal JSON-RPC client and
 * contract deploy/call helpers. Built on the repo's own keccak and ABI codecs
 * so the whole pipeline is auditable in one place.
 */

import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const K = require('../../src/keccak.js');
const A = require('../../src/abi.js');

// ---------------------------------------------------------------------------
// secp256k1
// ---------------------------------------------------------------------------

const FIELD_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const ORDER_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const G = { x: GX, y: GY };

function mod(a, m) {
  const r = a % m;
  return r < 0n ? r + m : r;
}

function powMod(b, e, m) {
  let r = 1n;
  let x = mod(b, m);
  let k = e;
  while (k > 0n) {
    if (k & 1n) r = (r * x) % m;
    x = (x * x) % m;
    k >>= 1n;
  }
  return r;
}

function pointAdd(p, q) {
  if (p === null) return q;
  if (q === null) return p;
  if (p.x === q.x && mod(p.y + q.y, FIELD_P) === 0n) return null;
  let l;
  if (p.x === q.x && p.y === q.y) {
    if (p.y === 0n) return null;
    l = mod(3n * p.x * p.x * powMod(2n * p.y, FIELD_P - 2n, FIELD_P), FIELD_P);
  } else {
    l = mod((q.y - p.y) * powMod(q.x - p.x, FIELD_P - 2n, FIELD_P), FIELD_P);
  }
  const x = mod(l * l - p.x - q.x, FIELD_P);
  const y = mod(l * (p.x - x) - p.y, FIELD_P);
  return { x, y };
}

function pointMul(scalar, point) {
  let p = point || G;
  let n = mod(scalar, ORDER_N);
  let r = null;
  while (n > 0n) {
    if (n & 1n) r = pointAdd(r, p);
    p = pointAdd(p, p);
    n >>= 1n;
  }
  return r;
}

export function privateKeyToAddress(privKeyBigInt) {
  const pub = pointMul(privKeyBigInt);
  const pubBytes = new Uint8Array(64);
  writeUint256(pubBytes, 0, pub.x);
  writeUint256(pubBytes, 32, pub.y);
  return '0x' + K.bytesToHex(K.keccak256(pubBytes).slice(12));
}

export function isValidPrivateKey(k) {
  return k > 0n && k < ORDER_N;
}

async function hmacSha256(keyBytes, dataBytes) {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', key, dataBytes));
}

function intTo32(v) {
  const out = new Uint8Array(32);
  writeUint256(out, 0, v);
  return out;
}

function writeUint256(buf, offset, value) {
  let v = BigInt(value);
  for (let i = 31; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

// RFC 6979 deterministic nonce generation, HMAC-SHA256 form.
async function deterministicK(privKey, msgHashBytes) {
  const x = intTo32(privKey);
  const z = intTo32(mod(BigInt('0x' + K.bytesToHex(msgHashBytes)), ORDER_N));
  let v = new Uint8Array(32).fill(1);
  let k = new Uint8Array(32).fill(0);
  k = await hmacSha256(k, K.concatBytes(v, new Uint8Array([0]), x, z));
  v = await hmacSha256(k, v);
  k = await hmacSha256(k, K.concatBytes(v, new Uint8Array([1]), x, z));
  v = await hmacSha256(k, v);
  for (;;) {
    v = await hmacSha256(k, v);
    const candidate = BigInt('0x' + K.bytesToHex(v));
    if (candidate >= 1n && candidate < ORDER_N) return candidate;
    k = await hmacSha256(k, K.concatBytes(v, new Uint8Array([0])));
    v = await hmacSha256(k, v);
  }
}

/*
 * Sign a 32 byte digest with a private key. Returns { r, s, recid } with the
 * low-s normalisation applied (EIP-2) and the recovery id adjusted to match.
 */
export async function signDigest(privKey, msgHashBytes) {
  const z = mod(BigInt('0x' + K.bytesToHex(msgHashBytes)), ORDER_N);
  const k = await deterministicK(privKey, msgHashBytes);
  const kg = pointMul(k);
  const r = mod(kg.x, ORDER_N);
  let s = mod(powMod(k, ORDER_N - 2n, ORDER_N) * (z + r * privKey), ORDER_N);
  let recid = Number(kg.y & 1n) | (kg.x >= ORDER_N ? 2 : 0);
  if (s > ORDER_N / 2n) {
    s = ORDER_N - s;
    recid ^= 1;
  }
  return { r, s, recid };
}

// ---------------------------------------------------------------------------
// RLP
// ---------------------------------------------------------------------------

export function rlpEncode(item) {
  if (Array.isArray(item)) {
    const payload = K.concatBytes(...item.map(rlpEncode));
    return K.concatBytes(rlpLength(payload.length, 0xc0), payload);
  }
  const bytes = typeof item === 'bigint' || typeof item === 'number'
    ? bigintToBytes(BigInt(item))
    : item;
  if (bytes.length === 1 && bytes[0] < 0x80) return bytes;
  return K.concatBytes(rlpLength(bytes.length, 0x80), bytes);
}

function rlpLength(len, offset) {
  if (len < 56) return new Uint8Array([offset + len]);
  const lenBytes = bigintToBytes(BigInt(len));
  return K.concatBytes(new Uint8Array([offset + 55 + lenBytes.length]), lenBytes);
}

function bigintToBytes(v) {
  if (v === 0n) return new Uint8Array(0);
  let h = v.toString(16);
  if (h.length % 2) h = '0' + h;
  return K.hexToBytes(h);
}

function hexField(hex) {
  let h = String(hex);
  if (h.startsWith('0x')) h = h.slice(2);
  if (h === '') return new Uint8Array(0);
  if (h.length % 2) h = '0' + h;
  return K.hexToBytes(h);
}

// ---------------------------------------------------------------------------
// Legacy EIP-155 transaction signing
// ---------------------------------------------------------------------------

/*
 * tx: { nonce, gasPrice, gasLimit, to (address or null for deploy),
 *       value, data ('0x' hex), chainId }
 * returns the raw signed transaction as '0x' hex.
 */
export async function signLegacyTransaction(privKey, tx) {
  const chainId = BigInt(tx.chainId);
  const base = [
    BigInt(tx.nonce),
    BigInt(tx.gasPrice),
    BigInt(tx.gasLimit),
    tx.to ? hexField(tx.to) : new Uint8Array(0),
    BigInt(tx.value || 0),
    hexField(tx.data || '0x')
  ];
  const signingPayload = rlpEncode([...base, chainId, 0n, 0n]);
  const digest = K.keccak256(signingPayload);
  const { r, s, recid } = await signDigest(privKey, digest);
  const v = chainId * 2n + 35n + BigInt(recid);
  const signed = rlpEncode([...base, v, r, s]);
  return { raw: '0x' + K.bytesToHex(signed), hash: '0x' + K.bytesToHex(K.keccak256(signed)), v, r, s };
}

// ---------------------------------------------------------------------------
// Minimal JSON-RPC client (POST, error unwrapped)
// ---------------------------------------------------------------------------

function rpcEvidenceError(message) {
  const e = new Error(message);
  e.name = 'RpcEvidenceError';
  return e;
}

function validHexQuantityString(value) {
  return typeof value === 'string' && /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(value);
}

function quantityResult(value, label) {
  if (!validHexQuantityString(value)) {
    throw rpcEvidenceError((label || 'RPC method') + ' returned a malformed quantity');
  }
  return BigInt(value);
}

function validHexDataString(value, allowEmpty) {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]*$/.test(value)) return null;
  if ((value.length - 2) % 2 !== 0) return null;
  if (!allowEmpty && value.length === 2) return null;
  return value.toLowerCase();
}

function hexDataResult(value, label, allowEmpty) {
  const normalized = validHexDataString(value, allowEmpty !== false);
  if (normalized === null) {
    throw rpcEvidenceError((label || 'RPC method') + ' returned malformed hex data');
  }
  return normalized;
}

function hash32Result(value, label) {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(value)) {
    throw rpcEvidenceError((label || 'RPC method') + ' returned a malformed 32 byte hash');
  }
  return value.toLowerCase();
}

function validAddressString(value) {
  return typeof value === 'string' && /^0x[0-9a-fA-F]{40}$/.test(value);
}

function quantityValidator(label) {
  return (value) => quantityResult(value, label);
}

function hexDataValidator(label) {
  return (value) => hexDataResult(value, label, true);
}

function hexRevertData(value, depth) {
  if (depth > 2) return null;
  const direct = validHexDataString(value, true);
  if (direct !== null && direct.length <= 8194) return direct;
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of ['data', 'result']) {
      const nested = hexRevertData(value[key], depth + 1);
      if (nested !== null) return nested;
    }
  }
  return null;
}

function receiptShapeResult(value) {
  if (value === null) return null;
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw rpcEvidenceError('eth_getTransactionReceipt returned a malformed receipt');
  }
  return value;
}

export class JsonRpc {
  constructor(url, opts) {
    this.url = url;
    this.fetchFn = (opts && opts.fetch) || fetch;
    this.safeErrors = !!(opts && opts.safeErrors);
    this.id = 0;
  }

  async call(method, params, validateResult) {
    try {
      const res = await this.fetchFn(this.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++this.id, method, params: params || [] })
      });
      if (!res.ok) throw new Error('RPC HTTP ' + res.status);
      const data = await res.json();
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw rpcEvidenceError('malformed RPC response');
      }
      if (data.error !== undefined && data.error !== null) {
        if (this.safeErrors) {
          const numericCode = data.error && typeof data.error === 'object' && Number.isInteger(data.error.code)
            ? data.error.code
            : null;
          const e = new Error(
            numericCode !== null
              ? 'RPC call failed (JSON-RPC code ' + numericCode + ')'
              : 'RPC call failed'
          );
          if (numericCode !== null) e.code = numericCode;
          const revertData = data.error && typeof data.error === 'object'
            ? hexRevertData(data.error.data, 0)
            : null;
          if (revertData !== null) {
            Object.defineProperty(e, 'revertData', { value: revertData, enumerable: false });
          }
          throw e;
        }
        const e = new Error(data.error && data.error.message ? data.error.message : 'RPC error');
        if (data.error && typeof data.error === 'object') {
          e.code = data.error.code;
          e.data = data.error.data;
        }
        throw e;
      }
      if (!Object.prototype.hasOwnProperty.call(data, 'result')) {
        throw rpcEvidenceError('malformed RPC response');
      }
      return validateResult ? validateResult(data.result) : data.result;
    } catch (err) {
      if (!this.safeErrors) throw err;
      if (err && err.name === 'RpcEvidenceError') throw err;
      if (err && typeof err.message === 'string' &&
          (/^RPC HTTP [0-9]+$/.test(err.message) || /^RPC call failed/.test(err.message))) {
        throw err;
      }
      throw new Error('RPC request failed');
    }
  }

  chainId() { return this.call('eth_chainId', [], quantityValidator('eth_chainId')).then((v) => Number(v)); }
  blockNumber() { return this.call('eth_blockNumber', [], quantityValidator('eth_blockNumber')).then((v) => Number(v)); }
  gasPrice() { return this.call('eth_gasPrice', [], quantityValidator('eth_gasPrice')); }
  nonce(address) {
    return this.call('eth_getTransactionCount', [address, 'pending'], quantityValidator('eth_getTransactionCount'));
  }
  balance(address) { return this.call('eth_getBalance', [address, 'latest'], quantityValidator('eth_getBalance')); }
  ethCall(to, data) { return this.call('eth_call', [{ to, data }, 'latest'], hexDataValidator('eth_call')); }
  getCode(address) { return this.call('eth_getCode', [address, 'latest'], hexDataValidator('eth_getCode')); }
  estimateGas(tx) { return this.call('eth_estimateGas', [tx], quantityValidator('eth_estimateGas')); }
  sendRaw(rawTx) {
    return this.call('eth_sendRawTransaction', [rawTx], (value) => hash32Result(value, 'eth_sendRawTransaction'));
  }
  receipt(hash) { return this.call('eth_getTransactionReceipt', [hash], receiptShapeResult); }

  async waitForReceipt(hash, timeoutMs, pollMs) {
    const deadline = Date.now() + (timeoutMs || 120000);
    while (Date.now() < deadline) {
      const r = await this.receipt(hash);
      if (r) return r;
      await new Promise((res) => setTimeout(res, pollMs || 1500));
    }
    throw new Error('receipt timeout for ' + hash);
  }
}

// ---------------------------------------------------------------------------
// Deploy + call helpers
// ---------------------------------------------------------------------------

/*
 * Normalize exactly one optional 0x prefix and validate that the remaining
 * creation bytecode or transaction data is nonempty whole-byte hex. This
 * deliberately has no odd-nibble padding or malformed-character coercion.
 */
export function normalizeHexData(hex, label) {
  const name = label || 'hex data';
  if (typeof hex !== 'string') throw new TypeError(name + ' must be a hex string');
  let body = hex.trim();
  if (body.startsWith('0x') || body.startsWith('0X')) body = body.slice(2);
  if (body.length === 0 || body.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(body)) {
    throw new TypeError(name + ' must be nonempty even-length hex with at most one 0x prefix');
  }
  return '0x' + body.toLowerCase();
}

/*
 * Deployment endpoints are secret-bearing configuration, not evidence. The
 * public default may be named exactly; every override gets one fixed label.
 */
export function deploymentRpcLabel(url, defaultUrl) {
  return String(url) === String(defaultUrl) ? String(defaultUrl) : 'custom RPC';
}

export function intrinsicGasFloor(dataHex, creation) {
  const data = validHexDataString(dataHex, true);
  if (data === null) throw new TypeError('transaction data must be even-length hex');
  let floor = creation ? 53000n : 21000n;
  for (let i = 2; i < data.length; i += 2) {
    floor += data.slice(i, i + 2) === '00' ? 4n : 16n;
  }
  return floor;
}

export function assertUsableGasEstimate(estimate, label, minimum) {
  const floor = minimum === undefined ? 21000n : BigInt(minimum);
  if (typeof estimate !== 'bigint' || estimate < floor) {
    const e = new Error((label || 'transaction') + ' gas estimate is invalid or unusable');
    e.name = 'GasEstimateError';
    throw e;
  }
  return estimate;
}

export function contractAddressFor(deployer, nonce) {
  if (!validAddressString(deployer)) throw new TypeError('deployer must be a 20 byte hex address');
  const n = BigInt(nonce);
  if (n < 0n) throw new TypeError('contract creation nonce must be nonnegative');
  const encoded = rlpEncode([hexField(deployer.toLowerCase()), n]);
  return '0x' + K.bytesToHex(K.keccak256(encoded).slice(12));
}

export function validateTransactionReceiptEvidence(receipt, expected, label) {
  const prefix = (label || 'transaction') + ' receipt';
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    throw rpcEvidenceError(prefix + ' is malformed');
  }
  const txHash = hash32Result(receipt.transactionHash, prefix);
  if (expected && expected.txHash && txHash !== String(expected.txHash).toLowerCase()) {
    throw rpcEvidenceError(prefix + ' transaction hash mismatch');
  }
  if (!validAddressString(receipt.from)) throw rpcEvidenceError(prefix + ' sender is malformed');
  if (expected && expected.from && receipt.from.toLowerCase() !== String(expected.from).toLowerCase()) {
    throw rpcEvidenceError(prefix + ' sender mismatch');
  }
  if (expected && expected.to === null) {
    if (receipt.to !== null) throw rpcEvidenceError(prefix + ' recipient mismatch');
  } else if (expected && typeof expected.to === 'string') {
    if (!validAddressString(receipt.to)) throw rpcEvidenceError(prefix + ' recipient is malformed');
    if (receipt.to.toLowerCase() !== expected.to.toLowerCase()) {
      throw rpcEvidenceError(prefix + ' recipient mismatch');
    }
  }
  if (expected && Object.prototype.hasOwnProperty.call(expected, 'contractAddress')) {
    if (expected.contractAddress === null) {
      if (receipt.contractAddress !== null) throw rpcEvidenceError(prefix + ' contract creation flag mismatch');
    } else {
      if (!validAddressString(receipt.contractAddress)) {
        throw rpcEvidenceError(prefix + ' contract address is malformed');
      }
      if (receipt.contractAddress.toLowerCase() !== String(expected.contractAddress).toLowerCase()) {
        throw rpcEvidenceError(prefix + ' contract address mismatch');
      }
    }
  }
  if (!validHexQuantityString(receipt.status)) throw rpcEvidenceError(prefix + ' status is malformed');
  const status = BigInt(receipt.status);
  if (status !== 0n && status !== 1n) throw rpcEvidenceError(prefix + ' status is malformed');
  if (!validHexQuantityString(receipt.blockNumber)) throw rpcEvidenceError(prefix + ' block number is malformed');
  if (!validHexQuantityString(receipt.gasUsed)) throw rpcEvidenceError(prefix + ' gas used is malformed');
  if (!Array.isArray(receipt.logs)) throw rpcEvidenceError(prefix + ' logs are malformed');
  return true;
}

function throwBroadcastFailure(kind, signed) {
  const e = new Error(kind + ' broadcast failed; signed transaction id ' + signed.hash);
  e.txHash = signed.hash;
  throw e;
}

function throwReceiptFailure(kind, signed, evidence) {
  const e = new Error(
    kind + (evidence ? ' receipt evidence mismatch' : ' receipt lookup failed') +
    '; signed transaction id ' + signed.hash
  );
  e.txHash = signed.hash;
  throw e;
}

export async function broadcastSignedTransaction(rpc, signed, expected, kind) {
  const label = kind || 'transaction';
  try {
    const returned = hash32Result(await rpc.sendRaw(signed.raw), label + ' broadcast');
    if (returned !== signed.hash.toLowerCase()) throw rpcEvidenceError(label + ' broadcast hash mismatch');
  } catch {
    throwBroadcastFailure(label, signed);
  }
  let receipt;
  try {
    receipt = await rpc.waitForReceipt(signed.hash);
  } catch {
    throwReceiptFailure(label, signed, false);
  }
  try {
    validateTransactionReceiptEvidence(receipt, Object.assign({}, expected || {}, { txHash: signed.hash }), label);
  } catch {
    throwReceiptFailure(label, signed, true);
  }
  return { txHash: signed.hash, receipt };
}

function receiptSucceeded(receipt) {
  return validHexQuantityString(receipt.status) && BigInt(receipt.status) === 1n;
}

/*
 * Deploy bytecode with abi encoded constructor args appended. Returns
 * { address, txHash, receipt }. Gas estimation fails closed: a node that
 * cannot estimate creation execution never gets a guessed substitute limit.
 */
export async function deployContract(rpc, privKey, chainId, bytecode, constructorTypes, constructorArgs) {
  const deployer = privateKeyToAddress(privKey);
  const bytecodeHex = normalizeHexData(bytecode, 'contract creation bytecode');
  const initData = bytecodeHex.slice(2) + A.encodeArgs(constructorTypes || [], constructorArgs || []);
  const [nonce, gasPrice] = await Promise.all([rpc.nonce(deployer), rpc.gasPrice()]);
  let estimate;
  try {
    estimate = await rpc.estimateGas({ from: deployer, data: '0x' + initData });
  } catch {
    throw new Error('deployment gas estimation failed');
  }
  assertUsableGasEstimate(estimate, 'deployment', intrinsicGasFloor('0x' + initData, true));
  const gasLimit = estimate + estimate / 5n;
  const signed = await signLegacyTransaction(privKey, {
    nonce, gasPrice, gasLimit, to: null, value: 0n,
    data: '0x' + initData, chainId
  });
  const expectedAddress = contractAddressFor(deployer, nonce);
  const broadcast = await broadcastSignedTransaction(rpc, signed, {
    from: deployer,
    to: null,
    contractAddress: expectedAddress
  }, 'deployment');
  if (!receiptSucceeded(broadcast.receipt)) throw new Error('deploy reverted: ' + signed.hash);
  return { address: expectedAddress, txHash: signed.hash, receipt: broadcast.receipt, deployer };
}

/*
 * Send a state changing call. Returns { txHash, receipt } and throws on a
 * reverted receipt so failures surface loudly in verification flows.
 */
export async function sendCall(rpc, privKey, chainId, to, signature, args) {
  const sender = privateKeyToAddress(privKey);
  const data = A.encodeCall(signature, args || []);
  const [nonce, gasPrice] = await Promise.all([rpc.nonce(sender), rpc.gasPrice()]);
  let estimate;
  try {
    estimate = await rpc.estimateGas({ from: sender, to, data });
  } catch {
    throw new Error('gas estimation failed for ' + signature);
  }
  assertUsableGasEstimate(estimate, 'call', intrinsicGasFloor(data, false));
  const gasLimit = estimate + estimate / 4n;
  const signed = await signLegacyTransaction(privKey, {
    nonce, gasPrice, gasLimit, to, value: 0n, data, chainId
  });
  const broadcast = await broadcastSignedTransaction(rpc, signed, {
    from: sender,
    to: String(to).toLowerCase(),
    contractAddress: null
  }, 'call');
  if (!receiptSucceeded(broadcast.receipt)) {
    const e = new Error('call reverted: ' + signature + ' tx ' + signed.hash);
    e.txHash = signed.hash;
    throw e;
  }
  return { txHash: signed.hash, receipt: broadcast.receipt };
}

export { K, A, mod, powMod, pointMul, pointAdd, G, ORDER_N, FIELD_P };
