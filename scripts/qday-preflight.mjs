#!/usr/bin/env node
/*
 * PQ PayGuard QDay Aevum preflight check.
 *
 * Validates everything the one command testnet deploy needs, without ever
 * printing secret material:
 *
 *   1. .env / environment    QDAY_PRIVATE_KEY present and well formed
 *   2. toolchain             forge (and optionally cast) on PATH
 *   3. network               live eth_chainId == 44005 (0xabe5),
 *                            eth_blockNumber advancing, official tUSD8 identity
 *   4. deployer              derived address plus gas balance, so the faucet
 *                            step is verifiable before a deploy is attempted
 *
 * It then prints the exact deploy and explorer-verify commands to run.
 *
 * Usage:
 *   node scripts/qday-preflight.mjs            full check
 *   node scripts/qday-preflight.mjs --offline  skip all RPC probes
 *   node scripts/qday-preflight.mjs --json     machine readable report
 *
 * Exit code is 1 when any check fails, 0 otherwise. Safe to run offline and
 * safe to run repeatedly; it sends no transactions. The compile probe writes
 * only regenerable Foundry artifacts under out/.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import CH from '../src/chain.js';
import A from '../src/abi.js';
import { JsonRpc, privateKeyToAddress, isValidPrivateKey, normalizeHexData, assertUsableGasEstimate, intrinsicGasFloor } from './lib/eth.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_TIMEOUT_MS = 8000;

// ---------------------------------------------------------------------------
// env parsing (values are never echoed back into any report)
// ---------------------------------------------------------------------------

function trimAsciiBlanks(value) {
  return String(value).replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
}

function trimAsciiBlanksEnd(value) {
  return String(value).replace(/[ \t]+$/, '');
}

function stripEnvComment(value) {
  let quote = null;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
    } else if (quote === '"') {
      if (ch === '"') quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === '#' && i > 0 && /[ \t]/.test(value[i - 1])) {
      return trimAsciiBlanksEnd(value.slice(0, i));
    }
  }
  return value;
}

export function parseEnvText(text) {
  const out = {};
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = trimAsciiBlanks(rawLine);
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = trimAsciiBlanks(line.slice(0, eq));
    let val = stripEnvComment(trimAsciiBlanks(line.slice(eq + 1)));
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    if ((val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

export const DEPLOYMENT_ENV_KEYS = Object.freeze([
  'QDAY_PRIVATE_KEY',
  'QDAY_TUSD8',
  'QDAY_RPC_URL'
]);
const DEPLOYMENT_ENV_KEY_SET = new Set(DEPLOYMENT_ENV_KEYS);

const UNQUOTED_ENV_VALUE = /^[A-Za-z0-9_./:@+-]*$/;
const NON_SHELL_ENV_WHITESPACE = /[\v\f\u0085\u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff]/;

function whitespaceCodePoint(ch) {
  return 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
}

function strictEnvValueSyntax(value) {
  if (UNQUOTED_ENV_VALUE.test(value)) return true;
  if (value.length < 2) return false;
  const first = value[0];
  const last = value[value.length - 1];
  if (first === "'" && last === "'") {
    return !value.slice(1, -1).includes("'");
  }
  if (first === '"' && last === '"') {
    const inner = value.slice(1, -1);
    return !inner.includes('"') && !inner.includes('$') && !inner.includes('`') &&
      !inner.includes('\\') && !inner.includes('!');
  }
  return false;
}

function rawEnvSyntaxErrors(source) {
  const errors = [];
  const seen = new Set();
  let line = 1;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === '\n') {
      line++;
      continue;
    }
    let kind = null;
    let reason = null;
    if (ch === '\u0000') {
      kind = 'nul';
      reason = 'NUL byte; use LF-only text without NUL bytes';
    } else if (ch === '\r') {
      kind = 'cr';
      reason = 'CR or CRLF line endings; use LF only';
    } else if (NON_SHELL_ENV_WHITESPACE.test(ch)) {
      kind = 'whitespace';
      reason = 'non-shell whitespace ' + whitespaceCodePoint(ch) +
        '; use only spaces or tabs where shell whitespace is allowed, with LF line endings';
    }
    if (kind) {
      const seenKey = line + ':' + kind;
      if (!seen.has(seenKey)) {
        seen.add(seenKey);
        errors.push({ line, reason });
      }
    }
  }
  return errors;
}

export function validateEnvText(text) {
  const source = String(text);
  const errors = rawEnvSyntaxErrors(source);
  const lines = source.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = trimAsciiBlanks(lines[i]);
    if (!line || line.startsWith('#')) continue;
    const match = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!match) {
      errors.push({ line: i + 1, reason: 'not a strict KEY=VALUE assignment' });
    } else if (!DEPLOYMENT_ENV_KEY_SET.has(match[1])) {
      errors.push({
        line: i + 1,
        reason: 'unsupported variable assignment; only QDAY_PRIVATE_KEY, QDAY_TUSD8 and QDAY_RPC_URL are accepted'
      });
    } else if (!strictEnvValueSyntax(match[2])) {
      errors.push({ line: i + 1, reason: 'value is not shell-safe strict KEY=VALUE syntax' });
    }
  }
  return errors;
}

export function loadEnv(cwd, environ) {
  const envPath = join(cwd, '.env');
  const envText = existsSync(envPath) ? readFileSync(envPath, 'utf8') : null;
  const envErrors = envText === null ? [] : validateEnvText(envText);
  let fileVars = {};
  if (envText !== null) {
    const badLines = new Set(envErrors.filter((e) => !e.reason.includes('CR or CRLF')).map((e) => e.line));
    const strictText = envText.split(/\r?\n/)
      .map((line, i) => badLines.has(i + 1) ? '' : line)
      .join('\n');
    fileVars = parseEnvText(strictText);
  }
  // process environment wins over the file so exported overrides work.
  return { envPath, fileVars, envErrors, merged: Object.assign({}, fileVars, environ || {}) };
}

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function hasNonEmptyValue(value) {
  return value !== undefined && value !== null && String(value).trim() !== '';
}

function hasPresentValue(value) {
  return value !== undefined && value !== null && String(value) !== '';
}

function isWhitespaceOnlyValue(value) {
  return hasPresentValue(value) && String(value).trim() === '';
}

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

function isZeroAddress(value) {
  return String(value).toLowerCase() === ZERO_ADDRESS;
}

function validRpcUrl(value) {
  try {
    const url = new URL(String(value));
    return url.protocol === 'http:' || url.protocol === 'https:';
  } catch {
    return false;
  }
}

export function sanitizeRpcUrl(value) {
  try {
    const url = new URL(String(value));
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '[redacted-rpc-url]';
    return url.protocol + '//' + url.host;
  } catch {
    return '[redacted-rpc-url]';
  }
}

const SAFE_RPC_NETWORK_CODES = new Set([
  'ENOTFOUND',
  'ECONNREFUSED',
  'ETIMEDOUT',
  'ECONNRESET',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EAI_AGAIN',
  'EPIPE',
  'ABORT_ERR',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'UND_ERR_SOCKET'
]);

export class PreflightRpcError extends Error {
  constructor(kind, metadata) {
    super('RPC request failed');
    this.name = 'PreflightRpcError';
    this.kind = kind;
    const data = metadata || {};
    if (Number.isInteger(data.httpStatus)) this.httpStatus = data.httpStatus;
    if (Number.isInteger(data.jsonRpcCode)) this.jsonRpcCode = data.jsonRpcCode;
    if (typeof data.networkCode === 'string') this.networkCode = data.networkCode;
  }
}

function isAbortOrTimeout(err) {
  const names = [err && err.name, err && err.cause && err.cause.name];
  return names.includes('TimeoutError') || names.includes('AbortError');
}

function allowlistedNetworkCode(err) {
  for (const networkCode of [err && err.code, err && err.cause && err.cause.code]) {
    if (typeof networkCode === 'string' && SAFE_RPC_NETWORK_CODES.has(networkCode)) {
      return networkCode;
    }
  }
  return null;
}

function classifyPreflightTransportError(err) {
  if (isAbortOrTimeout(err)) return new PreflightRpcError('timeout');
  const networkCode = allowlistedNetworkCode(err);
  if (networkCode !== null) return new PreflightRpcError('network', { networkCode });
  return new PreflightRpcError('unknown');
}

function validHttpStatus(value) {
  return Number.isInteger(value) && value >= 100 && value <= 599;
}

export function formatSafeRpcError(err) {
  if (!(err instanceof PreflightRpcError)) return 'RPC request failed';
  if (err.kind === 'http' && validHttpStatus(err.httpStatus)) {
    return 'RPC request failed (HTTP ' + err.httpStatus + ')';
  }
  if (err.kind === 'jsonrpc' && Number.isInteger(err.jsonRpcCode)) {
    return 'RPC call failed (JSON-RPC code ' + err.jsonRpcCode + ')';
  }
  if (err.kind === 'timeout') return 'RPC request failed (timeout)';
  if (err.kind === 'network' && SAFE_RPC_NETWORK_CODES.has(err.networkCode)) {
    return 'RPC request failed (' + err.networkCode + ')';
  }
  return 'RPC request failed';
}

export function checkDeploymentValues(merged) {
  const problems = [];
  const rpcUrl = merged.QDAY_RPC_URL;
  if (isWhitespaceOnlyValue(rpcUrl)) {
    problems.push('QDAY_RPC_URL is non-empty whitespace; unset it or use a valid http(s) RPC URL');
  } else if (hasPresentValue(rpcUrl) && !validRpcUrl(rpcUrl)) {
    problems.push('QDAY_RPC_URL is not a valid http(s) RPC URL');
  }
  const token = merged.QDAY_TUSD8;
  if (isWhitespaceOnlyValue(token)) {
    problems.push('QDAY_TUSD8 is non-empty whitespace; unset it or use a valid token address');
  } else if (hasPresentValue(token) && !CH.isValidAddress(String(token))) {
    problems.push('QDAY_TUSD8 is not a valid 0x token address');
  } else if (hasPresentValue(token) && isZeroAddress(token)) {
    problems.push('QDAY_TUSD8 must not be the zero address');
  }
  return problems;
}

export function deploymentEnvSources(fileVars, environ) {
  const file = fileVars || {};
  const shell = environ || {};
  const out = {};
  for (const name of DEPLOYMENT_ENV_KEYS) {
    const shellDefined = hasOwn(shell, name);
    const fileDefined = hasOwn(file, name);
    const shellValue = shellDefined ? shell[name] : undefined;
    const fileValue = fileDefined ? file[name] : undefined;
    const shellSet = shellDefined && hasPresentValue(shellValue);
    const fileSet = fileDefined && hasPresentValue(fileValue);
    out[name] = {
      source: shellDefined ? 'env' : (fileDefined ? '.env' : 'unset'),
      shellDefined,
      fileDefined,
      shellSet,
      fileSet,
      conflicts: shellDefined && fileDefined && String(shellValue) !== String(fileValue)
    };
  }
  return out;
}

// ---------------------------------------------------------------------------
// key validation: format + secp256k1 range. Returns metadata only.
// ---------------------------------------------------------------------------

export function checkDeployKey(rawValue) {
  if (rawValue === undefined || rawValue === null || String(rawValue).trim() === '') {
    return { present: false, ok: false, reason: 'QDAY_PRIVATE_KEY is not set' };
  }
  const hex = String(rawValue).trim().replace(/^0x/, '');
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    return { present: true, ok: false, reason: 'key must be 64 hex characters (0x optional)' };
  }
  const priv = BigInt('0x' + hex);
  if (!isValidPrivateKey(priv)) {
    return { present: true, ok: false, reason: 'key is outside the secp256k1 range' };
  }
  return { present: true, ok: true, privKey: priv, deployer: privateKeyToAddress(priv) };
}

// ---------------------------------------------------------------------------
// toolchain probes
// ---------------------------------------------------------------------------

export function checkBinary(name, spawn) {
  const run = (spawn || spawnSync)(name, ['--version'], { encoding: 'utf8' });
  if (run.error || run.status !== 0) {
    return { ok: false, reason: name + ' not found on PATH' };
  }
  const first = String(run.stdout || '').split('\n')[0].trim();
  return { ok: true, version: first || name + ' present' };
}

// ---------------------------------------------------------------------------
// creation artifact and exact deployment payload
// ---------------------------------------------------------------------------

export function creationDataHex(bytecode, tokenAddress) {
  const normalized = normalizeHexData(bytecode, 'PQPayGuardEscrow creation bytecode');
  return '0x' + normalized.slice(2) + constructorArgsHex(tokenAddress).slice(2);
}

export function buildCreationArtifact(cwd, spawn) {
  let build;
  try {
    build = (spawn || spawnSync)('forge', ['build'], { cwd, encoding: 'utf8' });
  } catch {
    return { ok: false, reason: 'forge build could not start' };
  }
  if (build.error || build.status !== 0) {
    return { ok: false, reason: 'forge build failed; creation gas cannot be estimated honestly' };
  }
  try {
    const artifactPath = join(cwd, 'out', 'PQPayGuardEscrow.sol', 'PQPayGuardEscrow.json');
    const meta = JSON.parse(readFileSync(artifactPath, 'utf8'));
    const bytecode = normalizeHexData(meta.bytecode.object, 'PQPayGuardEscrow creation bytecode');
    return { ok: true, bytecode, bytes: (bytecode.length - 2) / 2 };
  } catch {
    return { ok: false, reason: 'creation artifact missing or malformed after forge build' };
  }
}

// ---------------------------------------------------------------------------
// network probes. All failures degrade to a status line, never a crash.
// ---------------------------------------------------------------------------

function timedFetch(fetchImpl, timeoutMs) {
  const base = fetchImpl || fetch;
  return async (url, init) => {
    let res;
    try {
      res = await base(url, Object.assign({}, init, { signal: AbortSignal.timeout(timeoutMs) }));
    } catch (err) {
      throw classifyPreflightTransportError(err);
    }
    if (!res || typeof res !== 'object') throw new PreflightRpcError('unknown');
    if (!res.ok) {
      throw new PreflightRpcError('http', { httpStatus: res.status });
    }
    let payload;
    try {
      payload = await res.json();
    } catch (err) {
      throw classifyPreflightTransportError(err);
    }
    const rpcError = payload && typeof payload === 'object' ? payload.error : null;
    if (rpcError && typeof rpcError === 'object' && Number.isInteger(rpcError.code)) {
      throw new PreflightRpcError('jsonrpc', { jsonRpcCode: rpcError.code });
    }
    return {
      ok: res.ok,
      status: res.status,
      json: async () => payload
    };
  };
}

export async function probeNetwork(rpcUrl, opts) {
  const o = opts || {};
  const rawRpcUrl = String(rpcUrl);
  const rpc = new JsonRpc(rawRpcUrl, { fetch: timedFetch(o.fetchImpl, o.timeoutMs || DEFAULT_TIMEOUT_MS) });
  const out = { rpcUrl: sanitizeRpcUrl(rawRpcUrl), reachable: false };
  try {
    out.chainId = await rpc.chainId();
    out.reachable = true;
  } catch (e) {
    out.error = 'chainId probe failed: ' + formatSafeRpcError(e);
    return out;
  }

  try {
    const first = await rpc.blockNumber();
    out.blockNumberStart = first;
    let latest = first;
    const interval = o.blockPollMs !== undefined ? o.blockPollMs : (o.fetchImpl ? 5 : 1200);
    const attempts = Math.max(2, o.blockPollAttempts || 4);
    for (let i = 1; i < attempts && latest <= first; i++) {
      if (interval > 0) await new Promise((resolve) => setTimeout(resolve, interval));
      latest = await rpc.blockNumber();
    }
    out.blockNumber = latest;
    out.blockAdvanced = latest > first;
    if (!out.blockAdvanced) {
      out.blockError = 'chain tip did not advance across ' + attempts + ' eth_blockNumber probes';
    }
  } catch (e) {
    out.blockError = formatSafeRpcError(e);
  }

  if (o.tokenAddress === null) {
    out.tokenSkipped = true;
  } else {
    const tokenAddress = o.tokenAddress || CH.TUSD8.address;
    try {
      const code = await rpc.call('eth_getCode', [tokenAddress, 'latest']);
      out.tokenHasCode = typeof code === 'string' && code !== '0x' && /^0x[0-9a-fA-F]+$/.test(code);
    } catch (e) {
      out.tokenError = formatSafeRpcError(e);
    }
    if (!out.tokenError) {
      try {
        const raw = await rpc.ethCall(tokenAddress, A.encodeCall(CH.TOKEN_ABI.decimals, []));
        out.tusd8Decimals = Number(A.decodeArgs(['uint8'], raw)[0]);
      } catch (e) {
        out.tokenError = formatSafeRpcError(e);
      }
    }
    if (!out.tokenError) {
      try {
        const raw = await rpc.ethCall(tokenAddress, A.encodeCall(CH.TOKEN_ABI.symbol, []));
        const symbol = A.decodeArgs(['string'], raw)[0];
        if (!/^[\x20-\x7e]{1,32}$/.test(symbol)) throw new PreflightRpcError('unknown');
        out.tokenSymbol = symbol;
      } catch (e) {
        out.tokenError = formatSafeRpcError(e);
      }
    }
  }

  if (o.deployer) {
    try {
      out.deployerBalanceWei = (await rpc.balance(o.deployer)).toString();
    } catch (e) {
      out.balanceError = formatSafeRpcError(e);
    }
    if (o.creationData) {
      try {
        const gasPrice = await rpc.gasPrice();
        const estimate = assertUsableGasEstimate(
          await rpc.estimateGas({ from: o.deployer, data: o.creationData }),
          'creation',
          intrinsicGasFloor(o.creationData, true)
        );
        const limit = estimate + estimate / 5n;
        out.gasPriceWei = gasPrice.toString();
        out.creationEstimateGas = estimate.toString();
        out.creationGasLimit = limit.toString();
        out.creationMaxFeeWei = (limit * gasPrice).toString();
      } catch (e) {
        out.creationGasError = e && e.name === 'GasEstimateError' ? e.message : formatSafeRpcError(e);
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// command builders
// ---------------------------------------------------------------------------

export function constructorArgsHex(tokenAddress) {
  return '0x' + tokenAddress.slice(2).toLowerCase().padStart(64, '0');
}

export function buildVerifyCommand(tokenAddress, deployedAddress) {
  const addr = deployedAddress || '<DEPLOYED_ADDRESS>';
  return 'forge verify-contract ' + addr + ' \\\n' +
    '  contracts/PQPayGuardEscrow.sol:PQPayGuardEscrow \\\n' +
    '  --chain-id ' + CH.NETWORK.chainId + ' \\\n' +
    '  --verifier blockscout \\\n' +
    '  --verifier-url ' + CH.NETWORK.explorerUrl + '/api/ \\\n' +
    '  --constructor-args ' + constructorArgsHex(tokenAddress);
}

// ---------------------------------------------------------------------------
// preflight runner. Injectable env/spawn/fetch keep it fully testable.
// ---------------------------------------------------------------------------

export async function runPreflight(opts) {
  const o = opts || {};
  const cwd = o.cwd || ROOT;
  const checks = [];
  const push = (id, status, detail, fix) => {
    const c = { id, status, detail };
    if (fix) c.fix = fix;
    checks.push(c);
    return c;
  };

  // -- environment files ---------------------------------------------------
  const examplePath = join(cwd, '.env.example');
  if (!existsSync(examplePath)) {
    push('env-example', 'FAIL', '.env.example is missing');
  } else {
    push('env-example', 'PASS', '.env.example present (placeholders only)');
  }

  const environ = o.env || process.env;
  const { envPath, fileVars, envErrors, merged } = loadEnv(cwd, environ);
  const fileHasKey = hasOwn(fileVars, 'QDAY_PRIVATE_KEY') && hasNonEmptyValue(fileVars.QDAY_PRIVATE_KEY);
  const envHasKey = hasOwn(environ, 'QDAY_PRIVATE_KEY') && hasNonEmptyValue(environ.QDAY_PRIVATE_KEY);
  const envFileExists = existsSync(envPath);
  if (envFileExists) {
    push('env-file', 'PASS', '.env present' + (fileHasKey ? ' with a key entry' : ''));
  } else if (envHasKey) {
    push('env-file', 'PASS', 'no .env, but QDAY_PRIVATE_KEY is exported in the environment');
  } else {
    push('env-file', 'FAIL', 'no .env file and no exported QDAY_PRIVATE_KEY',
      'run: cp .env.example .env, then paste a dedicated testnet-only key');
  }

  const envSyntaxOk = envErrors.length === 0;
  if (!envSyntaxOk) {
    const lineNumbers = envErrors.map((e) => e.line).join(', ');
    const hasCr = envErrors.some((e) => e.reason.includes('CR or CRLF'));
    const hasNul = envErrors.some((e) => e.reason.includes('NUL byte'));
    const hasNonShellWhitespace = envErrors.some((e) => e.reason.includes('non-shell whitespace'));
    const hasUnsupported = envErrors.some((e) => e.reason.includes('unsupported variable'));
    const detail = hasCr ?
      '.env contains CR or CRLF line endings on line ' + lineNumbers +
        '; use LF line endings without carriage returns so Node --env-file and the Bash fallback parse the same file' :
      (hasNul ?
        '.env contains a NUL byte on line ' + lineNumbers :
        (hasNonShellWhitespace ?
          '.env contains non-shell whitespace or invalid strict KEY=VALUE syntax on line ' + lineNumbers :
          (hasUnsupported ?
            '.env has unsupported variable assignments on line ' + lineNumbers +
              '; only QDAY_PRIVATE_KEY, QDAY_TUSD8 and QDAY_RPC_URL are accepted' :
            '.env has invalid strict KEY=VALUE syntax on line ' + lineNumbers)));
    push('env-syntax', 'FAIL', detail,
      'use only QDAY_PRIVATE_KEY, QDAY_TUSD8 and QDAY_RPC_URL assignments in KEY=VALUE lines with no spaces around =; ' +
      'use only spaces or tabs as shell whitespace; keep unquoted values to letters, digits, _ . / : @ + -, ' +
      'or use full single quotes, or double quotes without $, backtick, backslash, or !');
  }

  const envSources = deploymentEnvSources(fileVars, environ);
  const shellSettingNames = DEPLOYMENT_ENV_KEYS.filter((name) => envSources[name].shellSet);
  const fileOnlySettingNames = DEPLOYMENT_ENV_KEYS.filter((name) => envSources[name].fileSet && !envSources[name].shellSet);
  const conflictNames = DEPLOYMENT_ENV_KEYS.filter((name) => envSources[name].conflicts);
  const mixedSources = shellSettingNames.length > 0 && fileOnlySettingNames.length > 0;
  const sourceProblems = [];
  if (mixedSources) {
    sourceProblems.push('QDAY_* deployment settings are split across sources (exported in shell: ' +
      shellSettingNames.join(', ') + '; only in .env: ' + fileOnlySettingNames.join(', ') + ')');
  }
  if (conflictNames.length > 0) {
    sourceProblems.push('.env conflicts with exported shell settings for ' + conflictNames.join(', ') +
      '; sourcing .env would change what deploy uses');
  }
  const sourceOk = sourceProblems.length === 0;
  if (!sourceOk) {
    push('env-source', 'FAIL', sourceProblems.join('; '),
      'keep all QDAY_* settings in one place, either all in .env or all exported in the shell, ' +
      'so preflight, deploy, and verify commands always use the exact same settings');
  } else if (shellSettingNames.length > 0) {
    push('env-source', 'PASS', 'all QDAY_* deployment settings are exported in the shell');
  } else if (DEPLOYMENT_ENV_KEYS.some((name) => envSources[name].fileSet)) {
    push('env-source', 'PASS', 'all QDAY_* deployment settings are in .env');
  } else {
    push('env-source', 'PASS', 'no split or conflicting QDAY_* deployment settings detected');
  }

  const valueProblems = checkDeploymentValues(merged);
  const deploymentValuesOk = valueProblems.length === 0;
  if (!deploymentValuesOk) {
    push('env-values', 'FAIL', valueProblems.join('; '),
      'fix or unset the invalid QDAY_RPC_URL or QDAY_TUSD8 override before deploying');
  }

  const tokenAddr = (merged.QDAY_TUSD8 || CH.TUSD8.address);
  const tokenProbeAddress = CH.isValidAddress(String(tokenAddr)) && !isZeroAddress(tokenAddr) ? tokenAddr : null;

  // -- deploy key ------------------------------------------------------------
  const key = checkDeployKey(merged.QDAY_PRIVATE_KEY);
  if (!key.ok) {
    push('key', 'FAIL', key.reason,
      'generate a dedicated testnet-only key; never reuse a real-funds key');
  } else {
    push('key', 'PASS', 'QDAY_PRIVATE_KEY valid, deployer ' + key.deployer + ' (key never printed)');
  }

  // -- toolchain ---------------------------------------------------------------
  const forge = checkBinary('forge', o.spawn);
  if (forge.ok) push('forge', 'PASS', forge.version);
  else push('forge', 'FAIL', forge.reason, 'install Foundry: https://getfoundry.sh');
  const cast = checkBinary('cast', o.spawn);
  if (cast.ok) push('cast', 'PASS', cast.version);
  else push('cast', 'WARN', cast.reason + ' (only needed for manual ABI lookups)');

  let creationArtifact = null;
  if (forge.ok) {
    creationArtifact = buildCreationArtifact(cwd, o.spawn);
    if (creationArtifact.ok) {
      push('artifact', 'PASS', 'creation artifact compiled (' + creationArtifact.bytes + ' bytes)');
    } else {
      push('artifact', 'FAIL', creationArtifact.reason, 'run node scripts/compile.mjs and fix the contract build first');
    }
  } else {
    push('artifact', 'SKIP', 'forge unavailable, creation artifact not built');
  }
  const creationData = creationArtifact && creationArtifact.ok && tokenProbeAddress
    ? creationDataHex(creationArtifact.bytecode, tokenProbeAddress)
    : null;

  // -- network -------------------------------------------------------------------
  const configuredRpcUrl = merged.QDAY_RPC_URL || CH.NETWORK.rpcUrl;
  const displayRpcUrl = sanitizeRpcUrl(configuredRpcUrl);
  if (o.offline) {
    push('rpc-chain', 'SKIP', 'offline mode, no RPC probes were run');
    push('rpc-block', 'SKIP', 'offline mode');
    push('token', 'SKIP', 'offline mode');
    push('balance', 'SKIP', 'offline mode');
    push('deploy-gas', 'SKIP', 'offline mode');
  } else {
    const net = await probeNetwork(configuredRpcUrl, {
      fetchImpl: o.fetchImpl,
      timeoutMs: o.timeoutMs,
      deployer: key.ok ? key.deployer : null,
      tokenAddress: tokenProbeAddress,
      creationData,
      blockPollMs: o.blockPollMs,
      blockPollAttempts: o.blockPollAttempts
    });
    if (!net.reachable) {
      push('rpc-chain', 'FAIL', net.error + ' at ' + displayRpcUrl,
        'check connectivity, or rerun with --offline to skip');
      push('rpc-block', 'SKIP', 'RPC unreachable');
      push('token', 'SKIP', 'RPC unreachable');
      push('balance', 'SKIP', 'RPC unreachable');
      push('deploy-gas', 'SKIP', 'RPC unreachable');
    } else {
      if (net.chainId === CH.NETWORK.chainId) {
        push('rpc-chain', 'PASS', 'eth_chainId ' + CH.NETWORK.chainIdHex +
          ' (' + CH.NETWORK.chainId + ') on ' + displayRpcUrl);
      } else {
        push('rpc-chain', 'FAIL', 'expected chain ' + CH.NETWORK.chainId +
          ' (' + CH.NETWORK.chainIdHex + '), RPC returned ' + net.chainId,
          'point QDAY_RPC_URL at ' + CH.NETWORK.rpcUrl);
      }
      if (net.blockAdvanced === true) {
        push('rpc-block', 'PASS', 'eth_blockNumber advanced ' + net.blockNumberStart + ' -> ' + net.blockNumber);
      } else {
        push('rpc-block', 'FAIL', net.blockError || 'no advancing block number returned');
      }
      const officialToken = tokenAddr.toLowerCase() === CH.TUSD8.address.toLowerCase();
      if (net.tokenSkipped) {
        push('token', 'SKIP', 'invalid QDAY_TUSD8 override, token probe skipped');
      } else if (net.tusd8Decimals !== undefined && net.tusd8Decimals !== CH.TUSD8.decimals) {
        push('token', 'FAIL', 'token ' + tokenAddr + ' decimals() read ' + net.tusd8Decimals + ', expected ' + CH.TUSD8.decimals);
      } else if (net.tokenError) {
        push('token', 'FAIL', net.tokenError);
      } else if (net.tusd8Decimals !== CH.TUSD8.decimals) {
        push('token', 'FAIL', 'token ' + tokenAddr + ' decimals() read ' + net.tusd8Decimals + ', expected ' + CH.TUSD8.decimals);
      } else if (net.tokenSymbol !== CH.TUSD8.symbol) {
        push('token', 'FAIL', 'token ' + tokenAddr + ' symbol() read ' + net.tokenSymbol + ', expected ' + CH.TUSD8.symbol);
      } else if (!net.tokenHasCode) {
        push('token', 'FAIL', 'token ' + tokenAddr + ' has no contract code');
      } else if (!officialToken) {
        push('token', 'FAIL', 'QDAY_TUSD8 override ' + tokenAddr + ' is not the official contest tUSD8 token',
          'unset QDAY_TUSD8 for the contest deployment so the constructor uses ' + CH.TUSD8.address);
      } else {
        push('token', 'PASS', 'official tUSD8 contract code, symbol() and decimals() verified at ' + tokenAddr);
      }
      if (!key.ok) {
        push('balance', 'SKIP', 'no valid deployer key');
      } else if (net.deployerBalanceWei !== undefined && BigInt(net.deployerBalanceWei) > 0n) {
        push('balance', 'PASS', 'deployer ' + key.deployer + ' holds ' +
          CH.formatTokenUnits(BigInt(net.deployerBalanceWei), 18) + ' tQDAY gas');
      } else if (net.balanceError) {
        push('balance', 'FAIL', 'deployer balance probe failed: ' + net.balanceError);
      } else {
        push('balance', 'FAIL', 'deployer ' + key.deployer + ' has zero gas',
          'fund it from ' + CH.NETWORK.faucetUrl);
      }
      if (!key.ok) {
        push('deploy-gas', 'SKIP', 'no valid deployer key');
      } else if (!creationData) {
        push('deploy-gas', 'SKIP', 'creation artifact or token input unavailable');
      } else if (net.creationGasError) {
        push('deploy-gas', 'FAIL', 'creation gas estimation failed: ' + net.creationGasError,
          'fix the RPC or contract input; preflight never substitutes a guessed gas limit');
      } else if (!net.creationMaxFeeWei || net.deployerBalanceWei === undefined) {
        push('deploy-gas', 'SKIP', 'creation fee or balance probe unavailable');
      } else {
        const needed = BigInt(net.creationMaxFeeWei);
        const held = BigInt(net.deployerBalanceWei);
        const feeText = CH.formatTokenUnits(needed, 18) + ' tQDAY';
        if (held < needed) {
          push('deploy-gas', 'FAIL', 'estimated creation fee cap ' + feeText + ' exceeds deployer balance by ' +
            CH.formatTokenUnits(needed - held, 18) + ' tQDAY',
          'fund the deployer from ' + CH.NETWORK.faucetUrl + ' before deploying');
        } else {
          push('deploy-gas', 'PASS', 'creation estimate ' + net.creationEstimateGas +
            ' gas, buffered fee cap ' + feeText + ' covered at the current gas price');
        }
      }
    }
  }

  const failed = checks.filter((c) => c.status === 'FAIL').length;
  const preflightPass = failed === 0;
  const livePreflightPass = preflightPass && !o.offline;
  const anyFileSettings = DEPLOYMENT_ENV_KEYS.some((name) => envSources[name].fileSet);
  let deployCommand = null;
  let deployFallback = null;
  if (livePreflightPass) {
    if (shellSettingNames.length > 0) {
      deployCommand = 'node scripts/deploy-qday.mjs';
    } else if (anyFileSettings) {
      deployCommand = 'node --env-file=.env scripts/deploy-qday.mjs';
      deployFallback = '(set -e; set -a; source ./.env; set +a; node scripts/deploy-qday.mjs)';
    }
  }
  return {
    ok: failed === 0,
    checks,
    commands: {
      deploy: deployCommand,
      deployFallback,
      verify: livePreflightPass && tokenProbeAddress ? buildVerifyCommand(tokenAddr) : null,
      faucet: CH.NETWORK.faucetUrl
    },
    deployer: key.ok ? key.deployer : null,
    rpcUrl: displayRpcUrl,
    offline: Boolean(o.offline)
  };
}

export function formatReport(result) {
  const lines = [];
  lines.push('PQ PayGuard preflight - QDay Aevum testnet (chain ' +
    CH.NETWORK.chainId + ' / ' + CH.NETWORK.chainIdHex + ')');
  for (const c of result.checks) {
    lines.push('  ' + c.status.padEnd(4) + ' ' + c.id.padEnd(11) + ' ' + c.detail);
    if (c.fix) lines.push('       -> ' + c.fix);
  }
  lines.push('');
  if (result.ok) {
    if (result.offline) {
      lines.push('Offline configuration check passed; run live preflight without --offline before deploying.');
    } else {
      lines.push('Ready for 1-command deploy with the funded testnet key:');
    }
  } else {
    lines.push('Fix the FAIL lines above before deploying:');
  }
  if (result.commands.deploy) {
    lines.push('  ' + result.commands.deploy);
    if (result.commands.deployFallback) {
      lines.push('  Node 20.6+ is required for the env-file command above.');
      lines.push('  shell export fallback for Node 18+: ' + result.commands.deployFallback);
    }
  } else if (result.offline) {
    lines.push('  No deploy command is printed in offline mode; run live preflight without --offline before deploying.');
  } else {
    lines.push('  No deploy command is printed until preflight exits 0.');
  }
  lines.push('');
  if (result.commands.verify) {
    lines.push('Then verify the contract source on the Blockscout explorer:');
    for (const l of result.commands.verify.split('\n')) lines.push('  ' + l);
  } else if (result.offline) {
    lines.push('No explorer verify command is printed in offline mode; run live preflight without --offline before deploying.');
  } else {
    lines.push('No explorer verify command is printed until preflight exits 0.');
  }
  lines.push('');
  lines.push('Gas for the deployer comes from the official faucet only: ' + result.commands.faucet);
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    console.log('usage: node scripts/qday-preflight.mjs [--offline] [--json]');
    return;
  }
  const result = await runPreflight({
    offline: args.includes('--offline')
  });
  if (args.includes('--json')) {
    const { checks, ok, commands, deployer, rpcUrl, offline } = result;
    console.log(JSON.stringify({ ok, offline, checks, commands, deployer, rpcUrl }, null, 2));
  } else {
    console.log(formatReport(result));
  }
  process.exit(result.ok ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.error('preflight error: ' + (e && e.message ? e.message : String(e)));
    process.exit(1);
  });
}
