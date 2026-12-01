'use strict';

/*
 * Tests for scripts/qday-preflight.mjs. All network and process access is
 * stubbed: the fetch stub answers canned JSON-RPC payloads and the spawn stub
 * answers canned version strings, so the suite runs fully offline and
 * deterministically. A key property under test is that report output never
 * contains the raw private key, only the derived public deployer address.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync } = require('node:fs');
const { join, dirname } = require('node:path');
const { tmpdir } = require('node:os');

let pf;
test.before(async () => {
  pf = await import('../scripts/qday-preflight.mjs');
});

// anvil-style dev key 0x...01 derives this well known address; it is a public
// constant of the secp256k1 curve, not a secret
const DEV_KEY = '0x' + '0'.repeat(63) + '1';
const DEV_KEY_HEX = DEV_KEY.slice(2);
const DEV_ADDR = '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf';
const TUSD8 = '0x456569838f1d43009A91ebA4263147Afd7233483';

function tmpRepo(t, files) {
  const dir = mkdtempSync(join(tmpdir(), 'pqpg-pref-'));
  const fixture = Object.assign({
    'contracts/PQPayGuardEscrow.sol': '// minimal fixture; spawn is stubbed in these tests\n',
    'out/PQPayGuardEscrow.sol/PQPayGuardEscrow.json': JSON.stringify({ bytecode: { object: '0x6000' } }) + '\n'
  }, files || {});
  for (const [name, content] of Object.entries(fixture)) {
    const file = join(dir, name);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function spawnOk() {
  return (name) => ({ status: 0, stdout: name + ' Version: 1.10.0-test\n' });
}
function spawnMissing() {
  return () => ({ status: null, error: new Error('spawn ENOENT') });
}

function fakeFetch(handlers) {
  return async (url, init) => {
    const body = JSON.parse(init.body);
    const fn = handlers[body.method];
    if (!fn) throw new Error('no stub for ' + body.method);
    const result = await fn(body.params || []);
    if (result instanceof Error) throw result;
    return { ok: true, status: 200, json: async () => ({ jsonrpc: '2.0', id: body.id, result }) };
  };
}

const U8_6 = '0x' + '0'.repeat(63) + '6';
const TUSD8_SYMBOL = '0x' +
  '20'.padStart(64, '0') +
  '5'.padStart(64, '0') +
  '7455534438'.padEnd(64, '0');

function assertNoCommands(r) {
  assert.equal(r.commands.deploy, null);
  assert.equal(r.commands.deployFallback, null);
  assert.equal(r.commands.verify, null);
}

function jsonReport(r) {
  const { checks, ok, commands, deployer, rpcUrl, offline } = r;
  return JSON.stringify({ ok, offline, checks, commands, deployer, rpcUrl }, null, 2);
}

function bothReports(r) {
  return [pf.formatReport(r), jsonReport(r)];
}

function runRpcProbe(t, fetchImpl, rpcUrl) {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  return pf.runPreflight({
    cwd: dir,
    env: {
      QDAY_PRIVATE_KEY: DEV_KEY,
      QDAY_RPC_URL: rpcUrl || 'https://example.invalid/v2/secret-path?api_key=secret-99'
    },
    spawn: spawnOk(),
    fetchImpl
  });
}

let nextGoodBlock = 0x3c144b;
const GOOD_NET = {
  'eth_chainId': async () => '0xabe5',
  'eth_blockNumber': async () => '0x' + (nextGoodBlock++).toString(16),
  'eth_call': async (params) => {
    const data = params && params[0] && params[0].data;
    if (data === '0x95d89b41') return TUSD8_SYMBOL;
    return U8_6;
  },
  'eth_getCode': async () => '0x6000',
  'eth_getBalance': async () => '0xde0b6b3a7640000',
  'eth_gasPrice': async () => '0x3b9aca00',
  'eth_estimateGas': async () => '0xf4240'
};

test('PREF 01: parseEnvText handles comments, quotes and junk lines', () => {
  const env = pf.parseEnvText([
    '# comment',
    'QDAY_PRIVATE_KEY=0x' + 'ab'.repeat(32),
    'QDAY_RPC_URL="https://example.invalid/rpc"',
    "QDAY_TUSD8='0x1234'",
    'SPACED = value # trailing comment',
    'not a line',
    '1BAD=skip',
    ''
  ].join('\n'));
  assert.equal(env.QDAY_PRIVATE_KEY, '0x' + 'ab'.repeat(32));
  assert.equal(env.QDAY_RPC_URL, 'https://example.invalid/rpc');
  assert.equal(env.QDAY_TUSD8, '0x1234');
  assert.equal(env.SPACED, 'value');
  assert.equal(env['not a line'], undefined);
  assert.equal(env['1BAD'], undefined);
});

test('PREF 02: checkDeployKey validates format and secp256k1 range', () => {
  assert.equal(pf.checkDeployKey(undefined).ok, false);
  assert.equal(pf.checkDeployKey('').ok, false);
  assert.equal(pf.checkDeployKey('   ').ok, false);
  assert.equal(pf.checkDeployKey('0x1234').ok, false);
  assert.equal(pf.checkDeployKey('zz' + '0'.repeat(62)).ok, false);
  assert.equal(pf.checkDeployKey('0x' + '0'.repeat(64)).ok, false); // zero key
  const good = pf.checkDeployKey(DEV_KEY);
  assert.equal(good.ok, true);
  assert.equal(good.deployer, DEV_ADDR);
  assert.equal(pf.checkDeployKey(DEV_KEY_HEX).ok, true); // no 0x prefix
});

test('PREF 03: verify command is fully formed for the Blockscout explorer', () => {
  const args = pf.constructorArgsHex(TUSD8);
  assert.equal(args.length, 66);
  assert.equal(args, '0x' + '0'.repeat(24) + TUSD8.slice(2).toLowerCase());
  const cmd = pf.buildVerifyCommand(TUSD8);
  assert.match(cmd, /forge verify-contract <DEPLOYED_ADDRESS>/);
  assert.match(cmd, /contracts\/PQPayGuardEscrow\.sol:PQPayGuardEscrow/);
  assert.match(cmd, /--chain-id 44005/);
  assert.match(cmd, /--verifier blockscout/);
  assert.match(cmd, /--verifier-url https:\/\/explorer-test\.qday\.info\/api\//);
  assert.match(cmd, new RegExp('--constructor-args ' + args));
  const withAddr = pf.buildVerifyCommand(TUSD8, '0x' + 'ab'.repeat(20));
  assert.match(withAddr, /forge verify-contract 0xabab/);
});

test('PREF 04: offline mode skips every RPC probe', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n' });
  const r = await pf.runPreflight({
    cwd: dir, env: { QDAY_PRIVATE_KEY: DEV_KEY }, spawn: spawnOk(), offline: true
  });
  const skipped = r.checks.filter((c) => c.status === 'SKIP').map((c) => c.id);
  assert.deepEqual(skipped, ['rpc-chain', 'rpc-block', 'token', 'balance', 'deploy-gas']);
  assert.equal(r.ok, true);
  assert.equal(r.deployer, DEV_ADDR);
});

test('PREF 05: missing key and missing .env produce FAIL plus a fix hint', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n' });
  const r = await pf.runPreflight({ cwd: dir, env: {}, spawn: spawnOk(), offline: true });
  assert.equal(r.ok, false);
  const key = r.checks.find((c) => c.id === 'key');
  const envf = r.checks.find((c) => c.id === 'env-file');
  assert.equal(key.status, 'FAIL');
  assert.equal(envf.status, 'FAIL');
  assert.match(envf.fix, /cp \.env\.example \.env/);
  assert.match(key.fix, /testnet-only/);
});

test('PREF 06: full live-shaped probe passes against a stub RPC', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY, QDAY_RPC_URL: 'http://127.0.0.1:9/rpc' },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(GOOD_NET)
  });
  assert.equal(r.ok, true);
  const byId = Object.fromEntries(r.checks.map((c) => [c.id, c]));
  assert.equal(byId['rpc-chain'].status, 'PASS');
  assert.match(byId['rpc-chain'].detail, /0xabe5/);
  assert.match(byId['rpc-block'].detail, /3937355/); // 0x3c144b
  assert.equal(byId.token.status, 'PASS');
  assert.equal(byId.balance.status, 'PASS');
  assert.match(byId.balance.detail, /1 tQDAY/);
  assert.equal(byId.artifact.status, 'PASS');
  assert.equal(byId['deploy-gas'].status, 'PASS');
  assert.match(byId['deploy-gas'].detail, /creation estimate 1000000 gas/);
});

test('PREF 07: wrong chain id fails loudly', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(Object.assign({}, GOOD_NET, { 'eth_chainId': async () => '0x1' }))
  });
  assert.equal(r.ok, false);
  const c = r.checks.find((x) => x.id === 'rpc-chain');
  assert.equal(c.status, 'FAIL');
  assert.match(c.detail, /expected chain 44005/);
});

test('PREF 08: unreachable RPC degrades to FAIL plus skips, no crash', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: async () => {
      const err = new Error('upstream network detail that must not be reported');
      err.code = 'ENOTFOUND';
      throw err;
    }
  });
  assert.equal(r.ok, false);
  const byId = Object.fromEntries(r.checks.map((c) => [c.id, c]));
  assert.equal(byId['rpc-chain'].status, 'FAIL');
  assert.match(byId['rpc-chain'].detail, /ENOTFOUND/);
  assert.ok(!byId['rpc-chain'].detail.includes('upstream network detail'));
  assert.equal(byId['rpc-block'].status, 'SKIP');
  assert.equal(byId.balance.status, 'SKIP');
  assert.equal(byId['deploy-gas'].status, 'SKIP');
});

test('PREF 09: zero gas balance is a FAIL that suppresses deploy commands', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(Object.assign({}, GOOD_NET, { 'eth_getBalance': async () => '0x0' }))
  });
  const bal = r.checks.find((c) => c.id === 'balance');
  assert.equal(bal.status, 'FAIL');
  assert.match(bal.detail, /zero gas/);
  assert.match(bal.fix, /faucet\.qday\.info/);
  assert.equal(r.ok, false);
  assertNoCommands(r);
});

test('PREF 10: failed or mismatched token decimals() is a FAIL', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const cases = [
    ['mismatch', async () => '0x' + '0'.repeat(63) + '8', /read 8, expected 6/, null],
    ['failure', async () => new Error('decimals reverted'), /RPC request failed/, 'decimals reverted']
  ];
  for (const [name, ethCall, detailPattern, suppressedMessage] of cases) {
    const r = await pf.runPreflight({
      cwd: dir,
      env: { QDAY_PRIVATE_KEY: DEV_KEY },
      spawn: spawnOk(),
      fetchImpl: fakeFetch(Object.assign({}, GOOD_NET, { eth_call: ethCall }))
    });
    const tok = r.checks.find((c) => c.id === 'token');
    assert.equal(tok.status, 'FAIL', name);
    assert.match(tok.detail, detailPattern);
    if (suppressedMessage) assert.ok(!tok.detail.includes(suppressedMessage), name);
    assert.equal(r.ok, false, name);
    assertNoCommands(r);
  }
});

test('PREF 11: missing forge fails the run; missing cast only warns', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const noForge = await pf.runPreflight({
    cwd: dir, env: { QDAY_PRIVATE_KEY: DEV_KEY }, spawn: spawnMissing(), offline: true
  });
  assert.equal(noForge.ok, false);
  assert.equal(noForge.checks.find((c) => c.id === 'forge').status, 'FAIL');
  const noCast = await pf.runPreflight({
    cwd: dir, env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: (n) => n === 'forge' ? { status: 0, stdout: 'forge 1.10.0\n' } : { error: new Error('ENOENT') },
    offline: true
  });
  assert.equal(noCast.ok, true);
  assert.equal(noCast.checks.find((c) => c.id === 'cast').status, 'WARN');
});

test('PREF 12: offline validation passes but suppresses deploy readiness', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const secret = '0x' + 'ab'.repeat(32); // deterministic fake key for this test only
  const r = await pf.runPreflight({
    cwd: dir, env: { QDAY_PRIVATE_KEY: secret }, spawn: spawnOk(), offline: true
  });
  assert.equal(r.ok, true);
  assert.equal(r.offline, true);
  assertNoCommands(r);
  const report = pf.formatReport(r);
  assert.ok(!report.includes(secret), 'report leaked the raw key');
  assert.ok(!report.includes(secret.slice(2)), 'report leaked the raw key hex');
  assert.ok(!JSON.stringify(r.checks).includes(secret.slice(2)), 'checks leaked key material');
  assert.match(report, /Offline configuration check passed; run live preflight without --offline before deploying/);
  assert.match(report, /No deploy command is printed in offline mode/);
  assert.match(report, /No explorer verify command is printed in offline mode/);
  assert.match(report, /faucet\.qday\.info/);
  assert.doesNotMatch(report, /Ready for 1-command deploy/);
  assert.doesNotMatch(report, /funded testnet key/);
  assert.doesNotMatch(report, /node scripts\/deploy-qday\.mjs/);
  assert.doesNotMatch(report, /node --env-file/);
  assert.doesNotMatch(report, /forge verify-contract/);
});

test('PREF 13: .env file supplies the key when the environment does not', async (t) => {
  const dir = tmpRepo(t, {
    '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n',
    '.env': 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\n'
  });
  const r = await pf.runPreflight({ cwd: dir, env: {}, spawn: spawnOk(), offline: true });
  assert.equal(r.ok, true);
  assert.equal(r.deployer, DEV_ADDR);
  assert.equal(r.checks.find((c) => c.id === 'env-file').status, 'PASS');
});

test('PREF 14: CRLF .env line endings fail env syntax and suppress commands', async (t) => {
  const dir = tmpRepo(t, {
    '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n',
    '.env': 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\r\n'
  });
  const r = await pf.runPreflight({ cwd: dir, env: {}, spawn: spawnOk(), offline: true });
  assert.equal(r.ok, false);
  const syntax = r.checks.find((c) => c.id === 'env-syntax');
  assert.equal(syntax.status, 'FAIL');
  assert.match(syntax.detail, /CR or CRLF line endings/);
  assert.match(syntax.detail, /LF line endings without carriage returns/);
  assertNoCommands(r);
  const report = pf.formatReport(r);
  assert.match(report, /No deploy command is printed in offline mode/);
  assert.match(report, /No explorer verify command is printed in offline mode/);
});

test('PREF 15: zero token address fails env values and skips the token probe', async (t) => {
  let ethCalls = 0;
  const net = Object.assign({}, GOOD_NET, {
    'eth_call': async () => {
      ethCalls++;
      return U8_6;
    }
  });
  const dir = tmpRepo(t, {
    '.env.example': 'x\n',
    '.env': 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\n' +
      'QDAY_TUSD8=0x0000000000000000000000000000000000000000\n'
  });
  const r = await pf.runPreflight({
    cwd: dir,
    env: {},
    spawn: spawnOk(),
    fetchImpl: fakeFetch(net)
  });
  assert.equal(r.ok, false);
  const values = r.checks.find((c) => c.id === 'env-values');
  assert.equal(values.status, 'FAIL');
  assert.match(values.detail, /must not be the zero address/);
  const tok = r.checks.find((c) => c.id === 'token');
  assert.equal(tok.status, 'SKIP');
  assert.match(tok.detail, /token probe skipped/);
  assert.equal(ethCalls, 0);
  assertNoCommands(r);
});

test('PREF 16: split shell and .env deployment settings fail env source', async (t) => {
  const dir = tmpRepo(t, {
    '.env.example': 'x\n',
    '.env': 'QDAY_RPC_URL=http://127.0.0.1:9/rpc\n'
  });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(GOOD_NET)
  });
  assert.equal(r.ok, false);
  const source = r.checks.find((c) => c.id === 'env-source');
  assert.equal(source.status, 'FAIL');
  assert.match(source.detail, /split across sources/);
  assert.match(source.detail, /QDAY_PRIVATE_KEY/);
  assert.match(source.detail, /QDAY_RPC_URL/);
  assertNoCommands(r);
});

test('PREF 17: live pass prints the runbook with source ./.env everywhere', async (t) => {
  const dir = tmpRepo(t, {
    '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n',
    '.env': 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\n'
  });
  const r = await pf.runPreflight({
    cwd: dir,
    env: {},
    spawn: spawnOk(),
    fetchImpl: fakeFetch(GOOD_NET)
  });
  assert.equal(r.ok, true);
  assert.equal(r.commands.deploy, 'node --env-file=.env scripts/deploy-qday.mjs');
  assert.equal(r.commands.deployFallback,
    '(set -e; set -a; source ./.env; set +a; node scripts/deploy-qday.mjs)');
  assert.match(r.commands.verify, /forge verify-contract/);
  const report = pf.formatReport(r);
  assert.match(report, /Ready for 1-command deploy/);
  assert.match(report, /source \.\/\.env/);
  assert.doesNotMatch(report, /source \.env/);
  const root = join(__dirname, '..');
  for (const doc of ['README.md', 'DEMO.md']) {
    const text = readFileSync(join(root, doc), 'utf8');
    assert.match(text, /source \.\/\.env/, doc);
    assert.doesNotMatch(text, /source \.env/, doc);
  }
});

test('PREF 18: non-shell whitespace in .env is rejected and never trimmed', async (t) => {
  const whitespaceCases = [
    ['U+00A0', '\u00a0'],
    ['U+2000', '\u2000'],
    ['U+200B', '\u200b'],
    ['U+FEFF', '\ufeff'],
    ['vertical tab', '\v'],
    ['form feed', '\f']
  ];
  for (const [label, ch] of whitespaceCases) {
    const errors = pf.validateEnvText('QDAY_PRIVATE_KEY=' + DEV_KEY + ch + '\n');
    assert.ok(errors.some((e) => e.reason.includes('non-shell whitespace')), label);
  }
  const direct = pf.parseEnvText('X_VALUE=abc\u00a0\n');
  assert.equal(direct.X_VALUE, 'abc\u00a0');
  const dir = tmpRepo(t, {
    '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n',
    '.env': 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\u00a0\n'
  });
  const r = await pf.runPreflight({ cwd: dir, env: {}, spawn: spawnOk(), offline: true });
  assert.equal(r.ok, false);
  const syntax = r.checks.find((c) => c.id === 'env-syntax');
  assert.equal(syntax.status, 'FAIL');
  assert.match(syntax.detail, /non-shell whitespace/);
  assertNoCommands(r);
});

test('PREF 19: success output redacts RPC credentials path query and fragment', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const secretRpc = 'https://dbcreduser:dbcredpass@example.invalid:8443/' +
    'endpointsecretpath?api-key=querysecretvalue#fragsecret';
  let requestedUrl = null;
  const baseFetch = fakeFetch(GOOD_NET);
  const recordingFetch = async (url, init) => {
    requestedUrl = String(url);
    return baseFetch(url, init);
  };
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY, QDAY_RPC_URL: secretRpc },
    spawn: spawnOk(),
    fetchImpl: recordingFetch
  });
  assert.equal(requestedUrl, secretRpc, 'the live request must use the configured endpoint');
  assert.equal(r.ok, true);
  assert.equal(r.rpcUrl, 'https://example.invalid:8443');
  assert.equal(pf.sanitizeRpcUrl(secretRpc), 'https://example.invalid:8443');
  assert.equal(pf.sanitizeRpcUrl('not a url'), '[redacted-rpc-url]');
  const serialized = JSON.stringify(r) + '\n' + pf.formatReport(r);
  assert.match(serialized, /https:\/\/example\.invalid:8443/);
  for (const leak of [secretRpc, 'dbcreduser', 'dbcredpass', 'endpointsecretpath',
    'api-key', 'querysecretvalue', 'fragsecret']) {
    assert.ok(!serialized.includes(leak), 'report leaked ' + leak);
  }
});

test('PREF 20: RPC errors use fixed messages and never echo endpoint secrets', async (t) => {
  const httpPatternErr = new Error('RPC HTTP 502 while reading /v2/secret-path-token-99');
  assert.equal(pf.formatSafeRpcError(httpPatternErr), 'RPC request failed');
  const statusErr = new Error('arbitrary upstream detail');
  statusErr.status = 418;
  assert.equal(pf.formatSafeRpcError(statusErr), 'RPC request failed');
  const jsonRpcErr = new Error('arbitrary upstream detail');
  jsonRpcErr.code = -32000;
  assert.equal(pf.formatSafeRpcError(jsonRpcErr), 'RPC request failed');
  const timeoutLikeErr = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  assert.equal(timeoutLikeErr.code, 23);
  assert.equal(pf.formatSafeRpcError(timeoutLikeErr), 'RPC request failed');
  const causeErr = new Error('arbitrary upstream detail');
  causeErr.cause = { code: 'UND_ERR_SOCKET' };
  assert.equal(pf.formatSafeRpcError(causeErr), 'RPC request failed');

  assert.equal(
    pf.formatSafeRpcError(new pf.PreflightRpcError('http', { httpStatus: 502 })),
    'RPC request failed (HTTP 502)');
  assert.equal(
    pf.formatSafeRpcError(new pf.PreflightRpcError('jsonrpc', { jsonRpcCode: -32000 })),
    'RPC call failed (JSON-RPC code -32000)');
  assert.equal(
    pf.formatSafeRpcError(new pf.PreflightRpcError('network', { networkCode: 'UND_ERR_SOCKET' })),
    'RPC request failed (UND_ERR_SOCKET)');
  assert.equal(
    pf.formatSafeRpcError(new pf.PreflightRpcError('timeout')),
    'RPC request failed (timeout)');

  const secretRpc = 'https://errorcreduser:errorcredpass@example.invalid:8443/' +
    'v2/secret-path-token-99?api_key=secret-query-99#errorfragsecret';
  for (const echoedSecret of ['/v2/secret-path-token-99', 'api_key=secret-query-99']) {
    const r = await runRpcProbe(t, async () => {
      throw new Error(echoedSecret);
    }, secretRpc);
    assert.equal(r.ok, false);
    const chain = r.checks.find((c) => c.id === 'rpc-chain');
    assert.equal(chain.status, 'FAIL');
    assert.match(chain.detail, /RPC request failed/);
    assert.match(chain.detail, /https:\/\/example\.invalid:8443/);
    const serialized = JSON.stringify(r) + '\n' + pf.formatReport(r);
    for (const leak of [secretRpc, 'errorcreduser', 'errorcredpass', 'secret-path-token-99',
      'api_key', 'secret-query-99', 'errorfragsecret', echoedSecret]) {
      assert.ok(!serialized.includes(leak), 'report leaked ' + leak);
    }
  }
});

test('PREF 21: unsupported .env assignments fail env syntax and suppress commands', async (t) => {
  const dir = tmpRepo(t, {
    '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n',
    '.env': 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\nSHELLOPTS=x\n'
  });
  const r = await pf.runPreflight({
    cwd: dir,
    env: {},
    spawn: spawnOk(),
    fetchImpl: fakeFetch(GOOD_NET)
  });
  assert.equal(r.ok, false);
  const syntax = r.checks.find((c) => c.id === 'env-syntax');
  assert.equal(syntax.status, 'FAIL');
  assert.match(syntax.detail, /unsupported variable assignments/);
  assert.match(syntax.detail, /QDAY_PRIVATE_KEY, QDAY_TUSD8 and QDAY_RPC_URL/);
  assertNoCommands(r);
});

test('PREF 22: a NUL byte inside a quoted .env value fails env syntax', async (t) => {
  const dir = tmpRepo(t, {
    '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n',
    '.env': 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\n' +
      'QDAY_RPC_URL="https://example.invalid/\u0000"\n'
  });
  const r = await pf.runPreflight({
    cwd: dir,
    env: {},
    spawn: spawnOk(),
    fetchImpl: fakeFetch(GOOD_NET)
  });
  assert.equal(r.ok, false);
  const syntax = r.checks.find((c) => c.id === 'env-syntax');
  assert.equal(syntax.status, 'FAIL');
  assert.match(syntax.detail, /NUL byte/);
  assertNoCommands(r);
});

test('PREF 23: U+0085 inside a quoted value or comment fails env syntax', async (t) => {
  const valueText = 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\n' +
    'QDAY_RPC_URL="https://example.invalid/\u0085"\n';
  const commentText = 'QDAY_PRIVATE_KEY=' + DEV_KEY + '\n' +
    '# rpc note \u0085\n';
  for (const [label, text] of [['quoted value', valueText], ['comment', commentText]]) {
    const errors = pf.validateEnvText(text);
    assert.ok(errors.some((e) => e.reason.includes('non-shell whitespace U+0085')), label);
  }
  const dir = tmpRepo(t, {
    '.env.example': 'QDAY_PRIVATE_KEY=paste-here\n',
    '.env': commentText
  });
  const r = await pf.runPreflight({
    cwd: dir,
    env: {},
    spawn: spawnOk(),
    fetchImpl: fakeFetch(GOOD_NET)
  });
  assert.equal(r.ok, false);
  const syntax = r.checks.find((c) => c.id === 'env-syntax');
  assert.equal(syntax.status, 'FAIL');
  assert.match(syntax.detail, /non-shell whitespace/);
  assertNoCommands(r);
});

test('PREF 24: a JSON-RPC error code comes only from the payload error object', async (t) => {
  const payload = {
    jsonrpc: '2.0',
    id: 1,
    error: {
      code: -32000,
      message: 'HTTP 401 at /v2/secret-path?api_key=secret-99'
    }
  };
  const r = await runRpcProbe(t, async () => ({
    ok: true,
    status: 200,
    json: async () => payload
  }));
  assert.equal(r.ok, false);
  const chain = r.checks.find((c) => c.id === 'rpc-chain');
  assert.equal(chain.status, 'FAIL');
  assert.match(chain.detail, /RPC call failed \(JSON-RPC code -32000\)/);
  assert.doesNotMatch(chain.detail, /HTTP 401/);
  for (const output of bothReports(r)) {
    assert.match(output, /JSON-RPC code -32000/);
    assert.doesNotMatch(output, /HTTP 401/);
    assert.ok(!output.includes('secret-path'), 'report leaked the upstream path');
    assert.ok(!output.includes('secret-99'), 'report leaked the upstream query secret');
  }
  assertNoCommands(r);
});

test('PREF 25: a non-2xx failure reports only the response status field', async (t) => {
  let bodyReads = 0;
  const r = await runRpcProbe(t, async () => ({
    ok: false,
    status: 503,
    json: async () => {
      bodyReads++;
      return { error: { code: -32001, message: 'HTTP 999 body secret-path secret-99' } };
    }
  }));
  assert.equal(bodyReads, 0, 'non-2xx response bodies must not be read');
  assert.equal(r.ok, false);
  const chain = r.checks.find((c) => c.id === 'rpc-chain');
  assert.equal(chain.status, 'FAIL');
  assert.match(chain.detail, /RPC request failed \(HTTP 503\)/);
  assert.doesNotMatch(chain.detail, /HTTP 999/);
  for (const output of bothReports(r)) {
    assert.match(output, /HTTP 503/);
    assert.doesNotMatch(output, /HTTP 999/);
    assert.ok(!output.includes('secret-path'), 'report leaked the upstream path');
    assert.ok(!output.includes('secret-99'), 'report leaked the upstream query secret');
  }
  assertNoCommands(r);
});

test('PREF 26: timeout and abort names never become JSON-RPC codes', async (t) => {
  const timeoutErr = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  assert.equal(timeoutErr.code, 23);
  const abortErr = new DOMException('The operation was aborted', 'AbortError');
  const timeoutCause = new Error('outer timeout detail that must not be reported');
  timeoutCause.cause = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  const abortCause = new Error('outer abort detail that must not be reported');
  abortCause.cause = new DOMException('The operation was aborted', 'AbortError');
  const cases = [
    ['TimeoutError', timeoutErr, null],
    ['AbortError', abortErr, null],
    ['TimeoutError cause', timeoutCause, 'outer timeout detail'],
    ['AbortError cause', abortCause, 'outer abort detail']
  ];
  for (const [label, err, suppressed] of cases) {
    const r = await runRpcProbe(t, async () => {
      throw err;
    });
    assert.equal(r.ok, false, label);
    const chain = r.checks.find((c) => c.id === 'rpc-chain');
    assert.equal(chain.status, 'FAIL', label);
    assert.match(chain.detail, /RPC request failed \(timeout\)/, label);
    assert.doesNotMatch(chain.detail, /JSON-RPC code 23/, label);
    for (const output of bothReports(r)) {
      assert.match(output, /RPC request failed \(timeout\)/, label);
      assert.doesNotMatch(output, /JSON-RPC code 23/, label);
      if (suppressed) assert.ok(!output.includes(suppressed), label + ' leaked wrapper text');
    }
    assertNoCommands(r);
  }
});

test('PREF 27: arbitrary fallback errors emit fixed text without HTTP digits or secrets', async (t) => {
  const r = await runRpcProbe(t, async () => {
    throw new Error('HTTP 401 /v2/secret-path');
  });
  assert.equal(r.ok, false);
  const chain = r.checks.find((c) => c.id === 'rpc-chain');
  assert.equal(chain.status, 'FAIL');
  assert.equal(chain.detail,
    'chainId probe failed: RPC request failed at https://example.invalid');
  for (const output of bothReports(r)) {
    assert.match(output, /RPC request failed/);
    assert.doesNotMatch(output, /HTTP 401/);
    assert.ok(!output.includes('secret-path'), 'report leaked the upstream path');
    assert.ok(!output.includes('secret-99'), 'report leaked the upstream query secret');
  }
  assertNoCommands(r);
});

test('PREF 28: a frozen block number is not readiness evidence', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(Object.assign({}, GOOD_NET, { 'eth_blockNumber': async () => '0x3c144b' })),
    blockPollMs: 1,
    blockPollAttempts: 3
  });
  const block = r.checks.find((c) => c.id === 'rpc-block');
  assert.equal(block.status, 'FAIL');
  assert.match(block.detail, /did not advance/);
  assert.equal(r.ok, false);
  assertNoCommands(r);
});

test('PREF 29: a syntactically valid token override is not the contest-pinned token', async (t) => {
  const override = '0x' + '11'.repeat(20);
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY, QDAY_TUSD8: override },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(GOOD_NET)
  });
  const token = r.checks.find((c) => c.id === 'token');
  assert.equal(token.status, 'FAIL');
  assert.match(token.detail, /not the official contest tUSD8 token/);
  assert.equal(r.ok, false);
  assertNoCommands(r);
});

test('PREF 30: creation gas estimation failure is fatal and fixed-text', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(Object.assign({}, GOOD_NET, {
      'eth_estimateGas': async () => new Error('upstream secret estimation detail')
    }))
  });
  const gas = r.checks.find((c) => c.id === 'deploy-gas');
  assert.equal(gas.status, 'FAIL');
  assert.match(gas.detail, /creation gas estimation failed: RPC request failed/);
  assert.ok(!gas.detail.includes('upstream secret'));
  assert.equal(r.ok, false);
  assertNoCommands(r);
});

test('PREF 30B: a zero creation estimate is unusable and suppresses deploy commands', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(Object.assign({}, GOOD_NET, {
      'eth_estimateGas': async () => '0x0'
    }))
  });
  const gas = r.checks.find((c) => c.id === 'deploy-gas');
  assert.equal(gas.status, 'FAIL');
  assert.match(gas.detail, /creation gas estimate is invalid or unusable/);
  assert.equal(r.ok, false);
  assertNoCommands(r);
});

test('PREF 31: positive but insufficient gas money fails the deployment fee check', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(Object.assign({}, GOOD_NET, { 'eth_getBalance': async () => '0x1' }))
  });
  assert.equal(r.checks.find((c) => c.id === 'balance').status, 'PASS');
  const gas = r.checks.find((c) => c.id === 'deploy-gas');
  assert.equal(gas.status, 'FAIL');
  assert.match(gas.detail, /exceeds deployer balance/);
  assert.equal(r.ok, false);
  assertNoCommands(r);
});

test('PREF 32: creation estimation uses the artifact bytecode and resolved constructor token', async (t) => {
  const dir = tmpRepo(t, { '.env.example': 'x\n' });
  let seenTx = null;
  const net = Object.assign({}, GOOD_NET, {
    'eth_estimateGas': async (params) => {
      seenTx = params[0];
      return '0xf4240';
    }
  });
  const r = await pf.runPreflight({
    cwd: dir,
    env: { QDAY_PRIVATE_KEY: DEV_KEY },
    spawn: spawnOk(),
    fetchImpl: fakeFetch(net)
  });
  assert.equal(r.ok, true);
  assert.ok(seenTx, 'estimateGas was not called');
  assert.equal(seenTx.from, DEV_ADDR);
  assert.ok(seenTx.data.startsWith('0x6000'), 'artifact bytecode missing');
  assert.ok(seenTx.data.endsWith(TUSD8.slice(2).toLowerCase().padStart(64, '0')), 'constructor token mismatch');
});
