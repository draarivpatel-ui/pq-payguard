'use strict';

/* Public asset server allowlist and real-path containment tests. */

const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { spawn } = require('node:child_process');

const ROOT = join(__dirname, '..');

let pub;
test.before(async () => {
  pub = await import('../scripts/lib/public-server.mjs');
});

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return server.address().port;
}

test('STATIC 01: only public demo assets are served', async (t) => {
  const server = pub.createPublicAssetServer(ROOT);
  t.after(() => server.close());
  const port = await listen(server);
  const get = async (path) => fetch('http://127.0.0.1:' + port + path);
  for (const path of ['/', '/index.html', '/styles.css', '/favicon.svg', '/src/sim.js', '/src/workbench.js']) {
    const r = await get(path);
    assert.equal(r.status, 200, path);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    await r.arrayBuffer();
  }
  for (const path of [
    '/.env', '/.git/config', '/scripts/serve.mjs', '/scripts/deploy-qday.mjs',
    '/contracts/PQPayGuardEscrow.sol', '/README.md', '/package.json', '/test/sim.test.js',
    '/demo/steps.json', '/src/../scripts/serve.mjs', '/%2e%2e/package.json',
    '/..%2fpackage.json', '/src%2f..%2fcontracts%2FPQPayGuardEscrow.sol'
  ]) {
    const r = await get(path);
    assert.equal(r.status, 403, path);
    assert.equal(await r.text(), 'forbidden');
  }
});

test('STATIC 02: symlinked public names cannot escape the real root', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'pqpg-static-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'secret.txt'), 'private');
  symlinkSync(join(dir, 'secret.txt'), join(dir, 'src', 'keccak.js'));
  assert.equal(pub.resolvePublicAsset(dir, '/src/keccak.js'), null);
});

test('STATIC 03: serve.mjs child process applies the same private-file denylist', async (t) => {
  const child = spawn(process.execPath, [join(ROOT, 'scripts', 'serve.mjs'), '--port', '0'], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  t.after(() => { try { child.kill('SIGKILL'); } catch {} });
  let out = '';
  const port = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('serve timeout: ' + out)), 5000);
    child.stdout.on('data', (d) => {
      out += String(d);
      const m = out.match(/PORT=(\d+)/);
      if (m) { clearTimeout(timer); resolve(Number(m[1])); }
    });
    child.once('exit', (code) => reject(new Error('serve exited ' + code + ': ' + out)));
  });
  const base = 'http://127.0.0.1:' + port;
  assert.equal((await fetch(base + '/')).status, 200);
  assert.equal((await fetch(base + '/scripts/serve.mjs')).status, 403);
  assert.equal((await fetch(base + '/.env')).status, 403);
});

test('STATIC 04: browser-check uses the shared allowlist server', async () => {
  const src = require('node:fs').readFileSync(join(ROOT, 'scripts', 'browser-check.mjs'), 'utf8');
  assert.match(src, /createPublicAssetServer/);
  assert.doesNotMatch(src, /path\.join\(ROOT, p\)/);
});
