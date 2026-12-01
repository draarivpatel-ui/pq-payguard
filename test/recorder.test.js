'use strict';

/* Recorder scratch-directory ownership tests. */

const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, mkdirSync, writeFileSync, existsSync, readdirSync, rmSync } = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { spawnSync } = require('node:child_process');

const ROOT = join(__dirname, '..');

test('REC 01: scratch creation makes a unique owned child and cleanup removes only it', async (t) => {
  const rec = await import('../scripts/record-demo.mjs');
  const parent = mkdtempSync(join(tmpdir(), 'pqpg-parent-'));
  t.after(() => rmSync(parent, { recursive: true, force: true }));
  writeFileSync(join(parent, 'caller-owned.txt'), 'keep');
  const a = rec.createScratchDir(parent);
  const b = rec.createScratchDir(parent);
  assert.notEqual(a, b);
  assert.ok(a.startsWith(parent));
  assert.match(a, /pqpayguard-demo-/);
  writeFileSync(join(a, 'scratch-file.txt'), 'delete');
  rec.cleanupScratchDir(a);
  assert.equal(existsSync(a), false);
  assert.equal(existsSync(join(parent, 'caller-owned.txt')), true);
  assert.throws(() => rec.cleanupScratchDir(parent), /non-scratch/);
  rmSync(b, { recursive: true, force: true });
});

test('REC 02: usage output never creates or removes scratch under the configured parent', async (t) => {
  const parent = mkdtempSync(join(tmpdir(), 'pqpg-usage-parent-'));
  t.after(() => rmSync(parent, { recursive: true, force: true }));
  writeFileSync(join(parent, 'keep.txt'), 'keep');
  const before = readdirSync(parent).sort();
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'record-demo.mjs')], {
    cwd: ROOT,
    env: Object.assign({}, process.env, { PQPAYGUARD_DEMO_TMP: parent }),
    encoding: 'utf8'
  });
  assert.equal(r.status, 2);
  assert.match(r.stdout, /usage: node scripts\/record-demo\.mjs/);
  assert.deepEqual(readdirSync(parent).sort(), before);
  assert.equal(existsSync(join(parent, 'keep.txt')), true);
});
