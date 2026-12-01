'use strict';

/*
 * Regression coverage for the documented compile command. The quick start
 * tells judges to run scripts/compile.mjs directly, so the test suite must
 * execute that same entry point rather than only testing forge indirectly.
 * Artifact facts are recomputed strictly from the Foundry JSON: exactly one
 * optional 0x prefix, even-length hex, no padding and no malformed bytes.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');

const K = require('../src/keccak.js');

const ROOT = join(__dirname, '..');

function strictArtifactBytes(objectHex, label) {
  if (typeof objectHex !== 'string') throw new TypeError(label + ' is not a hex string');
  let body = objectHex.trim();
  if (body.startsWith('0x') || body.startsWith('0X')) body = body.slice(2);
  if (!/^[0-9a-fA-F]+$/.test(body) || body.length % 2 !== 0) {
    throw new TypeError(label + ' must be nonempty even-length hex');
  }
  const out = new Uint8Array(body.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(body.substr(i * 2, 2), 16);
  return out;
}

function artifactFacts(name) {
  const artifact = join(ROOT, 'out', name + '.sol', name + '.json');
  const meta = JSON.parse(readFileSync(artifact, 'utf8'));
  const bytes = strictArtifactBytes(meta.bytecode.object, name + ' creation bytecode');
  return {
    bytes,
    hash: '0x' + K.bytesToHex(K.keccak256(bytes))
  };
}

test('COMPILE 01: documented compile command reports exact artifact bytes and digests', () => {
  const r = spawnSync(process.execPath, ['scripts/compile.mjs'], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 180000
  });
  assert.equal(r.status, 0,
    'compile command failed\nstdout:\n' + r.stdout + '\nstderr:\n' + r.stderr);
  assert.match(r.stdout, /artifacts written to out\//);

  const expected = {
    PQPayGuardEscrow: artifactFacts('PQPayGuardEscrow'),
    MockTUSD8: artifactFacts('MockTUSD8')
  };
  assert.equal(expected.PQPayGuardEscrow.bytes.length, 7062);
  assert.equal(expected.MockTUSD8.bytes.length, 1336);

  for (const name of ['PQPayGuardEscrow', 'MockTUSD8']) {
    const line = new RegExp('^' + name + '\\s+bytecode\\s+(\\d+) B\\s+keccak (0x[0-9a-f]{64})$', 'm').exec(r.stdout);
    assert.ok(line, 'missing compile output line for ' + name + '\n' + r.stdout);
    assert.equal(Number(line[1]), expected[name].bytes.length, name + ' byte count');
    assert.equal(line[2], expected[name].hash, name + ' Keccak-256 digest');
  }
});
