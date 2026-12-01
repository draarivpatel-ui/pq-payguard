/*
 * Public asset allowlist shared by the demo server and browser harness.
 * Only the static page, its stylesheet, favicon and browser modules are
 * served. Project configuration, contracts, scripts, docs, tests and Git
 * metadata are never public assets.
 */
import http from 'node:http';
import { createReadStream, statSync, realpathSync } from 'node:fs';
import { extname, join, normalize, relative, resolve, sep } from 'node:path';

export const PUBLIC_FILES = Object.freeze([
  'index.html',
  'styles.css',
  'favicon.svg',
  'src/keccak.js',
  'src/abi.js',
  'src/chain.js',
  'src/risk.js',
  'src/commit.js',
  'src/sim.js',
  'src/pqsig.js',
  'src/attacks.js',
  'src/compare.js',
  'src/receipt.js',
  'src/selftest.js',
  'src/rpc.js',
  'src/wallet.js',
  'src/ui.js',
  'src/workbench.js',
  'src/pipeline.js'
]);

const PUBLIC_SET = new Set(PUBLIC_FILES);

const MIME = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml'
});

function safeDecode(pathname) {
  try {
    return decodeURIComponent(pathname);
  } catch {
    return null;
  }
}

export function resolvePublicAsset(root, requestPath) {
  const decoded = safeDecode(String(requestPath || '/').split('?')[0]);
  if (decoded === null || decoded.includes('\0') || decoded.includes('\\')) return null;
  const name = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  const normalized = normalize(name).replace(/^([/\\])+/, '');
  if (!PUBLIC_SET.has(normalized)) return null;

  const rootReal = realpathSync(resolve(root));
  const candidate = join(rootReal, normalized);
  let fileReal;
  try {
    fileReal = realpathSync(candidate);
  } catch {
    return null;
  }
  const rel = relative(rootReal, fileReal);
  if (rel === '' || rel.startsWith('..') || rel.includes('..' + sep) || resolve(fileReal) !== fileReal) return null;
  if (rel !== normalized) return null;
  return fileReal;
}

export function publicAssetHandler(root) {
  return (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const file = resolvePublicAsset(root, url.pathname);
    if (!file) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end('forbidden');
      return;
    }
    let st;
    try {
      st = statSync(file);
    } catch {
      res.writeHead(404).end('not found');
      return;
    }
    if (!st.isFile()) {
      res.writeHead(404).end('not found');
      return;
    }
    res.writeHead(200, {
      'Content-Type': MIME[extname(file)] || 'application/octet-stream',
      'Content-Length': st.size,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    });
    createReadStream(file).pipe(res);
  };
}

export function createPublicAssetServer(root) {
  return http.createServer(publicAssetHandler(root));
}
