// serve.mjs - zero-dependency static dev server for PQ PayGuard public assets.
// `npm run dev` (default 5173) or `--port N` / `--port 0` for ephemeral.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPublicAssetServer } from './lib/public-server.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const portIdx = process.argv.indexOf('--port');
const port = portIdx >= 0 ? Number(process.argv[portIdx + 1]) : Number(process.env.PORT || 5173);

const server = createPublicAssetServer(root);

server.listen(port, '127.0.0.1', () => {
  const actual = server.address().port;
  console.log(`PQ PayGuard dev server: http://localhost:${actual}/`);
  console.log(`PORT=${actual}`);
});
