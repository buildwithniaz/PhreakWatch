// Serves the demo page on this computer only. Nothing outside the listed folders can be read.

import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { UserError } from './files.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const OPEN = ['app', 'src', 'samples'].map((folder) => resolve(ROOT, folder) + sep);
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8', '.json': 'application/json', '.gz': 'application/gzip',
};

function fileFor(url) {
  const { pathname } = new URL(url, 'http://localhost');
  if (pathname === '/' || pathname === '/index.html') return resolve(ROOT, 'index.html');
  const file = resolve(ROOT, `.${decodeURIComponent(pathname)}`);
  return OPEN.some((folder) => file.startsWith(folder)) ? file : undefined;
}

/** Returns { url, stop } once the server runs. */
export function serve(port, host = '127.0.0.1') {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new UserError('--port must be a number from 0 to 65535.');
  const server = createServer(async (request, response) => {
    try {
      const file = fileFor(request.url);
      const body = file && await readFile(file);
      response.writeHead(body ? 200 : 404, { 'content-type': TYPES[extname(file ?? '')] ?? 'application/octet-stream', 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff' });
      response.end(body || 'Not found');
    } catch {
      response.writeHead(404).end('Not found');
    }
  });
  return new Promise((done, fail) => {
    server.on('error', (error) => fail(new UserError(error.code === 'EADDRINUSE' ? `Port ${port} is in use. Try: phreakwatch demo --port ${port + 1}` : error.message)));
    server.listen(port, host, () => done({ url: `http://${host}:${server.address().port}/`, stop: () => server.close() }));
  });
}
