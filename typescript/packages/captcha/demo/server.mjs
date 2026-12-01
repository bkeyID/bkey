import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, resolve, extname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSiteverifyExample } from './siteverify-server.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.map': 'application/json' };
export function createDemoServer(env = process.env) {
  const siteverify = createSiteverifyExample(env);
  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      if (url.pathname.startsWith('/demo/api/siteverify/')) {
        await siteverify(req, res, url.pathname);
        return;
      }
      const path = resolve(root, '.' + (url.pathname === '/' ? '/demo/index.html' : decodeURIComponent(url.pathname)));
      const contentType = types[extname(path)];
      if (!contentType || !['demo', 'dist'].some(dir => path.startsWith(resolve(root, dir) + sep))) {
        res.writeHead(404).end();
        return;
      }
      const body = await readFile(path);
      res.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-store' }).end(body);
    } catch {
      res.writeHead(404).end('Not found');
    }
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createDemoServer();
  server.listen(Number(process.env.PORT ?? 4173), '127.0.0.1', () => {
    console.log(`Bkey CAPTCHA demo: http://127.0.0.1:${server.address().port}`);
  });
}
