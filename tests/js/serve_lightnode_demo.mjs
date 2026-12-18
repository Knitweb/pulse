// Local stand-in for a pulse relay + feed, for trying web/lightnode.html offline
// and for the headless two-tab check. Serves web/ as static files, the fixture
// feed under /feed/, and a pulse-compatible mailbox relay (send only) under
// /api/relay/. GET /_frames lists what the light node published.
//   node tests/js/serve_lightnode_demo.mjs [port]
//   open http://127.0.0.1:8799/lightnode.html?relay=http://127.0.0.1:8799/api/relay/&feed=http://127.0.0.1:8799/feed/
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const port = Number(process.argv[2] || 8799);
const frames = [];
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript',
  '.css': 'text/css', '.json': 'application/json', '.jsonl': 'text/plain; charset=utf-8' };
const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type' };

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
  if (url.pathname === '/api/relay/send' && req.method === 'POST') {
    let body = ''; for await (const c of req) body += c;
    try { const b = JSON.parse(body); frames.push({ mailbox: b.mailbox, from: b.from ?? null, frame: b.frame }); }
    catch { res.writeHead(400, cors); return res.end('{"ok":false}'); }
    res.writeHead(200, { ...cors, 'Content-Type': 'application/json' }); return res.end('{"ok":true}');
  }
  if (url.pathname === '/_frames') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(frames)); }
  const rel = url.pathname.startsWith('/feed/') ? join('tests/fixtures/lightnode_feed', url.pathname.slice(6))
    : join('web', url.pathname === '/' ? 'lightnode.html' : url.pathname);
  const file = normalize(join(ROOT, rel));
  if (!file.startsWith(ROOT)) { res.writeHead(403); return res.end(); }
  try {
    const data = await readFile(file);
    res.writeHead(200, { ...cors, 'Content-Type': TYPES[extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(data);
  } catch { res.writeHead(404); res.end('not found'); }
}).listen(port, '127.0.0.1', () => console.log(`light node demo on http://127.0.0.1:${port}/lightnode.html`));
