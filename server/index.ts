import { setImmediate as breathe } from 'node:timers/promises';
import { createServer } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import { api, BadRequest } from './api.ts';
import { watch } from './away.ts';
import { changed, expect, setAlerts, unexpect, validKey } from './behaviour.ts';
import { startCollector } from './collector.ts';
import { openDb } from './db.ts';
import { dataDir, requireConfig } from './gateway.ts';
import { dismiss, foldOldAlerts } from './threats.ts';

requireConfig();
const db = openDb(dataDir);
foldOldAlerts(db);
const dist = join(import.meta.dirname, '..', 'dist');
const password = process.env.DASHBOARD_PASSWORD ?? '';
const port = Number(process.env.PORT) || 8080;
const bind = process.env.BIND ?? '127.0.0.1';
if (!password && !['127.0.0.1', '::1', 'localhost'].includes(bind)) {
  console.error('Set DASHBOARD_PASSWORD: other machines will be able to reach this dashboard.');
  process.exit(1);
}
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };
const digest = (s: string) => createHash('sha256').update(s).digest();

function allowed(header = '') {
  if (!password) return true;
  const given = Buffer.from(header.replace(/^Basic /i, ''), 'base64').toString();
  return timingSafeEqual(digest(given.slice(given.indexOf(':') + 1)), digest(password));
}

let turn: Promise<unknown> = Promise.resolve();
const server = createServer(async (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  const json = (status: number, body: unknown) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
  };
  try {
    const url = new URL(req.url ?? '/', 'http://x');
    if (url.pathname === '/healthz') return json(200, { ok: true });
    if (!allowed(req.headers.authorization)) {
      res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Security dashboard"' });
      return res.end('Password required');
    }
    // A custom header can't be sent by another website without permission.
    if (req.method === 'POST' && !req.headers['x-dashboard']) return json(403, { error: 'Not allowed' });
    if (req.method === 'POST' && url.pathname === '/api/dismiss') {
      dismiss(db, url.searchParams.get('id'));
      return json(200, { ok: true });
    }
    if (req.method === 'POST' && (url.pathname === '/api/expect' || url.pathname === '/api/unexpect')) {
      const device = url.searchParams.get('device') ?? '', key = url.searchParams.get('key') ?? '', value = Number(url.searchParams.get('value') ?? 1);
      if (!device || device.length > 64 || !validKey(key) || !Number.isFinite(value) || value < 0) return json(400, { error: 'Unknown behaviour' });
      if (url.pathname === '/api/expect') expect(db, device, key, value); else unexpect(db, device, key);
      changed(db);
      return json(200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/api/watch') {
      const ok = watch(db, url.searchParams.get('device') ?? '', Number(url.searchParams.get('minutes') ?? NaN));
      return ok ? json(200, { ok }) : json(400, { error: 'Unknown device or time' });
    }
    if (req.method === 'POST' && url.pathname === '/api/behaviour-alerts') {
      setAlerts(db, url.searchParams.get('on') === '1');
      changed(db);
      return json(200, { ok: true });
    }
    if (req.method !== 'GET') return json(405, { error: 'Not allowed' });
    if (url.pathname.startsWith('/api/')) {
      // One at a time, with a pause between, so a page full of questions can't hold up reading the gateway.
      const answer = turn.catch(() => {}).then(() => breathe()).then(() => api(db, url.pathname, url.searchParams));
      turn = answer;
      const body = await answer;
      return body === undefined ? json(404, { error: 'Not found' }) : json(200, body);
    }
    const file = normalize(join(dist, decodeURIComponent(url.pathname === '/' ? '/index.html' : url.pathname)));
    if (!file.startsWith(dist + sep)) return json(404, { error: 'Not found' });
    const body = await readFile(file);
    res.writeHead(200, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream' });
    res.end(body);
  } catch (e: any) {
    if (e instanceof BadRequest) return json(400, { error: e.message });
    if (e.code === 'ENOENT' || e.code === 'EISDIR' || e instanceof URIError) return json(404, { error: 'Not found' });
    console.error(e);
    json(500, { error: 'Something went wrong; see the server log' });
  }
});
server.listen(port, bind, () => console.log(`Dashboard on http://${bind}:${port}${password ? '' : ' (no password set)'}`));
startCollector(db);
for (const signal of ['SIGTERM', 'SIGINT'] as const) process.on(signal, () => { db.close(); process.exit(0); });
