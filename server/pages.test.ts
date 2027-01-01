import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { api, BadRequest } from './api.ts';
import { openDb } from './db.ts';
import { openPages } from './pages.ts';

const add = (db: any, id: string) => db.prepare(`INSERT INTO flows (id, time, count, kind, direction, action, protocol, port, device, device_name, remote_ip, bytes, policy)
  VALUES (?, ?, 1, 'external', 'incoming', 'blocked', 'TCP', 22, 'aa:bb', 'Laptop', '203.0.113.9', 10, 'Test rule')`).run(id, Date.now() - 1000);

test('pages are worked out on their own thread, from what has just been recorded', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pages-')), db = openDb(dir), pages = openPages(dir);
  try {
    add(db, 'a');
    const security = async () => (await pages.ask('/api/security', 'range=24h') as any).policies;
    assert.deepEqual(await security(), (api(db, '/api/security', new URLSearchParams('range=24h')) as any).policies.map((r: any) => ({ ...r })));
    add(db, 'b');
    assert.equal((await security())[0].flows, 2);
    await assert.rejects(pages.ask('/api/security', 'range=5y'), BadRequest);
    assert.equal(await pages.ask('/api/nothing', ''), undefined);
    for (const p of ['overview', 'map', 'new', 'dns', 'devices', 'uploads', 'inbound', 'trends', 'behaviour', 'checkins', 'flows']) assert.ok(await pages.ask(`/api/${p}`, 'range=30d'), p);
  } finally { await pages.close(); db.close(); rmSync(dir, { recursive: true }); }
  await assert.rejects(pages.ask('/api/overview', ''));
});

test('the device list shows everything seen in the last 30 days, by its current name', () => {
  const db = openDb(':memory:');
  add(db, 'a');
  db.prepare("INSERT INTO flows (id, time, device, device_name) VALUES ('b', ?, 'cc:dd', 'Old name'), ('c', ?, 'ee:ff', 'Long gone')").run(Date.now() - 1000, Date.now() - 40 * 86_400_000);
  db.prepare("INSERT INTO devices (mac, name) VALUES ('cc:dd', 'Camera')").run();
  assert.deepEqual((api(db, '/api/status', new URLSearchParams()) as any).devices.map((d: any) => [d.id, d.name]), [['cc:dd', 'Camera'], ['aa:bb', 'Laptop']]);
});
