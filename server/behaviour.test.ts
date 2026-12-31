import assert from 'node:assert/strict';
import { test } from 'node:test';
import { api } from './api.ts';
import { assessDay, behaviour, changed, checkBehaviour, dayStart, expect, limitFor, replay, setAlerts, shiftDay, unexpect, validKey } from './behaviour.ts';
import { openDb, saveFlows, setMeta, type Db } from './db.ts';
import type { Flow } from './flow.ts';

const H = 3_600_000, TODAY = dayStart(1_800_000_000_000), NOW = TODAY + 20 * H;
let id = 0;
const flow = (o: Partial<Flow>): Flow => ({
  id: String(++id), time: TODAY + 12 * H, duration: 0, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'TCP', port: 443, service: null,
  device: 'cam', device_name: 'Camera', device_ip: null, device_network: null, remote_ip: '93.184.216.34', remote_name: null, domain: 'cam.example.com', site: 'example.com', country: 'US',
  app: null, bytes: 0, up: 1_000_000, policy: null, policy_type: null, threat: null, threat_category: null, ...o,
});
// A camera that has done the same thing every day.
function steady(days = 20, extra: (day: number) => Partial<Flow>[] = () => []): Db {
  const db = openDb(':memory:');
  setMeta(db, 'uploads_since', 0);
  const wan = db.prepare('INSERT INTO wan VALUES (?, ?, ?, ?, ?)');
  const rows: Flow[] = [];
  db.exec('BEGIN');
  for (let i = days; i >= 1; i--) {
    const start = shiftDay(TODAY, -i);
    for (let m = 0; m < 1380; m++) wan.run(start + m * 60_000, 'ok', null, null, null);
    for (const h of [9, 12, 15]) rows.push(flow({ time: start + h * H, count: 10 }));
    rows.push(...extra(i).map((o) => flow({ time: start + 12 * H, ...o })));
  }
  db.exec('COMMIT');
  saveFlows(db, rows);
  return db;
}
const today = (db: Db, ...rows: Partial<Flow>[]) => { saveFlows(db, rows.map(flow)); return assessDay(db, TODAY, NOW).find((a) => a.device === 'cam')!; };
const keys = (a: { signals: { key: string }[] }) => a.signals.map((s) => s.key);

test('says nothing about an ordinary day', () => {
  const a = today(steady(), { count: 12 }, { time: TODAY + 9 * H, count: 11 });
  assert.deepEqual([a.learning, a.steady, a.signals], [0, true, []]);
});

test('waits until it has watched a device for two weeks', () => {
  const a = today(steady(10), { country: 'BR' });
  assert.deepEqual([a.learning, a.signals.length], [4, 0]);
});

test('days the dashboard was mostly off do not count as watched', () => {
  const db = steady(20);
  db.prepare('DELETE FROM wan WHERE time < ?').run(shiftDay(TODAY, -5));
  assert.equal(today(db, { country: 'BR' }).learning, 9);
});

test('flags a new country, port and large upload together', () => {
  const a = today(steady(), { country: 'BR', port: 8080, up: 400_000_000, remote_ip: '200.1.1.1', domain: null, site: null });
  assert.deepEqual(keys(a).sort(), ['country:BR', 'port:TCP/8080', 'up']);
  assert.equal(a.score, 6);
  assert.match(a.signals.find((s) => s.key === 'up')!.text, /sent 400 MB, about 133 times its usual/);
});

test('flags risky services, odd hours and bursts of blocks', () => {
  const a = today(steady(), { port: 23 }, { time: TODAY + 2 * H, count: 20 }, { action: 'blocked', count: 80 });
  assert.deepEqual(keys(a).sort(), ['blocked', 'hour:2', 'port:TCP/23']);
});

test('one new website is not a signal, many are', () => {
  assert.deepEqual(keys(today(steady(), { site: 'new.example' })), []);
  assert.deepEqual(keys(today(steady(), ...Array.from({ length: 20 }, (_, i) => ({ site: `s${i}.example` })))), ['destinations']);
});

test('small amounts never count as a jump', () => {
  assert.deepEqual(keys(today(steady(), { up: 40_000_000 })), []);
  assert.equal(limitFor('up', [1, 1, 1]), undefined);
  assert.equal(limitFor('up', Array(10).fill(100e6))!.limit, 300e6);
});

test('everyday ports are ignored and random ones count once', () => {
  assert.deepEqual(keys(today(steady(), { protocol: 'UDP', port: 443 }, { port: 80 }, { protocol: 'UDP', port: 123 })), []);
  const a = today(steady(), ...[3927, 8353, 4633, 50123].map((port) => ({ protocol: 'UDP', port })));
  assert.deepEqual([keys(a), a.score], [['port:UDP/high port'], 2]);
});

test('a device that always does new things is not judged on novelty', () => {
  const many = ['FR', 'DE', 'NL', 'PL', 'SE', 'NO', 'FI', 'DK', 'ES', 'IT', 'PT', 'GR', 'CZ', 'AT', 'CH', 'BE', 'IE', 'HU', 'RO', 'BG'];
  assert.deepEqual(keys(today(steady(20, (i) => [{ country: many[i - 1]!, port: 1000 + i }]), { country: 'BR', port: 8080 })), []);
});

test('a country the household already uses counts for less', () => {
  const others = (_: number) => ['a', 'b', 'c'].map((device) => ({ device, country: 'BR' }));
  assert.equal(today(steady(20, others), { country: 'BR' }).score, 1);
  assert.equal(today(steady(), { country: 'BR' }).score, 2);
});

test('expected behaviour stops counting, unless it grows far beyond what was agreed', () => {
  const db = steady();
  expect(db, 'cam', 'up', 200_000_000); expect(db, 'cam', 'country:BR', 1);
  const a = today(db, { country: 'BR', up: 300_000_000 });
  assert.deepEqual([a.score, a.signals.every((s) => s.expected)], [0, true]);
  assert.equal(today(db, { up: 300_000_000 }).score, 2);
  unexpect(db, 'cam', 'country:BR');
  assert.equal(assessDay(db, TODAY, NOW)[0]!.score, 4);
});

test('raises nothing while off, then one alert a day that returns only for something new', () => {
  const db = steady(), alerts = () => db.prepare("SELECT title, dismissed, detail FROM alerts WHERE kind = 'behaviour'").all() as any[];
  today(db, { country: 'BR' });
  checkBehaviour(db, NOW);
  assert.equal(alerts().length, 0);
  setAlerts(db, true);
  checkBehaviour(db, NOW); checkBehaviour(db, NOW);
  assert.equal(alerts().length, 1);
  assert.match(alerts()[0].detail, /First contact with Brazil/);
  db.exec('UPDATE alerts SET dismissed = 1');
  checkBehaviour(db, NOW);
  assert.equal(alerts()[0].dismissed, 1);
  today(db, { port: 23 });
  checkBehaviour(db, NOW);
  assert.deepEqual([alerts().length, alerts()[0].dismissed], [1, 0]);
});

test('replay matches the live check and raises no alerts', () => {
  const db = steady(25);
  today(db, { country: 'BR' });
  const { found } = replay(db, NOW, 5);
  assert.deepEqual(found.map((a) => [a.day, keys(a)]), [[TODAY, ['country:BR']]]);
  assert.equal((db.prepare('SELECT count(*) n FROM alerts').get() as any).n, 0);
});

test('behaviour and profile pages work with and without history', () => {
  const get = (db: Db, path: string, q = '') => api(db, path, new URLSearchParams(q), NOW) as any;
  const empty = openDb(':memory:');
  assert.equal(get(empty, '/api/behaviour').enabled, false);
  assert.equal(get(empty, '/api/profile', 'device=x').learning, 14);
  assert.throws(() => get(empty, '/api/profile'));
  const db = steady();
  today(db, { country: 'BR' });
  changed(db);
  assert.equal(behaviour(db, NOW).found[0]!.alert, true);
  const p = get(db, '/api/profile', 'device=cam');
  assert.deepEqual([p.countries[0].label, p.today.connections, p.signals.length, p.days.length], ['US', 1, 1, 31]);
});

test('only accepts behaviour it knows', () => {
  for (const k of ['up', 'country:BR', 'port:TCP/8080', 'port:UDP/high port', 'hour:3']) assert.ok(validKey(k), k);
  for (const k of ['', 'x', 'country:brazil', 'port:<b>']) assert.ok(!validKey(k), k);
});

test('adds the new columns to an older database', async () => {
  const { mkdtempSync, rmSync } = await import('node:fs'), { tmpdir } = await import('node:os'), { join } = await import('node:path'), { DatabaseSync } = await import('node:sqlite');
  const dir = mkdtempSync(join(tmpdir(), 'dash-'));
  try {
    let db = openDb(dir);
    db.exec('ALTER TABLE flows DROP COLUMN up; ALTER TABLE alerts DROP COLUMN device; ALTER TABLE alerts DROP COLUMN signals'); db.close();
    const old = new DatabaseSync(join(dir, 'history.db'));
    old.exec("INSERT INTO alerts (id, title) VALUES ('kept', 'Old alert')"); old.close();
    db = openDb(dir);
    saveFlows(db, [flow({ up: 5 })]);
    assert.equal((db.prepare('SELECT up FROM flows').get() as any).up, 5);
    assert.equal((db.prepare('SELECT title FROM alerts').get() as any).title, 'Old alert');
    db.close();
  } finally { rmSync(dir, { recursive: true }); }
});
