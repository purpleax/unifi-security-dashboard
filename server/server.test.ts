import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { api, BadRequest, RANGES } from './api.ts';
import { ANSWER_LIMIT, liveSince, publish, readFlows, saveDevices, saveWan } from './collector.ts';
import { FLOW_COLUMNS, openDb, saveFlows } from './db.ts';
import { fillTemplate, siteOf, toRow } from './flow.ts';

const NOW = 1_800_000_000_000, H = 3_600_000;
const laptop = { ip: '192.168.1.20', mac: 'aa', client_name: 'Laptop', network_name: 'LAN', port: 5000 };
const raw = (o: any = {}) => ({
  id: 'x', time: NOW - 1000, action: 'allowed', direction: 'outgoing', risk: 'low', protocol: 'TCP', count: 1, service: 'OTHER',
  traffic_data: { bytes_total: 100 }, policies: [], ...o,
  source: { ...laptop, ...o.source }, destination: { ip: '93.184.216.34', port: 443, region: 'US', domains: [], ...o.destination },
});
const get = (db: any, path: string, q = '') => api(db, path, new URLSearchParams(q), NOW) as any;

test('groups domains by site', () => {
  assert.equal(siteOf('a.b.example.com'), 'example.com');
  assert.equal(siteOf('www.bbc.co.uk'), 'bbc.co.uk');
  assert.equal(siteOf('t.co'), 't.co');
});

test('sees flows from the local device side', () => {
  assert.equal(toRow(raw())!.kind, 'external');
  const inbound = toRow(raw({ direction: 'incoming', action: 'blocked', source: { ip: '8.8.4.4', mac: undefined, client_name: undefined, region: 'RU' }, destination: { ...laptop, port: 22, region: undefined } }))!;
  assert.deepEqual([inbound.device, inbound.remote_ip, inbound.country, inbound.port, inbound.direction], ['aa', '8.8.4.4', 'RU', 22, 'incoming']);
  assert.equal(toRow(raw({ destination: { ip: '192.168.1.1', device_name: 'GW' } }))!.kind, 'gateway');
  assert.equal(toRow(raw({ destination: { ip: '192.168.2.9' } }))!.kind, 'local');
  assert.equal(toRow(raw({ destination: { ip: '239.255.255.250' } }))!.kind, 'multicast');
});

test('leaves out UniFi equipment, except blocked attempts', () => {
  assert.equal(toRow(raw({ source: { device_name: 'GW' } })), null);
  assert.ok(toRow(raw({ action: 'blocked', source: { device_name: 'GW' } })));
  assert.equal(toRow({}), null);
});

test('names an address from an earlier flow and marks it as inferred', () => {
  const db = openDb(':memory:');
  saveFlows(db, [toRow(raw({ id: '1', destination: { domains: ['api.example.com'] } }))!, toRow(raw({ id: '2', source: { mac: 'bb', client_name: 'TV' } }))!]);
  const { links } = get(db, '/api/map');
  assert.deepEqual(links.map((l: any) => [l.name, l.dest, l.inferred]).sort(), [['Laptop', 'example.com', 0], ['TV', 'example.com', 1]]);
  assert.equal(get(db, '/api/map', 'group=ip&device=bb').links.length, 1);
  assert.equal(get(db, '/api/destination', 'dest=example.com').devices.length, 2);
});

test('saving a flow twice does not double count it', () => {
  const db = openDb(':memory:');
  const row = toRow(raw())!;
  saveFlows(db, [row]); saveFlows(db, [{ ...row, bytes: 150 }]);
  assert.equal(get(db, '/api/overview').totals.connections, 1);
  assert.equal(get(db, '/api/flows').rows[0].bytes, 150);
});

test('only calls a destination new once the device has a day of history', () => {
  const db = openDb(':memory:');
  const at = (id: string, ago: number, ip: string) => toRow(raw({ id, time: NOW - ago, destination: { ip } }))!;
  saveFlows(db, [at('1', 48 * H, '1.1.1.1'), at('2', 47 * H, '2.2.2.2'), at('3', H, '3.3.3.3')]);
  assert.deepEqual(get(db, '/api/new', 'range=7d').rows.map((r: any) => r.dest), ['3.3.3.3']);
});

test('DNS view covers outside servers and the gateway', () => {
  const db = openDb(':memory:');
  saveFlows(db, [toRow(raw({ id: '1', destination: { ip: '8.8.8.8', port: 53 } }))!, toRow(raw({ id: '2', destination: { ip: '192.168.1.1', device_name: 'GW', port: 53 } }))!, toRow(raw({ id: '3' }))!]);
  assert.deepEqual(get(db, '/api/dns').rows.map((r: any) => r.kind).sort(), ['external', 'gateway']);
});

test('does not learn misleading names for public DNS servers', () => {
  const db = openDb(':memory:');
  saveFlows(db, [toRow(raw({ id: '1', destination: { ip: '8.8.8.8', domains: ['ping.example.com'] } }))!, toRow(raw({ id: '2', destination: { ip: '8.8.8.8', port: 53 } }))!]);
  const [row] = get(db, '/api/dns').rows;
  assert.equal(row.provider, 'Google DNS');
  assert.ok(!JSON.stringify(row).includes('ping.example.com'));
});

test('search treats wildcards as text, and bad filters are refused', () => {
  const db = openDb(':memory:');
  saveFlows(db, [toRow(raw())!]);
  assert.equal(get(db, '/api/flows', 'q=lap').rows.length, 1);
  assert.equal(get(db, '/api/flows', 'q=%25').rows.length, 0);
  assert.equal(get(db, '/api/flows', "q=' OR 1=1 --").rows.length, 0);
  assert.throws(() => get(db, '/api/flows', 'range=9y'), BadRequest);
  assert.throws(() => get(db, '/api/map', 'group=constructor'), BadRequest);
});

test('every endpoint works on an empty database, for every range', () => {
  const db = openDb(':memory:');
  for (const p of ['status', 'overview', 'map', 'destination', 'dns', 'new', 'devices', 'away', 'security', 'inbound', 'uploads', 'flows'])
    for (const r of Object.keys(RANGES)) assert.ok(get(db, `/api/${p}`, `range=${r}&device=aa`));
  assert.equal(get(db, '/api/nope'), undefined);
});

test('alerts on new devices, but not on the first load', () => {
  const db = openDb(':memory:');
  saveDevices(db, [{ mac: 'aa', name: 'Laptop' }, { mac: 'u', unifi_device: true }], [], NOW);
  assert.equal(get(db, '/api/status').alerts.length, 0);
  saveDevices(db, [{ mac: 'bb', name: 'Phone' }], [{ mac: 'aa', name: 'Laptop' }], NOW);
  assert.deepEqual(get(db, '/api/status').alerts.map((a: any) => a.title), ['New device: Phone']);
  assert.deepEqual(get(db, '/api/devices').rows.map((d: any) => [d.name, d.online]), [['Phone', 1], ['Laptop', 0]]);
});

test('alerts when the internet drops and returns, not when the gateway is briefly unreachable', () => {
  const db = openDb(':memory:');
  ['ok', 'unreachable', 'ok', 'error', 'error', 'ok'].forEach((s, i) => saveWan(db, NOW + i, s, null, null, null));
  assert.deepEqual(get(db, '/api/status').alerts.map((a: any) => a.title), ['Internet is back', 'Internet problem']);
});

test('fills event templates', () => {
  assert.equal(fillTemplate('From {SRC_IP} {X}', { SRC_IP: { name: '1.2.3.4' } }), 'From 1.2.3.4 X');
});

test('live feed only sends connections the page has not had yet', () => {
  const db = openDb(':memory:');
  const rows = [toRow(raw({ id: '1' }))!, toRow(raw({ id: '2', destination: { ip: '192.168.1.1', device_name: 'GW' } }))!];
  publish(saveFlows(db, rows)); publish(saveFlows(db, rows));
  const { seq, rows: got } = liveSince(0);
  assert.equal(got.length, 1);
  assert.equal(liveSince(seq).rows.length, 0);
  assert.equal(liveSince(seq + 50).rows.length, 1, 'a restarted server starts again from the beginning');
});

test('every blocked count on the security page can be opened in the log', () => {
  const db = openDb(':memory:'), region = [{ type: 'PROTECTION', name: 'Region Blocking' }];
  saveFlows(db, [
    toRow(raw({ id: '1', action: 'blocked', count: 7, policies: region }))!, toRow(raw({ id: '2', action: 'blocked', policies: region, destination: { ip: '192.168.2.9' } }))!, toRow(raw({ id: '3' }))!,
    toRow(raw({ id: '4', action: 'blocked', policies: region, direction: 'incoming', source: { ip: '8.8.4.4', mac: undefined, client_name: undefined }, destination: { ...laptop, port: 22 } }))!,
  ]);
  const s = get(db, '/api/security'), total = (q: string) => get(db, '/api/flows', q).rows.reduce((n: number, r: any) => n + r.count, 0);
  assert.deepEqual([s.outbound[0].id, s.outbound[0].flows, s.outbound[0].policies], ['aa', 8, 'Region Blocking']);
  assert.equal(total('action=blocked&kind=outgoing&device=aa'), s.outbound[0].flows);
  assert.equal(total('action=blocked&kind=incoming&device=aa'), s.targets[0].flows);
  assert.equal(total('action=blocked&kind=incoming&q=8.8.4.4'), s.sources[0].flows);
  assert.equal(total('action=blocked&q=Region+Blocking'), s.policies[0].flows);
});

test('reads past the gateway answer limit and asks for blocked connections separately', async () => {
  // Behaves like the gateway: newest first, cut off at the limit, blocked left out of long unfiltered reads.
  const all = Array.from({ length: 12_000 }, (_, i) => ({ id: i, time: NOW - i * 5000, action: i % 40 ? 'allowed' : 'blocked' }));
  const asked: any[] = [], got = new Set<number>();
  const read = async (from: number, to: number, onRows: (rows: any[]) => void, extra: any) => {
    asked.push(extra.action?.[0]);
    onRows(all.filter((f) => f.time >= from && f.time <= to && (extra.action ? extra.action[0] === f.action : f.action === 'allowed' || to - from < 16 * 60_000)).slice(0, ANSWER_LIMIT));
  };
  await readFlows(read, NOW - 24 * H, NOW, (rows) => rows.forEach((r) => got.add(r.id)));
  assert.equal(got.size, all.length);
  assert.deepEqual(asked, ['blocked', 'allowed', 'allowed', 'allowed']);
  asked.length = 0;
  await readFlows(read, NOW - 120_000, NOW, () => {});
  assert.deepEqual(asked, [undefined], 'the live check stays a single request');
  await readFlows(async (_, to, onRows) => onRows(Array(ANSWER_LIMIT).fill({ time: to })), 0, NOW, () => {}); // must not loop for ever
});

test('uploads count what your devices sent, in either direction', () => {
  const db = openDb(':memory:'), data = (rx: number, tx: number) => ({ traffic_data: { bytes_total: rx + tx, bytes_rx: rx, bytes_tx: tx } });
  saveFlows(db, [
    toRow(raw({ id: '1', ...data(1e6, 9e6), destination: { domains: ['up.example.com'] } }))!,
    toRow(raw({ id: '2', ...data(5e6, 1e6), direction: 'incoming', source: { ip: '8.8.4.4', mac: undefined, client_name: undefined }, destination: { ...laptop, port: 443 } }))!, // asked for 5 MB
    toRow(raw({ id: '3', ...data(0, 7e6), action: 'blocked' }))!, toRow(raw({ id: '4', ...data(0, 7e6), destination: { ip: '192.168.1.1', device_name: 'GW' } }))!,
    toRow(raw({ id: '5' }))!, // no separate figure
  ]);
  const u = get(db, '/api/uploads');
  assert.deepEqual([u.totals.up, u.totals.down, u.totals.asked, u.unknown], [14e6, 2e6, 5e6, 1]);
  assert.deepEqual(u.pairs.map((p: any) => [p.name, p.dest, p.up, p.asked]), [['Laptop', 'example.com', 9e6, 0], ['Laptop', '8.8.4.4', 5e6, 1]]);
  assert.deepEqual([u.devices.length, u.devices[0].up, u.devices[0].dests, u.largest.length], [1, 14e6, 2, 2]);
  assert.equal(u.series.reduce((n: number, r: any) => n + r.up, 0), u.totals.up);
  assert.equal(get(db, '/api/uploads', 'device=other').totals.up, 0);
  // The country shown is where the most went, not the first in the alphabet.
  saveFlows(db, ['AU', 'US'].map((region, i) => toRow(raw({ id: `c${i}`, ...data(0, i ? 8e6 : 9e5), destination: { ip: `203.0.113.${i + 1}`, region, domains: ['cloud.example.org'] } }))!));
  const cloud = get(db, '/api/uploads').pairs.find((p: any) => p.dest === 'example.org');
  assert.deepEqual([cloud.country, cloud.countries], ['US', 2]);
});

test('the map names the country most connections went to, across all devices', () => {
  const db = openDb(':memory:'), to = (region: string | undefined, i: number) => ({ destination: { ip: `203.0.113.${i}`, region, domains: ['cloud.example.org'] } });
  saveFlows(db, [
    toRow(raw({ id: '1', count: 2, ...to('AU', 1) }))!, toRow(raw({ id: '2', count: 9, ...to('US', 2), source: { mac: 'bb', client_name: 'TV' } }))!,
    toRow(raw({ id: '3', count: 50, ...to(undefined, 3) }))!, toRow(raw({ id: '4', destination: { ip: '203.0.113.9', region: undefined, domains: ['nowhere.example.net'] } }))!,
  ]);
  const { links } = get(db, '/api/map'), of = (dest: string) => links.filter((l: any) => l.dest === dest).map((l: any) => [l.country, l.countries]);
  assert.deepEqual(of('example.org'), [['US', 2], ['US', 2]]);
  assert.deepEqual(of('example.net'), [[null, 0]]);
});

test('a history stored in the old order is rewritten once, with nothing lost', () => {
  const dir = mkdtempSync(join(tmpdir(), 'order-'));
  try {
    const first = openDb(dir), rows = [3, 1, 2].map((h, i) => toRow(raw({ id: `r${i}`, time: NOW - h * H }))!);
    saveFlows(first, rows);
    first.exec(`CREATE TABLE f2 (${FLOW_COLUMNS.map((c) => `${c} ${c === 'id' ? 'TEXT PRIMARY KEY' : ''}`)}) WITHOUT ROWID; INSERT INTO f2 (${FLOW_COLUMNS}) SELECT ${FLOW_COLUMNS} FROM flows; DROP TABLE flows; ALTER TABLE f2 RENAME TO flows`);
    first.close();
    const db = openDb(dir), read = () => db.prepare(`SELECT ${FLOW_COLUMNS} FROM flows ORDER BY rowid`).all().map((r) => ({ ...r }));
    assert.deepEqual(read(), rows.toSorted((a, b) => a.time - b.time).map((r) => Object.fromEntries(FLOW_COLUMNS.map((c) => [c, r[c]]))));
    assert.equal((db.prepare("SELECT count(*) n FROM sqlite_master WHERE type = 'index' AND name LIKE 'flows_%'").get() as any).n, 3);
    saveFlows(db, rows); assert.equal(read().length, 3, 'reading the same connection again still updates it');
    db.close(); openDb(dir).close();
  } finally { rmSync(dir, { recursive: true }); }
});
