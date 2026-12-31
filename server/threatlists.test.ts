import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { api } from './api.ts';
import { openDb, saveFlows } from './db.ts';
import type { Flow } from './flow.ts';
import { dismiss } from './threats.ts';
import { forgetLists, keepList, listedAlerts, listedOn, LISTS, loadList, recheckListed } from './threatlists.ts';

const DAY = 86_400_000, NOW = Date.UTC(2026, 5, 15, 12);
const [drop, names, ipsum] = LISTS.map((l) => ({ ...l, least: 1 })) as [any, any, any];
const DROP = '{"cidr":"203.0.113.0/24","sblid":"X"}\n{"cidr":"0.0.0.0/0"}\n{"cidr":"2001:db8:5::/48"}\n{"type":"metadata","timestamp":' + NOW / 1000 + '}';
const NAMES = '# Last modified: 14 Jun 2026 07:45 UTC\nbad.example\ncom\n';
const all = () => { forgetLists(); loadList(drop, DROP); loadList(names, NAMES); loadList(ipsum, '198.51.100.7\n203.0.113.7\n'); };
let n = 0;
const flow = (o: Partial<Flow> = {}): Flow => ({
  id: `l${n++}`, time: NOW, duration: 0, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'TCP', port: 443, service: null,
  device: 'aa:bb', device_name: 'NAS', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 0, up: null, policy: null, policy_type: null, threat: null, threat_category: null, ...o,
} as Flow);
const add = (db: any, ...rows: Flow[]) => { saveFlows(db, rows); listedAlerts(db, rows, NOW + 20 * DAY); };
const alerts = (db: any) => db.prepare('SELECT * FROM alerts ORDER BY id').all() as any[];

test('addresses match networks, and names match everything under them', () => {
  all();
  assert.deepEqual([listedOn('203.0.113.255', null), listedOn('203.0.114.0', null), listedOn('2001:db8:5:1::2', null), listedOn('2001:db8:6::1', null)], ['Spamhaus DROP', null, 'Spamhaus DROP', null]);
  assert.deepEqual(['bad.example', 'a.b.BAD.example.', 'notbad.example', 'fine.com'].map((d) => listedOn('192.0.2.1', d)), ['HaGeZi', 'HaGeZi', null, null]);
  assert.deepEqual([listedOn('198.51.100.7', null), listedOn('203.0.113.7', null), listedOn('nonsense', null)], ['IPsum', 'Spamhaus DROP', null], 'the strongest list wins');
});

test('only connections that got out raise an alert, and IPsum never does', () => {
  all();
  const db = openDb(':memory:');
  add(db, flow({ action: 'blocked' }), flow({ direction: 'incoming' }), flow({ remote_ip: '198.51.100.7' }), flow({ remote_ip: '192.0.2.1', domain: 'fine.com' }));
  assert.equal(alerts(db).length, 0);
  const rows = [flow({ count: 3, time: NOW - DAY }), flow({ remote_ip: '203.0.113.10' }), flow({ remote_ip: '192.0.2.1', domain: 'x.bad.example' })];
  add(db, ...rows); add(db, ...rows);
  assert.deepEqual(alerts(db).map((a) => [a.title, a.severity]), [['Reached a name on a threat list: HaGeZi', 'critical'], ['Reached an address on a threat list: Spamhaus DROP', 'critical']]);
  assert.match(alerts(db)[1].detail, /^4 connections since 14 Jun, not blocked\. Latest: NAS to 203\.0\.113\.10/);
});

test('a name worked out from the address is labelled but raises nothing', () => {
  all();
  const db = openDb(':memory:');
  add(db, flow({ remote_ip: '192.0.2.1', domain: 'bad.example', site: 'bad.example', device: 'cc:dd', device_name: 'TV' }), flow({ remote_ip: '192.0.2.1' }));
  assert.deepEqual(alerts(db).map((a) => a.device), ['cc:dd']);
  assert.equal((api(db, '/api/flows', new URLSearchParams(), NOW + 1) as any).rows.filter((r: any) => r.listed === 'HaGeZi').length, 2);
});

test('a dismissed alert stays quiet, unless somewhere new is reached or it goes on for a week', () => {
  all();
  const db = openDb(':memory:'), open = () => alerts(db).filter((a) => !a.dismissed).length;
  add(db, flow()); dismiss(db, null, NOW + 1);
  add(db, flow({ time: NOW + DAY })); assert.equal(open(), 0);
  add(db, flow({ time: NOW + DAY, remote_ip: '203.0.113.50' })); assert.equal(open(), 1);
  dismiss(db, null, NOW + DAY); add(db, flow({ time: NOW + 9 * DAY })); assert.equal(open(), 1);
});

test('a newly listed address is found in earlier connections', () => {
  forgetLists();
  const db = openDb(':memory:');
  add(db, flow()); assert.equal(alerts(db).length, 0);
  all(); recheckListed(db, NOW + DAY);
  assert.equal(alerts(db).length, 1);
  forgetLists(); recheckListed(db, NOW + DAY); assert.equal(alerts(db).length, 1, 'stays once raised');
});

test('lists are fetched daily, keep the last good copy, and say when the author has stopped', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'lists-')), file = join(dir, names.file), day = Date.now(), old = new Date(day - 2 * DAY);
  const recent = `# Last modified: ${new Date(day - DAY).toUTCString()}\nbad.example\n`;
  let asked = 0, changes = 0;
  const keep = (text: string, now = day) => keepList(names, dir, () => { changes++; }, now, async () => { asked++; return Buffer.from(text); });
  try {
    forgetLists();
    await keep(recent); await keep(recent); assert.deepEqual([asked, changes], [1, 1]);
    forgetLists(); await keep(recent); assert.deepEqual([asked, changes], [1, 2], 'a restart uses the saved copy');
    utimesSync(file, old, old);
    await assert.rejects(keep('<html>'), /incomplete/);
    assert.equal(listedOn('192.0.2.1', 'bad.example'), 'HaGeZi');
    assert.equal(readFileSync(file, 'utf8'), recent);
    await assert.rejects(keep('# Last modified: 1 Jan 2020 00:00 UTC\nworse.example\n'), /last updated it on 1 January 2020/);
    await assert.rejects(keep(recent), /1 January 2020/, 'keeps saying so without fetching again');
    assert.deepEqual([asked, listedOn('192.0.2.1', 'worse.example')], [3, 'HaGeZi']);
  } finally { rmSync(dir, { recursive: true }); forgetLists(); }
});

test('the log and security pages can show what was on a list', () => {
  all();
  const db = openDb(':memory:'), ask = (path: string, q = '') => api(db, path, new URLSearchParams(q), NOW + 1) as any;
  add(db, flow(), flow({ direction: 'incoming', action: 'blocked', remote_ip: '198.51.100.7' }), flow({ remote_ip: '192.0.2.9' }));
  assert.deepEqual(ask('/api/security').listed.map((r: any) => [r.listed, r.incoming, r.blocked]), [['Spamhaus DROP', 0, 0], ['IPsum', 1, 1]]);
  assert.deepEqual(ask('/api/flows', 'listed=Spamhaus DROP').rows.map((r: any) => r.remote_ip), ['203.0.113.9']);
  assert.throws(() => ask('/api/flows', 'listed=other'), /Unknown listed/);
});
