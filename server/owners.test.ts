import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { api } from './api.ts';
import { openDb, saveFlows } from './db.ts';
import { toRow } from './flow.ts';
import { forgetOwners, keepOwners, loadOwners, ownerName, ownerOf } from './owners.ts';
import { refreshBlocked, threatAlerts } from './threats.ts';

const list = (...rows: string[][]) => gzipSync(rows.map((r) => r.join('\t')).join('\n') + '\n');
const LIST = list(
  ['198.51.100.0', '198.51.100.127', '64500', 'US', 'EXAMPLE-NET - Example, Inc.'], ['198.51.100.128', '198.51.100.255', '0', 'None', 'Not routed'],
  ['203.0.113.0', '203.0.113.255', '64501', 'DE', 'OTHER-AS Other GmbH'],
  ['2001:db8::', '2001:db8:0:ffff:ffff:ffff:ffff:ffff', '64500', 'US', 'EXAMPLE-NET - Example, Inc.'], ['2001:db8:5::', '2001:db8:5:ffff:ffff:ffff:ffff:ffff', '64501', 'DE', 'OTHER-AS Other GmbH']);

test('names drop the network label, unless the rest is a street address', () => {
  assert.deepEqual(['AMAZON-02 - Amazon.com, Inc.', 'OVH OVH SAS', 'FASTLY', 'BIGNET-CN - Big Building, Some Avenue', 'NET-CN - No.31,Jin-rong Street', 'A-B - C - D Ltd'].map(ownerName),
    ['Amazon.com, Inc.', 'OVH SAS', 'FASTLY', 'BIGNET-CN', 'NET-CN', 'C - D Ltd']);
});

test('addresses find their owner, up to the edges of each range', () => {
  loadOwners(LIST, 1);
  const of = (...ips: string[]) => ips.map(ownerOf);
  assert.deepEqual(of('198.51.100.0', '198.51.100.127', '198.51.100.128', '198.51.99.255', '203.0.113.255', '203.0.114.0'), ['Example, Inc.', 'Example, Inc.', null, null, 'Other GmbH', null]);
  assert.deepEqual(of('2001:db8::1', '2001:db8:0:ffff::9', '2001:db8:1::', '2001:db8:5:1:2:3:4:5', '::1', '::ffff:203.0.113.1'), ['Example, Inc.', 'Example, Inc.', null, 'Other GmbH', null, null]);
  assert.deepEqual(of('192.168.1.1', 'nonsense', ''), [null, null, null]);
});

test('the list is kept for a week, and a bad download never replaces it', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'owners-')), file = join(dir, 'ip-owners.tsv.gz'), now = Date.now();
  let asked = 0;
  const get = (gz: Uint8Array) => async () => { asked++; return gz; };
  try {
    forgetOwners();
    assert.equal(await keepOwners(dir, now, get(LIST), 1), true);
    assert.equal(await keepOwners(dir, now, get(LIST), 1), false);
    forgetOwners(); assert.equal(await keepOwners(dir, now, get(LIST), 1), true); // after a restart
    assert.equal(asked, 1);
    utimesSync(file, new Date(now - 8 * 86_400_000), new Date(now - 8 * 86_400_000));
    await assert.rejects(keepOwners(dir, now, get(list(['203.0.113.0', '203.0.113.255', '1', 'DE', 'X Y'])), 3), /incomplete/);
    await assert.rejects(keepOwners(dir, now, get(Buffer.from('<html>')), 1));
    assert.equal(ownerOf('198.51.100.1'), 'Example, Inc.');
    forgetOwners(); await assert.rejects(keepOwners(dir, now, async () => { throw new Error('offline'); }, 1), /offline/);
    assert.equal(ownerOf('198.51.100.1'), 'Example, Inc.', 'an old list still loads');
  } finally { rmSync(dir, { recursive: true }); }
});

test('owners show on the map, in the log and in alerts', () => {
  forgetOwners();
  const db = openDb(':memory:');
  const flow = (id: string, ip: string, o: any = {}) => toRow({ id, action: 'allowed', count: 1, direction: 'outgoing', risk: 'low', protocol: 'TCP', time: Date.now() - 1000,
    source: { ip: '192.168.1.5', mac: 'aa', client_name: 'Laptop' }, destination: { ip, port: 443, region: 'US', domains: [] }, traffic_data: { bytes_total: 1 }, policies: [], ...o })!;
  const bad = flow('3', '203.0.113.9', { action: 'blocked', risk: 'medium', policies: [{ name: 'List' }] });
  const rows = [flow('1', '198.51.100.5'), flow('2', '198.51.100.6'), bad];
  saveFlows(db, rows); threatAlerts(db, rows);
  const detail = () => (db.prepare('SELECT detail FROM alerts').get() as any).detail;
  assert.match(detail(), /reach 203\.0\.113\.9$/);
  loadOwners(LIST, 1); refreshBlocked(db);
  assert.match(detail(), /reach 203\.0\.113\.9 \(Other GmbH\)$/);
  const ask = (path: string, q = '') => api(db, path, new URLSearchParams(q)) as any;
  assert.deepEqual(ask('/api/map').links.map((l: any) => l.owner).sort(), ['Example, Inc.', 'Example, Inc.', 'Other GmbH']);
  assert.deepEqual(ask('/api/map', 'group=owner').links.map((l: any) => [l.dest, l.ips]).sort(), [['Example, Inc.', 2], ['Other GmbH', 1]]);
  assert.equal(ask('/api/destination', 'group=owner&dest=Example, Inc.').ips.length, 2);
  assert.deepEqual(ask('/api/flows', 'q=other gmbh').rows.map((r: any) => [r.id, r.owner]), [['3', 'Other GmbH']]);
});
