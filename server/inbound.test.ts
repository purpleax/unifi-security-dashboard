import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openDb, saveFlows } from './db.ts';
import { toRow } from './flow.ts';
import { inbound, waysIn } from './inbound.ts';

const NOW = 1_800_000_000_000, H = 3_600_000;
let id = 0;
const base = (o: any) => ({ id: String(++id), time: NOW - H, action: 'allowed', risk: 'low', protocol: 'UDP', count: 1, policies: [{ type: 'FIREWALL', internal_type: 'CONNTRACK' }], traffic_data: { bytes_total: 172, bytes_rx: 77, bytes_tx: 95 }, ...o });
const into = (ip: string, port = 6881, o: any = {}) => toRow(base({ direction: 'incoming', source: { ip, port: 6881, region: 'US' }, destination: { ip: '203.0.113.9', port, device_name: 'GW', region: 'AU' }, ...o }))!;
const out = (ip: string, mac: string, o: any = {}) => toRow(base({ direction: 'outgoing', source: { ip: '192.168.1.5', mac, client_name: mac.toUpperCase() }, destination: { ip, port: 6881 }, ...o }))!;

test('works out the likely device from who else talks to the address', () => {
  const db = openDb(':memory:');
  saveFlows(db, [into('198.51.100.1'), into('198.51.100.2'), into('198.51.100.3', 41641), out('198.51.100.1', 'nas')]);
  const { groups } = inbound(db, NOW - 24 * H, null), torrent = groups.find((g) => g.id === 'UDP/6881')!;
  assert.deepEqual([torrent.sources, torrent.matched, torrent.certain, torrent.usual], [2, 1, false, 'BitTorrent']);
  assert.deepEqual(torrent.list.map((s) => s.devices[0]!.name), ['NAS', 'NAS'], 'an unmatched address takes the port\'s likely device');
  assert.deepEqual(groups.find((g) => g.id === 'UDP/41641')!.devices, [], 'no guess without evidence');
  assert.deepEqual(inbound(db, NOW - 24 * H, 'nas').groups.map((g) => g.id), ['UDP/6881']);
  assert.deepEqual([torrent.list[0]!.bytes, torrent.list[0]!.sent, torrent.sent], [172, 77, 154], 'sent means sent by your device');
});

test('blocked traffic is not evidence and is not listed', () => {
  const db = openDb(':memory:');
  saveFlows(db, [into('198.51.100.1'), into('198.51.100.4', 22, { action: 'blocked' }), out('198.51.100.1', 'nas', { action: 'blocked' })]);
  const { groups } = inbound(db, NOW - 24 * H, null);
  assert.deepEqual(groups.map((g) => [g.id, g.devices.length]), [['UDP/6881', 0]]);
});

test('a device the gateway does name is certain', () => {
  const db = openDb(':memory:');
  saveFlows(db, [into('198.51.100.1', 443, { protocol: 'TCP', destination: { ip: '192.168.1.5', port: 443, mac: 'nas', client_name: 'NAS' }, policies: [{ type: 'FIREWALL', name: 'Allow web' }] })]);
  const [g] = inbound(db, NOW - 24 * H, null).groups;
  assert.deepEqual([g!.certain, g!.devices[0]!.name, g!.policies], [true, 'NAS', ['Allow web']]);
});

test('summarises only what can let connections in', () => {
  const zones = [{ _id: 'ext', zone_key: 'external' }, { _id: 'int', zone_key: 'internal' }];
  const rule = (o: any) => ({ enabled: true, action: 'ALLOW', name: 'x', source: { zone_id: 'ext' }, ...o });
  const w = waysIn({ data: [{ key: 'usg', upnp_enabled: true, secret: 's' }] }, { data: [{ name: 'Web', dst_port: '443', fwd: '192.168.1.5', fwd_port: '443', proto: 'tcp' }, { name: 'Off', enabled: false }] },
    [rule({ name: 'Mine' }), rule({ predefined: true }), rule({ enabled: false }), rule({ action: 'BLOCK' }), rule({ source: { zone_id: 'int' } })], zones, NOW);
  assert.deepEqual([w.upnp, w.forwards.map((f) => f.to), w.rules], [true, ['192.168.1.5:443'], ['Mine']]);
  assert.ok(!JSON.stringify(w).includes('secret'));
  assert.throws(() => waysIn({}, {}, [], [], NOW));
});
