import assert from 'node:assert/strict';
import { test } from 'node:test';
import { api } from './api.ts';
import { expect, validKey } from './behaviour.ts';
import { openDb, saveFlows, setMeta } from './db.ts';
import { bypasses, checkDns, chosenDns, dnsProvider } from './dns.ts';
import { toRow } from './flow.ts';

const NOW = 1_800_000_000_000;
let id = 0;
const flow = (ip: string, port: number, o: any = {}) => toRow({ id: String(++id), time: NOW - 1000, action: 'allowed', direction: 'outgoing', protocol: 'UDP', count: 5, policies: [], ...o,
  source: { ip: '192.168.1.8', mac: 'tv', client_name: 'TV' }, destination: { ip, port, domains: o.domain ? [o.domain] : [], device_name: o.gateway && 'GW' } })!;
const controlD = { data: [{ purpose: 'wan', wan_dns_preference: 'manual', wan_dns1: '76.76.2.2', x_secret: 'hush' }, { purpose: 'corporate', dhcpd_dns_enabled: false, dhcpd_dns_1: '8.8.8.8' }] };
const setup = (...rows: any[]) => { const db = openDb(':memory:'); setMeta(db, 'dns_chosen', JSON.stringify(chosenDns(controlD, { data: [] }, NOW))); saveFlows(db, rows); return db; };
const found = (db: any) => bypasses(db, NOW - 3_600_000).bypass.map((b) => [b.provider, b.types, b.flows]);

test('recognises DNS by port, address and name', () => {
  assert.equal(dnsProvider('8.8.8.8', 53, null), 'Google DNS');
  assert.equal(dnsProvider('8.8.8.8', 443, null), 'Google DNS');
  assert.equal(dnsProvider('203.0.113.5', 443, 'mozilla.cloudflare-dns.com'), 'Cloudflare DNS');
  assert.equal(dnsProvider('203.0.113.5', 53, null), '203.0.113.5');
  assert.equal(dnsProvider('203.0.113.5', 443, 'example.com'), null);
  assert.equal(dnsProvider('203.0.113.5', 443, 'notdns.google.example.com'), null);
  assert.equal(dnsProvider('203.0.113.5', 443, 'apple-relay.fastly-edge.com'), 'iCloud Private Relay');
  assert.equal(dnsProvider('203.0.113.5', 443, 'gateway.fe2.apple-dns.net'), null, 'ordinary Apple traffic');
  assert.equal(dnsProvider('2606:1a40:0:8::1', 853, null), 'Control D');
});

test('reads the chosen service from the gateway and keeps nothing else', () => {
  const c = chosenDns(controlD, { data: [{ key: 'doh', state: 'off', server_names: ['google'] }] }, NOW);
  assert.deepEqual([c.servers, c.providers], [['76.76.2.2'], ['Control D']]);
  assert.ok(!JSON.stringify(c).includes('hush'));
  assert.deepEqual(chosenDns({ data: [] }, { data: [{ key: 'doh', state: 'custom', server_names: ['quad9-filtered'] }] }, NOW).providers, ['Quad9']);
  assert.throws(() => chosenDns({}, {}, NOW));
});

test('flags other services, but not the gateway or the chosen one however it is reached', () => {
  const db = setup(flow('192.168.1.1', 53, { gateway: true }), flow('76.76.2.22', 853), flow('203.0.113.7', 443, { domain: 'dns.controld.com' }), flow('93.184.216.34', 443, { domain: 'example.com' }));
  assert.deepEqual(found(db), []);
  saveFlows(db, [flow('8.8.8.8', 53), flow('8.8.4.4', 853), flow('100.64.0.2', 53, { count: 1 })]);
  assert.deepEqual(found(db), [['Google DNS', ['Plain', 'Encrypted (DoT)'], 10], ['100.64.0.2', ['Plain'], 1]]);
});

test('alerts once per device and service, not for blocked or expected use', () => {
  const alerts = (db: any) => db.prepare("SELECT title, detail, dismissed FROM alerts WHERE kind = 'dns'").all() as any[];
  const db = setup(flow('8.8.8.8', 53), flow('9.9.9.9', 53, { action: 'blocked' }));
  checkDns(db, NOW); db.exec('UPDATE alerts SET dismissed = 1');
  saveFlows(db, [flow('8.8.4.4', 53)]); checkDns(db, NOW);
  assert.equal(alerts(db).length, 1);
  assert.deepEqual([alerts(db)[0].title, alerts(db)[0].dismissed], ['TV is bypassing your DNS', 1]);
  assert.match(alerts(db)[0].detail, /^5 plain DNS connections to Google DNS \(8\.8\.8\.8\) instead of Control D$/);
  const quiet = setup(flow('8.8.8.8', 53)); expect(quiet, 'tv', 'dns:Google DNS', 1); checkDns(quiet, NOW);
  assert.equal(alerts(quiet).length, 0);
  assert.equal(bypasses(quiet, 0).bypass[0].expected, true);
  const unknown = openDb(':memory:'); saveFlows(unknown, [flow('8.8.8.8', 53)]); checkDns(unknown, NOW);
  assert.equal(alerts(unknown).length, 0, 'silent until the chosen service is known');
});

test('the log opens on exactly the connections counted', () => {
  const db = setup(flow('8.8.8.8', 53), flow('8.8.4.4', 853), flow('8.8.8.8', 80), flow('9.9.9.9', 53));
  const rows = (api(db, '/api/flows', new URLSearchParams({ dns: 'Google DNS', device: 'tv' }), NOW) as any).rows;
  assert.equal(rows.reduce((n: number, r: any) => n + r.count, 0), 10);
  assert.ok(validKey('dns:Google DNS') && validKey('dns:2001:db8::1') && !validKey('dns:<x>'));
});
