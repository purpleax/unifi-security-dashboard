// Read-only UniFi probe. Tries a fixed list of queries and records the SHAPE of
// each answer: field names, types, counts and fixed labels such as "blocked".
// Names, IPs, MACs and other values are never saved.
// Scope: security, local device flows and connectivity.
// Run from the project folder: node --env-file=.env probe/probe.mjs
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { call, CertificateChanged, host, requireConfig } from '../server/gateway.ts';

requireConfig();

const reportFile = fileURLToPath(new URL('report.json', import.meta.url));

// Field names are kept only if they look like identifiers, so MACs, IPs, IDs or
// device names used as object keys don't reach the report.
const safeKey = (k) => /^[A-Za-z_$][\w$.-]{0,59}$/.test(k) && !/[0-9a-f]{12,}/i.test(k)
  && !/^([0-9a-f]{2}[-.]){5}/i.test(k) ? k : '<key>';

function merge(a, b) {
  if (a === undefined) return b;
  if (a && b && typeof a === 'object' && typeof b === 'object' && ('[]' in a) === ('[]' in b)) {
    const out = { ...a };
    for (const [k, v] of Object.entries(b)) out[k] = merge(out[k], v);
    return out;
  }
  if (JSON.stringify(a) === JSON.stringify(b)) return a;
  if (typeof a === 'string' && typeof b === 'string') {
    return [...new Set([...a.split('|'), ...b.split('|')])].sort().join('|');
  }
  return typeof a === 'object' ? a : b; // prefer the more detailed shape
}
function shape(v, depth = 0) {
  if (v === null) return 'null';
  if (typeof v !== 'object') return typeof v;
  if (depth > 7) return '...';
  if (Array.isArray(v)) return { '[]': v.slice(0, 50).map((x) => shape(x, depth + 1)).reduce(merge, undefined) ?? 'empty' };
  const out = {};
  for (const [k, x] of Object.entries(v)) out[safeKey(k)] = merge(out[safeKey(k)], shape(x, depth + 1));
  return out;
}
const count = (j) => {
  const rows = Array.isArray(j) ? j : j?.data;
  return Array.isArray(rows) ? rows.length : null;
};

// Distinct values of label-like fields, so the app knows e.g. which actions exist.
const LABELS = new Set(['action', 'direction', 'risk', 'protocol', 'severity', 'category', 'subcategory', 'type', 'key', 'subsystem', 'status']);
function labels(v, out = {}) {
  if (Array.isArray(v)) v.forEach((x) => labels(x, out));
  else if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) {
      if (typeof x === 'object') labels(x, out);
      else if (LABELS.has(k) && typeof x === 'string' && /^([A-Z]+(_[A-Z]+)*|[a-z]+([_-][a-z]+)*)$/.test(x) && x.length <= 40) {
        (out[k] ??= new Set()).add(x);
      }
    }
  }
  return out;
}

// Can the gateway see device-to-device traffic? Counts only.
const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
function flowCoverage(rows) {
  const n = { total: rows.length, localSameSubnet: 0, localAcrossSubnets: 0, internet: 0, unreadable: 0 };
  for (const f of rows) {
    const a = f?.source?.ip, b = f?.destination?.ip;
    if (typeof a !== 'string' || typeof b !== 'string') n.unreadable++;
    else if (!isPrivate(a) || !isPrivate(b)) n.internet++;
    else if (a.replace(/\.\d+$/, '') === b.replace(/\.\d+$/, '')) n.localSameSubnet++; // assumes /24 networks
    else n.localAcrossSubnets++;
  }
  return n;
}

const results = [];
async function probe(area, name, method, path, body) {
  const entry = { area, name, method };
  let json;
  try {
    const res = await call(method, path, body);
    json = res.json;
    entry.status = res.status;
    entry.ok = res.status === 200 && json !== undefined && json?.meta?.rc !== 'error';
    entry.rows = count(json);
    if (entry.ok) {
      entry.shape = shape(json);
      entry.labels = Object.fromEntries(Object.entries(labels(json)).map(([k, x]) => [k, [...x].sort()]));
    }
  } catch (error) {
    if (error instanceof CertificateChanged) throw error;
    entry.ok = false;
    entry.error = error.code ?? error.message;
  }
  results.push(entry);
  const note = entry.error ?? `HTTP ${entry.status}${entry.rows === null ? '' : `, ${entry.rows} rows`}`;
  console.log(`${entry.ok ? 'ok  ' : 'FAIL'} ${area.padEnd(9)} ${name.padEnd(30)} ${note}`);
  return entry.ok ? json : undefined;
}

const official = '/proxy/network/integration/v1';
const network = '/proxy/network';
const now = Date.now();
const dayAgo = now - 86_400_000;

try {
  // Documented API
  const info = await probe('official', 'info', 'GET', `${official}/info`);
  if (results[0].error) throw new Error(`Can't reach the gateway at ${host}: ${results[0].error}`);
  if ([401, 403].includes(results[0].status)) throw new Error('The gateway rejected the API key.');
  await probe('official', 'dpi applications', 'GET', `${official}/dpi/applications`);
  await probe('official', 'dpi categories', 'GET', `${official}/dpi/categories`);
  const sites = await probe('official', 'sites', 'GET', `${official}/sites`);
  const site = sites?.data?.find((s) => s.internalReference === 'default') ?? sites?.data?.[0];
  if (site) {
    const base = `${official}/sites/${encodeURIComponent(site.id)}`;
    for (const p of ['clients?limit=200', 'networks', 'wans', 'vpn/servers', 'vpn/site-to-site-tunnels', 'firewall/zones', 'firewall/policies', 'acl-rules', 'dns/policies']) {
      await probe('official', p.split('?')[0], 'GET', `${base}/${p}`);
    }
  }

  // Undocumented API. The POSTs below are search queries; none changes a setting.
  const ref = encodeURIComponent(site?.internalReference ?? 'default');
  const classic = `${network}/api/s/${ref}`;
  const v2 = `${network}/v2/api/site/${ref}`;
  const wanAttrs = ['time', 'wan-tx_bytes', 'wan-rx_bytes', 'latency_avg'];
  const page = { timestampFrom: dayAgo, timestampTo: now, pageNumber: 0, pageSize: 100 };

  await probe('internet', 'health', 'GET', `${classic}/stat/health`);
  await probe('internet', 'WAN history', 'POST', `${classic}/stat/report/5minutes.site`, { attrs: wanAttrs, start: dayAgo, end: now });

  await probe('clients', 'connected clients', 'GET', `${classic}/stat/sta`);
  await probe('clients', 'active clients v2', 'GET', `${v2}/clients/active`);
  await probe('clients', 'client history v2', 'GET', `${v2}/clients/history?withinHours=168`);
  await probe('clients', 'known clients', 'GET', `${classic}/rest/user`);
  await probe('clients', 'per-client history', 'POST', `${classic}/stat/report/hourly.user`,
    { attrs: ['time', 'tx_bytes', 'rx_bytes'], start: dayAgo, end: now });
  await probe('clients', 'traffic by app v2', 'GET', `${v2}/traffic?start=${dayAgo}&end=${now}&includeUnidentified=true`);
  await probe('clients', 'traffic app statistics', 'GET', `${v2}/traffic-flow-latest-statistics?period=DAY&top=30`);
  await probe('clients', 'traffic by app (old)', 'POST', `${classic}/stat/sitedpi`, { type: 'by_app' });

  const flows = [];
  for (let pageNumber = 0; pageNumber < 5; pageNumber++) {
    const got = await probe('flows', `traffic flows page ${pageNumber + 1}`, 'POST', `${v2}/traffic-flows`, { ...page, pageNumber });
    const rows = Array.isArray(got?.data) ? got.data : [];
    flows.push(...rows);
    if (rows.length < page.pageSize) break;
  }
  const coverage = flowCoverage(flows);
  await probe('flows', 'blocked flows', 'POST', `${v2}/traffic-flows`, { ...page, action: ['blocked'] });
  for (const log of ['all', 'critical', 'threats']) {
    await probe('security', `system log: ${log}`, 'POST', `${v2}/system-log/${log}`, page);
  }
  await probe('security', 'IPS events (old)', 'POST', `${classic}/stat/ips/event`, { start: dayAgo, end: now, _limit: 25 });
  await probe('security', 'events (old)', 'POST', `${classic}/stat/event`, { within: 24, _limit: 25 });
  await probe('security', 'alarms (old)', 'GET', `${classic}/stat/alarm?_limit=25`);

  const report = { generated: new Date().toISOString(), networkVersion: info?.applicationVersion ?? null, flowCoverage: coverage, results };
  writeFileSync(reportFile, JSON.stringify(report, null, 2) + '\n');
  console.log(`\nUniFi Network ${report.networkVersion ?? 'version unknown'}: ${results.filter((r) => r.ok).length} of ${results.length} queries worked.`);
  console.log(`Flow sample: ${coverage.total} flows: ${coverage.localSameSubnet} within one subnet, ${coverage.localAcrossSubnets} between subnets, ${coverage.internet} internet, ${coverage.unreadable} unreadable.`);
  console.log('Saved probe/report.json (no names, addresses or other personal values).');
} catch (error) {
  console.error(`\nStopped: ${error.message || error.code}`);
  process.exit(1);
}
