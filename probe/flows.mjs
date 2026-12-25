// Read-only follow-up: what are the local flows, how many are there, how far back?
// Prints counts only. Run: node --env-file=.env probe/flows.mjs
import { call, host, requireConfig } from '../server/gateway.ts';

requireConfig();
const path = '/proxy/network/v2/api/site/default/traffic-flows';
const H = 3_600_000, now = Date.now();
const get = async (from, to, extra = {}) => {
  const r = await call('POST', path, { timestampFrom: from, timestampTo: to, pageNumber: 0, pageSize: 100, ...extra });
  if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
  return r.json;
};
const priv = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
const kind = (f) => {
  const s = f.source ?? {}, d = f.destination ?? {};
  if (/^(22[4-9]|23\d)\.|\.255$/.test(d.ip)) return 'multicast/broadcast';
  if (!priv(s.ip) || !priv(d.ip)) return 'internet';
  if (s.ip === host || d.ip === host || s.device_name || d.device_name) return 'device <-> gateway/UniFi device';
  return s.network_id === d.network_id ? 'device <-> device, same network' : 'device <-> device, different networks';
};
console.log('Window: flows reported');
for (const [n, a, b] of [['last 5 min', 1 / 12, 0], ['last hour', 1, 0], ['last 24 h', 24, 0], ['2 days ago', 48, 47], ['7 days ago', 168, 167], ['30 days ago', 720, 719]]) {
  const r = await get(now - a * H, now - b * H);
  const t = r.data.map((f) => f.time);
  const inside = t.filter((x) => x >= now - a * H - 60000 && x <= now - b * H + 60000).length;
  console.log(`  ${n}: ${r.total_element_count}${r.or_more ? '+' : ''} (${r.data.length} returned, ${inside} inside the window)`);
}
const seen = new Map();
for (let h = 0; h < 24; h += 2) for (let pageNumber = 0; pageNumber < 3; pageNumber++) {
  const r = await get(now - (h + 0.25) * H, now - h * H, { pageNumber });
  r.data.forEach((f) => seen.set(f.id, f));
  if (!r.has_next) break;
}
const tally = {}, dirs = {}, svc = {}, pairs = new Set();
for (const f of seen.values()) {
  const k = kind(f);
  tally[k] = (tally[k] ?? 0) + 1;
  (dirs[k] ??= {})[f.direction] = (dirs[k][f.direction] ?? 0) + 1;
  if (k !== 'internet') { const p = `${k}: ${f.service || f.protocol}`; svc[p] = (svc[p] ?? 0) + 1; }
  if (k.startsWith('device <-> device')) pairs.add([f.source.ip, f.destination.ip].sort().join());
}
console.log(`Sample across the day: ${seen.size} unique flows`, tally, dirs);
console.log('Local services:', Object.entries(svc).sort((a, b) => b[1] - a[1]).slice(0, 15));
console.log(`Distinct device pairs: ${pairs.size}`);
for (const extra of [{ direction: ['local'] }, { action: ['blocked'] }]) {
  const r = await get(now - 24 * H, now, extra);
  const c = {};
  r.data.forEach((f) => { const k = `${f.action}/${f.direction}/${kind(f)}`; c[k] = (c[k] ?? 0) + 1; });
  console.log('Filter', JSON.stringify(extra), `total ${r.total_element_count}${r.or_more ? '+' : ''}`, c);
}
