import { addAlert, getMeta, setMeta, transaction, type Db } from './db.ts';
import type { Flow } from './flow.ts';
import { ownerOf } from './owners.ts';

const HOUR = 3_600_000, QUIET = 7 * 24 * HOUR;
const RISKY = "f.risk IN ('medium', 'high')", REASON = "coalesce(f.policy, f.threat, 'risky connection')";
// Grouped by the rule that matched: threat names can carry list numbers, which would split one cause into dozens.
const reason = (r: Flow) => r.policy ?? r.threat ?? 'risky connection';
const groupId = (device: string, why: string) => `blocked:${device}:${why}`;
const run = (ip: string) => { const owner = ownerOf(ip); return owner ? ` (${owner})` : ''; };
const tried = (r: any) => r.direction === 'incoming' ? `${r.remote_ip}${run(r.remote_ip)} tried to reach ${r.device_name}` : `${r.device_name} tried to reach ${r.domain ?? r.remote_ip}${run(r.remote_ip)}`;

// Counts come from the stored connections, so reading the same history twice can't inflate them.
function groupBlocked(db: Db, device: string, why: string) {
  const where = `FROM flows f WHERE f.device = ? AND f.action = 'blocked' AND ${RISKY} AND ${REASON} = ?`;
  const sum = db.prepare(`SELECT sum(f.count) n, min(f.time) first, max(f.time) last, max(f.risk = 'high') high ${where}`).get(device, why) as any;
  if (!sum.last) return;
  const latest = db.prepare(`SELECT f.direction, f.remote_ip, f.domain, f.device_name ${where} ORDER BY f.time DESC LIMIT 1`).get(device, why);
  const since = new Date(sum.first).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
  const detail = `${sum.n.toLocaleString('en')} ${sum.n === 1 ? 'attempt' : 'attempts'} since ${since}. Latest: ${tried(latest)}`;
  // Once dismissed it stays quiet, unless it becomes high risk or is still going a week later.
  db.prepare(`INSERT INTO alerts (id, time, kind, severity, title, detail, device) VALUES (?, ?, 'threat', ?, ?, ?, ?)
    ON CONFLICT (id) DO UPDATE SET time = excluded.time, severity = excluded.severity, title = excluded.title, detail = excluded.detail,
      dismissed = CASE WHEN excluded.time > dismissed + ${QUIET} OR (excluded.severity = 'critical' AND severity <> 'critical') THEN 0 ELSE dismissed END`)
    .run(groupId(device, why), sum.last, sum.high ? 'critical' : 'warning', `Blocked: ${why}`, detail, device);
}

// Adds owners to alerts raised before the owner list was loaded.
export function refreshBlocked(db: Db) {
  transaction(db, () => {
    for (const a of db.prepare("SELECT device, title FROM alerts WHERE id LIKE 'blocked:%'").all() as any[]) groupBlocked(db, a.device, a.title.slice('Blocked: '.length));
  });
}

export function threatAlerts(db: Db, rows: Flow[]) {
  const blocked = new Map<string, [string, string]>();
  for (const r of rows) {
    if (r.risk !== 'medium' && r.risk !== 'high') continue;
    const why = reason(r);
    if (r.action === 'blocked') blocked.set(groupId(r.device, why), [r.device, why]);
    // Something that got through always gets its own alert: one per threat, device and hour.
    else addAlert(db, { id: `threat:${r.device}:${r.threat ?? r.policy}:${Math.floor(r.time / HOUR)}`, time: r.time, kind: 'threat', device: r.device, severity: 'critical', title: `Allowed: ${why}`, detail: tried(r) });
  }
  if (blocked.size) transaction(db, () => { for (const [device, why] of blocked.values()) groupBlocked(db, device, why); });
}

export const dismiss = (db: Db, id: string | null, now = Date.now()) =>
  void db.prepare('UPDATE alerts SET dismissed = ? WHERE dismissed = 0 AND (? IS NULL OR id = ?)').run(now, id, id);

// Blocked threats used to raise an alert every hour. Fold those into one each, once.
export function foldOldAlerts(db: Db, now = Date.now()) {
  if (getMeta(db, 'threats_grouped')) return;
  transaction(db, () => {
    for (const g of db.prepare(`SELECT DISTINCT f.device, ${REASON} why FROM flows f WHERE f.action = 'blocked' AND ${RISKY}`).all() as any[]) {
      const old = "kind = 'threat' AND id LIKE 'threat:%' AND device = ? AND title = ?", key = [g.device, `Blocked: ${g.why}`];
      const seen = db.prepare(`SELECT count(*) n, coalesce(sum(dismissed = 0), 0) open FROM alerts WHERE ${old}`).get(...key) as any;
      groupBlocked(db, g.device, g.why);
      if (seen.n && !seen.open) dismiss(db, groupId(g.device, g.why), now);
      db.prepare(`DELETE FROM alerts WHERE ${old}`).run(...key);
    }
    setMeta(db, 'threats_grouped', now);
  });
}
