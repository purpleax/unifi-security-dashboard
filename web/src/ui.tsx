import { useRef, useState, type ReactNode } from 'react';
import { compact, dateTime, num, openTimeline, type EventView } from './lib';

export const Card = ({ title, note, children, wide }: { title: string; note?: ReactNode; children: ReactNode; wide?: boolean }) => (
  <section className={`card${wide ? ' wide' : ''}`}><header><h2>{title}</h2>{note && <p>{note}</p>}</header>{children}</section>
);
// Sits inside rows that can be chosen themselves, so it keeps its click and key press to itself.
export const TimelineButton = ({ event }: { event: EventView }) => <button title="See everything recorded around this" onKeyDown={(e) => e.stopPropagation()} onClick={(e) => { e.stopPropagation(); openTimeline(event); }}>Timeline</button>;
export const Empty = ({ children }: { children: ReactNode }) => <p className="empty">{children}</p>;

export function State({ state, children }: { state: { data: any; error: string | null }; children: (d: any) => ReactNode }) {
  if (state.data) return <>{state.error && <p className="notice">Can't refresh: {state.error}. Showing the last data received.</p>}{children(state.data)}</>;
  return <Empty>{state.error ? `Can't load this: ${state.error}` : 'Loading…'}</Empty>;
}

// IPsum only says other people have reported the address, so it is never shown as a warning.
export const Listed = ({ on }: { on: string }) => on === 'IPsum'
  ? <span className="tag listed" title="On three or more public lists of reported addresses. Often a scanner. Not proof of a problem by itself.">On IPsum</span>
  : <span className="tag bad listed" title={on === 'HaGeZi' ? 'A name on HaGeZi\'s list of malicious sites' : 'Part of a network Spamhaus says is run by criminals or hijacked'}>! On {on}</span>;

export const Remote = ({ ip, domain, inferred, name, owner, listed }: { ip: string; listed?: string | null; owner?: string | null; domain?: string | null; inferred?: unknown; name?: string | null }) => {
  const label = domain ?? name;
  return <span className="remote">{label && <b>{label}</b>}<code>{ip}</code>
    {domain && inferred ? <i title="This connection had no name. Another connection to the same address did, so this is a likely match.">likely</i> : null}{listed && <Listed on={listed} />}{owner && <small>{owner}</small>}</span>;
};
export const Action = ({ value }: { value: string }) => value === 'blocked'
  ? <span className="tag bad">✕ Blocked</span> : <span className="tag">Allowed</span>;

export interface Column { label: string; cell: (row: any) => ReactNode; right?: boolean }
export function Table({ rows, columns, empty, onRow }: { rows: any[]; columns: Column[]; empty: string; onRow?: (row: any) => void }) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  return <div className="scroll"><table>
    <thead><tr>{columns.map((c) => <th key={c.label} className={c.right ? 'right' : ''}>{c.label}</th>)}</tr></thead>
    <tbody>{rows.map((r, i) => <tr key={r.id ?? i} className={onRow ? 'click' : ''} tabIndex={onRow ? 0 : undefined}
      onClick={() => onRow?.(r)} onKeyDown={(e) => { if (e.key === 'Enter') onRow?.(r); }}>
      {columns.map((c) => <td key={c.label} className={c.right ? 'right' : ''}>{c.cell(r)}</td>)}</tr>)}</tbody>
  </table></div>;
}

export function Bars({ rows, tone, onPick, empty, unit = '', format = num }: { unit?: string; format?: (n: number) => string; rows: { label: string; value: number; sub?: string; id?: string }[]; tone?: 'bad'; onPick?: (id: string) => void; empty: string }) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  const max = Math.max(...rows.map((r) => r.value), 1);
  return <ul className="bars">{rows.map((r) => {
    const body = <><span className="label">{r.label}{r.sub && <small>{r.sub}</small>}</span>
      <span className="track"><span className={tone} style={{ width: `${r.value ? Math.max(1, r.value / max * 100) : 0}%` }} /></span><span className="value">{r.value || !unit ? `${format(r.value)}${unit && ` ${unit}`}` : ""}</span></>;
    return <li key={r.id ?? r.label}>{onPick && r.id ? <button onClick={() => onPick(r.id!)}>{body}</button> : <div>{body}</div>}</li>;
  })}</ul>;
}

function niceMax(v: number) {
  const p = 10 ** Math.floor(Math.log10(Math.max(v, 1)));
  return [1, 2, 4, 5, 10].map((m) => m * p).find((m) => m >= v)!;
}

function dailySlots(rows: any[], from: number) {
  const byDay = new Map(rows.map((r) => [new Date(r.t).toDateString(), r])), out: any[] = [], start = new Date(from);
  for (let i = 0; i < 400; i++) {
    const d = new Date(start.getFullYear(), start.getMonth(), start.getDate() + i);
    if (d.getTime() > Date.now()) break;
    out.push(byDay.get(d.toDateString()) ?? { t: d.getTime(), missing: true });
  }
  return out;
}

export interface Series { key: string; label: string; color: string }
// Stacked columns, or a single line, over time.
export function TimeChart({ rows, series, step, from, line, unit = '', daily, format, wide, label, onPick }: { label?: (r: any) => string; onPick?: (r: any) => void; wide?: boolean; daily?: boolean; format?: (n: number) => string; rows: any[]; series: Series[]; step: number; from: number; line?: boolean; unit?: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const box = useRef<SVGSVGElement>(null);
  const W = wide ? 1460 : 720, H = wide ? 260 : 190, L = format ? 60 : 44, B = 22, T = 8;
  const start = Math.floor(from / step) * step, end = Math.floor(Date.now() / step) * step;
  const byTime = new Map(rows.map((r) => [r.t, r]));
  // Whole days come ready to plot, since days that change the clocks aren't 24 hours long.
  // With a label, the rows are already one for each column.
  const slots = label ? rows : daily ? dailySlots(rows, from) : Array.from({ length: Math.max(1, (end - start) / step + 1) }, (_, i) => {
    const t = start + i * step;
    return byTime.get(t) ?? { t, missing: true };
  });
  const total = (r: any) => series.reduce((n, s) => n + (r[s.key] ?? 0), 0);
  const max = niceMax(Math.max(...slots.map(total)));
  const w = (W - L) / slots.length, y = (v: number) => T + (H - T - B) * (1 - v / max);
  const at = hover === null ? null : slots[hover];
  const every = Math.ceil(slots.length / 6);
  const tick = (t: number) => step >= 6 * 3_600_000 ? new Date(t).toLocaleDateString([], { day: 'numeric', month: 'short' }) : new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  let pen = false;
  const path = line ? slots.map((r, i) => {
    const v = r[series[0]!.key];
    if (v == null) { pen = false; return ''; }
    const cmd = `${pen ? 'L' : 'M'}${L + (i + .5) * w},${y(v)}`;
    pen = true;
    return cmd;
  }).join('') : '';
  return <div className="chart">
    {series.length > 1 && <div className="legend">{series.map((s) => <span key={s.key}><i style={{ background: s.color }} />{s.label}</span>)}</div>}
    <svg ref={box} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={series.map((s) => s.label).join(' and ') + ' over time'} onMouseLeave={() => setHover(null)}
      style={onPick && hover !== null && total(slots[hover]) ? { cursor: 'pointer' } : undefined} onClick={() => { if (hover !== null && onPick && total(slots[hover])) onPick(slots[hover]); }}
      onMouseMove={(e) => {
        const r = box.current!.getBoundingClientRect();
        const i = Math.floor(((e.clientX - r.left) / r.width * W - L) / w);
        setHover(i >= 0 && i < slots.length ? i : null);
      }}>
      {[0, .5, 1].map((f) => <g key={f}><line x1={L} x2={W} y1={y(max * f)} y2={y(max * f)} className={f ? 'grid' : 'axis'} /><text x={L - 6} y={y(max * f) + 4} textAnchor="end">{(format ?? compact)(max * f)}</text></g>)}
      {slots.map((r, i) => i % every === 0 && i < slots.length - every / 3 && <text key={r.t} x={L + (i + .5) * w} y={H - 6} textAnchor={i ? 'middle' : 'start'}>{tick(r.t)}</text>)}
      {hover !== null && <rect x={L + hover * w} y={T} width={w} height={H - T - B} className="hover" />}
      {line ? <path d={path} fill="none" stroke={series[0]!.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
        : slots.map((r, i) => {
          let base = 0;
          return series.map((s) => {
            const v = r[s.key] ?? 0;
            if (!v) return null;
            const top = y(base + v), bottom = y(base) - (base ? 1.5 : 0);
            base += v;
            return <rect key={s.key + r.t} x={L + i * w + 1} width={Math.min(24, Math.max(1, w - 2))} y={top} height={Math.max(1, bottom - top)} rx={Math.min(2, w / 4)} fill={s.color} />;
          });
        })}
    </svg>
    {at && <div className="tip" style={{ left: `${Math.min(80, Math.max(8, (L + (hover! + .5) * w) / W * 100))}%` }}>
      <b>{label ? label(at) : daily ? tick(at.t) : dateTime(at.t)}</b>{series.map((s) => <span key={s.key}><i style={{ background: s.color }} />{s.label}: {at[s.key] == null ? (line ? 'no data' : 0) : (format ?? num)(Math.round(at[s.key]))}{at[s.key] != null && unit}</span>)}</div>}
  </div>;
}
