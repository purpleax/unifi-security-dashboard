import { useEffect, useState } from 'react';
import data from '../../server/countries.json';

export const COUNTRIES = data as unknown as Record<string, [name: string, lat: number, lng: number, code: number]>;
// The main country, and how many others.
export const countryOf = (r: { country?: string | null; countries?: number }) => countryName(r.country) + ((r.countries ?? 0) > 1 ? ` +${r.countries! - 1}` : '');
export const countryName = (c?: string | null) => !c || c === '??' ? 'Unknown' : COUNTRIES[c]?.[0] ?? c;
export const num = (n: number) => (n ?? 0).toLocaleString();
export const compact = (n: number) => Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 }).format(n);
export function bytes(n: number) {
  const units = ['B', 'kB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}
export function ago(t: number | null | undefined) {
  if (!t) return 'never';
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export const clock = (t: number) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
export const dateTime = (t: number) => new Date(t).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

const DAY = 86_400_000, SPANS: [string, number][] = [['1h', DAY / 24], ['24h', DAY], ['7d', 7 * DAY], ['14d', 14 * DAY], ['30d', 30 * DAY]];
// The shortest period in the log that still reaches back this far, with a minute to spare.
export const reach = (t: number) => SPANS.find(([, ms]) => Date.now() - ms + 60_000 < t)?.[0] ?? '1y';

export async function getJson(path: string, params: Record<string, string>) {
  const r = await fetch(`${path}?${new URLSearchParams(params)}`);
  if (!r.ok) throw new Error((await r.json().catch(() => null))?.error ?? `Error ${r.status}`);
  return r.json();
}

export const post = (path: string, params: Record<string, string> = {}) => fetch(`${path}?${new URLSearchParams(params)}`, { method: 'POST', headers: { 'X-Dashboard': '1' } });

// Fetches now and on a timer, keeping the previous data on screen while it reloads.
export function useData(path: string, params: Record<string, string>, ms = 30_000) {
  const [state, set] = useState<{ data: any; error: string | null; path: string }>({ data: null, error: null, path });
  const query = JSON.stringify(params);
  useEffect(() => {
    let live = true, timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const data = await getJson(path, JSON.parse(query));
        if (live) set({ data, error: null, path });
      } catch (e: any) {
        if (live) set((s) => ({ ...s, error: e.message }));
      }
      if (live) timer = setTimeout(load, ms);
    };
    void load();
    return () => { live = false; clearTimeout(timer); };
  }, [path, query, ms]);
  return state;
}

export interface Filters { range: string; device: string }
// Narrows the log to the connections behind something shown elsewhere.
export interface LogView { kind?: string; action?: string; q?: string; at?: string; dns?: string; listed?: string; scan?: string; peers?: string; attempt?: string; from?: string; place?: string }
// Which event the timeline is about: one connection, an alert, or whatever a device or address was doing at a time.
export interface EventView { flow?: string; alert?: string; device?: string; ip?: string; at?: string; day?: string; key?: string; mins?: string; home?: string }
export const EVENT_KEYS = ['flow', 'alert', 'device', 'ip', 'at', 'day', 'key', 'mins', 'home'] as const;
export function openTimeline(event: EventView, replace = false) {
  const hash = `#timeline?${new URLSearchParams(Object.entries(event).filter(([, v]) => v) as [string, string][])}`;
  if (replace) location.replace(hash); else { location.hash = hash; scrollTo(0, 0); }
}
export type Show = (view: LogView & { device?: string; range?: string }) => void;
export const params = (f: Filters) => ({ range: f.range, ...(f.device && { device: f.device }) });
