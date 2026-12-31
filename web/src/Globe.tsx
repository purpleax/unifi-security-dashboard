import { geoDistance, geoGraticule10, geoInterpolate, geoNaturalEarth1, geoOrthographic, geoPath } from 'd3-geo';
import { useEffect, useRef, useState } from 'react';
import { feature } from 'topojson-client';
import type { Topology } from 'topojson-specification';
import world from 'world-atlas/countries-110m.json';
import { bytes, clock, COUNTRIES, countryName, getJson, num, type Filters } from './lib';
import { Action, Empty, Remote } from './ui';

interface Item { seq: number; time: number; device: string; name: string; ip: string; owner: string | null; listed: string | null; domain: string | null; inferred: boolean; country: string | null; direction: string; action: string; protocol: string; port: number; bytes: number; born: number }
const land = feature(world as unknown as Topology, (world as any).objects.countries) as any;
const LIFE = 60_000, DRAW = 1_400;
const hash = (s: string) => { let h = 7; for (const c of s) h = (h * 31 + c.charCodeAt(0)) | 0; return Math.abs(h); };

export function LiveMap({ filters }: { filters: Filters }) {
  const [items, setItems] = useState<Item[]>([]);
  const [home, setHome] = useState<[number, number] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [flat, setFlat] = useState(false);
  const [paused, setPaused] = useState(false);
  const [country, setCountry] = useState<string | null>(null);
  const [checked, setChecked] = useState(0);

  useEffect(() => {
    if (paused) return;
    let after = 0, live = true, first = true, timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const r = await getJson('/api/live', { after: String(after) });
        if (!live) return;
        const now = Date.now(), n = r.rows.length;
        // Spread each batch over the poll interval so arcs don't all launch together.
        const fresh = r.rows.map((x: any, i: number) => ({ ...x, born: first ? now - Math.min(LIFE - 5000, now - x.time) : now + i / n * 2500 }));
        setItems((old) => [...fresh.reverse(), ...(first ? [] : old)].slice(0, 400));
        after = r.seq; first = false;
        if (r.home) setHome((h) => h && h[0] === r.home[0] && h[1] === r.home[1] ? h : r.home);
        setError(null); setChecked(now);
      } catch (e: any) { if (live) setError(e.message); }
      if (live) timer = setTimeout(poll, 3000);
    };
    void poll();
    return () => { live = false; clearTimeout(timer); };
  }, [paused]);

  const mine = filters.device ? items.filter((i) => i.device === filters.device) : items;
  const shown = country ? mine.filter((i) => (i.country ?? '??') === country) : mine;
  const tally = new Map<string, number>();
  mine.forEach((i) => tally.set(i.country ?? '??', (tally.get(i.country ?? '??') ?? 0) + 1));

  return <div className="live">
    <section className="card globe">
      <header className="row"><div><h2>Live connections</h2>
        <p>{paused ? 'Paused' : error ? `Can't refresh: ${error}` : checked ? 'Each line appears a few seconds after a connection ends' : 'Connecting…'}</p></div>
        <div className="buttons"><button aria-pressed={!flat} onClick={() => setFlat(false)}>Globe</button><button aria-pressed={flat} onClick={() => setFlat(true)}>Flat map</button>
          <button onClick={() => setPaused(!paused)}>{paused ? 'Resume' : 'Pause'}</button></div></header>
      <Canvas items={shown} home={home} flat={flat} selected={country} onPick={setCountry} />
      <div className="legend"><span><i className="allowed" />Allowed</span><span><i className="blocked" />Blocked</span><span>Lines end at the country, not the exact place</span></div>
      {!home && checked > 0 && <p className="notice">Your home position isn't known yet, so lines can't be drawn. Set HOME_LOCATION in .env, for example 54,-2.</p>}
    </section>
    <section className="card feed">
      <header className="row"><div><h2>{country ? countryName(country) : 'Latest connections'}</h2><p>{num(shown.length)} received{country ? '' : ` from ${tally.size} ${tally.size === 1 ? 'country' : 'countries'}`}</p></div>
        {country && <button onClick={() => setCountry(null)}>Show all</button>}</header>
      {!country && <div className="chips">{[...tally].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([c, n]) => <button key={c} onClick={() => setCountry(c)}>{countryName(c)} <b>{n}</b></button>)}</div>}
      {!shown.length ? <Empty>Waiting for the next connection…</Empty> : <ol>{shown.slice(0, 80).map((i) => <li key={i.seq}>
        <div><b>{i.name}</b> <span aria-label={i.direction === 'incoming' ? 'contacted by' : 'to'}>{i.direction === 'incoming' ? '←' : '→'}</span> <Remote ip={i.ip} domain={i.domain} inferred={i.inferred} owner={i.owner} listed={i.listed} /></div>
        <small>{clock(i.time)} · {countryName(i.country)} · {i.protocol}/{i.port} · {bytes(i.bytes)} {i.action === 'blocked' && <Action value="blocked" />}</small></li>)}</ol>}
    </section>
  </div>;
}

function Canvas({ items, home, flat, selected, onPick }: { items: Item[]; home: [number, number] | null; flat: boolean; selected: string | null; onPick: (c: string | null) => void }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [tip, setTip] = useState<{ x: number; y: number; country: string; n: number } | null>(null);
  const props = useRef({ items, home, flat, selected });
  props.current = { items, home, flat, selected };
  const view = useRef({ rot: null as [number, number] | null, zoom: 1, drag: null as { x: number; y: number; moved: boolean } | null, idleAt: 0, dots: [] as { x: number; y: number; r: number; c: string; n: number }[] });

  useEffect(() => {
    const el = canvas.current!, ctx = el.getContext('2d')!, v = view.current;
    const still = matchMedia('(prefers-reduced-motion: reduce)');
    let css = getComputedStyle(el), frame = 0, last = performance.now();
    const colors = () => { css = getComputedStyle(el); };
    const scheme = matchMedia('(prefers-color-scheme: dark)');
    scheme.addEventListener('change', colors);
    const wheel = (e: WheelEvent) => { e.preventDefault(); v.zoom = Math.min(6, Math.max(1, v.zoom * Math.exp(-e.deltaY / 500))); v.idleAt = performance.now(); };
    el.addEventListener('wheel', wheel, { passive: false });

    const draw = (at: number) => {
      frame = requestAnimationFrame(draw);
      const { items, home, flat, selected } = props.current;
      const W = el.clientWidth, H = el.clientHeight, dpr = devicePixelRatio || 1;
      if (el.width !== Math.round(W * dpr) || el.height !== Math.round(H * dpr)) { el.width = Math.round(W * dpr); el.height = Math.round(H * dpr); }
      if (!W || !H) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      v.rot ??= home ? [-home[1], -Math.max(-45, Math.min(45, home[0] * .6))] : null;
      const rot = v.rot ?? [0, -20];
      if (!flat && !still.matches && !v.drag && at - v.idleAt > 4000) rot[0] += (at - last) * .003;
      last = at;

      const R = Math.min(W, H) * .42 * v.zoom;
      const projection = flat
        ? geoNaturalEarth1().fitExtent([[8, 8], [W - 8, H - 8]], { type: 'Sphere' })
        : geoOrthographic().scale(R).translate([W / 2, H / 2]).rotate(rot).clipAngle(90);
      if (flat && v.zoom > 1) projection.scale(projection.scale() * v.zoom).rotate([rot[0], 0]);
      const path = geoPath(projection, ctx);
      const color = (n: string) => css.getPropertyValue(n).trim();
      const fill = (o: any, c: string) => { ctx.beginPath(); path(o); ctx.fillStyle = c; ctx.fill(); };
      fill({ type: 'Sphere' }, color('--sea'));
      ctx.lineWidth = .5; ctx.strokeStyle = color('--grid'); ctx.beginPath(); path(geoGraticule10()); ctx.stroke();
      fill(land, color('--land'));
      ctx.strokeStyle = color('--sea'); ctx.beginPath(); path(land); ctx.stroke();

      const centre: [number, number] = [-rot[0], -rot[1]];
      const visible = (p: [number, number]) => flat || geoDistance(p, centre) < Math.PI / 2;
      const now = Date.now(), counts = new Map<string, { n: number; bad: boolean; fresh: number }>();
      for (const i of items) {
        const age = now - i.born, place = i.country ? COUNTRIES[i.country] : undefined;
        if (!place || age < 0) continue;
        const c = counts.get(i.country!) ?? { n: 0, bad: false, fresh: 0 };
        c.n++; c.bad ||= i.action === 'blocked'; c.fresh = Math.max(c.fresh, 1 - age / LIFE);
        counts.set(i.country!, c);
        if (!home || age > LIFE) continue;

        const a: [number, number] = [home[1], home[0]], b: [number, number] = [place[2], place[1]];
        const between = geoInterpolate(...(i.direction === 'incoming' ? [b, a] : [a, b]) as [[number, number], [number, number]]);
        // Different heights keep lines to the same country apart.
        const far = geoDistance(a, b), lift = Math.min(.45, .06 + far * .14) * (.65 + hash(i.device + i.ip) % 70 / 100);
        const point = (t: number): [number, number] | null => {
          const p = between(t), xy = projection(p), up = Math.sin(Math.PI * t) * lift;
          if (!xy) return null;
          if (flat) return [xy[0], xy[1] - up * H * .35];
          const d = geoDistance(p, centre), k = 1 + up;
          // Behind the globe, unless the line is high enough to clear the edge.
          if (d > Math.PI / 2 && k * Math.sin(d) < 1) return null;
          const raw = geoOrthographic().scale(R).translate([W / 2, H / 2]).rotate(rot).clipAngle(null as any)(p)!;
          return [W / 2 + (raw[0] - W / 2) * k, H / 2 + (raw[1] - H / 2) * k];
        };
        const head = still.matches ? 1 : Math.min(1, age / DRAW), steps = 36;
        ctx.strokeStyle = color(i.action === 'blocked' ? '--bad' : '--series');
        ctx.globalAlpha = Math.max(.06, .85 * (1 - age / LIFE));
        ctx.lineWidth = 1.6; ctx.beginPath();
        let pen = false, tipAt: [number, number] | null = null, before = 0;
        for (let s = 0; s <= steps * head; s++) {
          const p = point(s / steps);
          if (!p) { pen = false; continue; }
          if (pen && flat && Math.abs(p[0] - before) > W / 2) pen = false; // crossed the edge of the map
          pen ? ctx.lineTo(...p) : ctx.moveTo(...p);
          before = p[0]; pen = true; tipAt = p;
        }
        ctx.stroke();
        if (head < 1 && tipAt) { ctx.globalAlpha = 1; ctx.fillStyle = ctx.strokeStyle; ctx.beginPath(); ctx.arc(...tipAt, 3, 0, 7); ctx.fill(); }
      }
      ctx.globalAlpha = 1;

      v.dots = [];
      const dot = (p: [number, number], r: number, c: string) => {
        const xy = visible(p) && projection(p);
        if (!xy) return null;
        ctx.beginPath(); ctx.arc(xy[0], xy[1], r, 0, 7); ctx.fillStyle = c; ctx.fill();
        ctx.lineWidth = 2; ctx.strokeStyle = color('--surface'); ctx.stroke();
        return xy;
      };
      ctx.font = '12px system-ui, sans-serif'; ctx.textAlign = 'center';
      const label = (text: string, x: number, y: number) => { ctx.lineWidth = 3; ctx.strokeStyle = color('--surface'); ctx.strokeText(text, x, y); ctx.fillStyle = color('--ink'); ctx.fillText(text, x, y); };
      const ranked = [...counts].sort((x, y) => y[1].n - x[1].n), taken: number[][] = [];
      for (const [c, info] of ranked) {
        const place = COUNTRIES[c]!, r = Math.min(12, 4 + Math.sqrt(info.n));
        const xy = dot([place[2], place[1]], r, color(info.bad ? '--bad' : '--series'));
        if (!xy) continue;
        v.dots.push({ x: xy[0], y: xy[1], r, c, n: info.n });
        const half = ctx.measureText(place[0]).width / 2, y = xy[1] - r - 5;
        if (c === selected || taken.length < 8 && !taken.some(([tx, ty, th]) => Math.abs(tx! - xy[0]) < th! + half + 6 && Math.abs(ty! - y) < 15)) {
          taken.push([xy[0], y, half]); label(place[0], xy[0], y);
        }
      }
      if (home) { const xy = dot([home[1], home[0]], 6, color('--ink')); if (xy) label('Home', xy[0], xy[1] + 20); }
    };
    frame = requestAnimationFrame(draw);
    return () => { cancelAnimationFrame(frame); scheme.removeEventListener('change', colors); el.removeEventListener('wheel', wheel); };
  }, []);

  const find = (e: React.PointerEvent) => {
    const r = canvas.current!.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    return { x, y, dot: view.current.dots.find((d) => Math.hypot(d.x - x, d.y - y) < Math.max(12, d.r + 4)) };
  };
  return <div className="stage">
    <canvas ref={canvas} role="img" aria-label="World map of live connections from home. The same connections are listed beside it."
      onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); view.current.drag = { x: e.clientX, y: e.clientY, moved: false }; }}
      onPointerMove={(e) => {
        const v = view.current;
        if (v.drag) {
          const dx = e.clientX - v.drag.x, dy = e.clientY - v.drag.y;
          if (!v.drag.moved && Math.hypot(dx, dy) < 4) return;
          v.rot ??= [0, -20];
          v.rot[0] += dx * .25 / v.zoom; v.rot[1] = Math.max(-80, Math.min(80, v.rot[1] - dy * .25 / v.zoom));
          v.drag = { x: e.clientX, y: e.clientY, moved: true }; v.idleAt = performance.now(); setTip(null);
          return;
        }
        const { x, y, dot } = find(e);
        if (dot) v.idleAt = performance.now();
        setTip(dot ? { x, y, country: dot.c, n: dot.n } : null);
      }}
      onPointerUp={(e) => { const moved = view.current.drag?.moved; view.current.drag = null; if (!moved) onPick(find(e).dot?.c ?? null); }}
      onPointerLeave={() => setTip(null)} />
    {tip && <div className="tip" style={{ left: tip.x, top: tip.y - 12 }}><b>{countryName(tip.country)}</b><span>{num(tip.n)} recent. Click to list them.</span></div>}
  </div>;
}
