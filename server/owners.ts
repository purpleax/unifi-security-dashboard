import { existsSync, readFileSync, statSync } from 'node:fs';
import { isIPv4, isIPv6 } from 'node:net';
import { join } from 'node:path';
import { gunzip, gunzipSync } from 'node:zlib';
import { promisify } from 'node:util';
import { setImmediate as breathe } from 'node:timers/promises';
import { download, replaceFile } from './download.ts';

// Who runs each outside address, from the public-domain IPtoASN list. The whole list is
// downloaded and searched here, so the addresses your devices contact are never sent out.
const SOURCE = 'https://iptoasn.com/data/ip2asn-combined.tsv.gz';
const WEEK = 7 * 86_400_000, MAX_BYTES = 60_000_000;

interface Ranges<T extends Uint32Array | BigUint64Array> { start: T; end: T; name: Uint32Array }
let v4: Ranges<Uint32Array> | undefined, v6: Ranges<BigUint64Array> | undefined, names: string[] = [];
const known = new Map<string, string | null>();

// Entries read "LABEL - Company" or "LABEL Company". A few give a street address as the company.
export function ownerName(text: string) {
  const dash = text.indexOf(' - '), space = text.indexOf(' ');
  const [label, name] = dash > 0 ? [text.slice(0, dash), text.slice(dash + 3)] : space > 0 ? [text.slice(0, space), text.slice(space + 1)] : [text, text];
  return (/^No\.? ?\d|\b(street|avenue|road|building)\b/i.test(name) ? label : name).trim() || label;
}

const number4 = (ip: string) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
// The first half of an IPv6 address. Networks are never announced in anything smaller.
function number6(ip: string) {
  const [head = '', tail] = ip.split('::'), left = head ? head.split(':') : [], right = tail ? tail.split(':') : [];
  const missing = tail === undefined ? 0 : 8 - left.length - right.length - (right.at(-1)?.includes('.') ? 1 : 0);
  return [...left, ...Array(Math.max(0, missing)).fill('0'), ...right].slice(0, 4).reduce((n, part) => n << 16n | BigInt(`0x${part || 0}`), 0n);
}

const LIMIT = { maxOutputLength: 400_000_000 };
export function loadOwners(gz: Uint8Array, least?: number) { for (const _ of read(gunzipSync(gz, LIMIT), least)); }
// The same, a little at a time. In one go it would hold up everything else for seconds on a slow machine.
async function loadGently(gz: Uint8Array, least?: number) { for (const _ of read(await promisify(gunzip)(gz, LIMIT) as Buffer, least)) await breathe(); }

function* read(data: Buffer, least = 300_000) {
  let lines = 1;
  for (let at = data.indexOf(10); at >= 0; at = data.indexOf(10, at + 1)) lines++;
  const a = { start: new Uint32Array(lines), end: new Uint32Array(lines), name: new Uint32Array(lines) };
  const b = { start: new BigUint64Array(lines), end: new BigUint64Array(lines), name: new Uint32Array(lines) };
  const list: string[] = [], index = new Map<string, number>();
  let n4 = 0, n6 = 0, done = 0;
  for (let at = 0; at < data.length;) {
    if (++done % 5_000 === 0) yield;
    // Read a line at a time: pieces cut from one big string would keep all of it in memory.
    let stop = data.indexOf(10, at);
    if (stop < 0) stop = data.length;
    const [start, end, asn, , about] = data.toString('utf8', at, stop).split('\t');
    at = stop + 1;
    if (!start || !end || !about || asn === '0') continue;
    const six = start.includes(':');
    if (six && !start.endsWith('::')) continue;
    let i = index.get(about);
    if (i === undefined) { i = list.push(ownerName(about)) - 1; index.set(about, i); }
    if (six) { b.start[n6] = number6(start); b.end[n6] = number6(end); b.name[n6++] = i; }
    else { a.start[n4] = number4(start); a.end[n4] = number4(end); a.name[n4++] = i; }
  }
  if (n4 + n6 < least) throw new Error('the owner list is incomplete');
  for (const [starts, n] of [[a.start, n4], [b.start, n6]] as const)
    for (let i = 1; i < n; i++) if (starts[i]! < starts[i - 1]!) throw new Error('the owner list is out of order');
  v4 = { start: a.start.slice(0, n4), end: a.end.slice(0, n4), name: a.name.slice(0, n4) };
  v6 = { start: b.start.slice(0, n6), end: b.end.slice(0, n6), name: b.name.slice(0, n6) };
  names = list;
  known.clear();
}

function find(r: Ranges<any> | undefined, ip: number | bigint) {
  if (!r) return null;
  let low = 0, high = r.start.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (r.start[mid] <= ip) low = mid + 1; else high = mid - 1;
  }
  return high >= 0 && r.end[high] >= ip ? names[r.name[high]!]! : null;
}

export function ownerOf(ip: string): string | null {
  let owner = known.get(ip);
  if (owner !== undefined) return owner;
  owner = isIPv4(ip) ? find(v4, number4(ip)) : isIPv6(ip) ? find(v6, number6(ip)) : null;
  if (known.size > 200_000) known.clear();
  known.set(ip, owner);
  return owner;
}

// Loads the saved list, and fetches a new one when it is a week old. A bad download never
// replaces a good list. Returns true when the owners changed.
export async function keepOwners(dir: string, now = Date.now(), get: () => Promise<Uint8Array> = () => download(SOURCE, MAX_BYTES), least?: number) {
  const file = join(dir, 'ip-owners.tsv.gz');
  let changed = false;
  if (!v4 && existsSync(file)) {
    try { await loadGently(readFileSync(file), least); changed = true; } catch (e: any) { console.error(`network owners: saved list unusable (${e.message})`); }
  }
  if (v4 && existsSync(file) && now - statSync(file).mtimeMs < WEEK) return changed;
  const gz = await get();
  await loadGently(gz, least);
  replaceFile(file, gz);
  return true;
}
export async function loadSavedOwners(dir: string) { await loadGently(readFileSync(join(dir, 'ip-owners.tsv.gz'))); }
export const forgetOwners = () => { v4 = v6 = undefined; names = []; known.clear(); };
