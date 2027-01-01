import { setImmediate as breathe } from 'node:timers/promises';
import { parentPort, workerData } from 'node:worker_threads';
import { api, BadRequest } from './api.ts';
import { changed, forgetDays } from './behaviour.ts';
import { openReader } from './db.ts';
import { loadSavedOwners } from './owners.ts';
import { loadSavedLists } from './threatlists.ts';
import type { Notice } from './pages.ts';

const db = openReader(workerData), port = parentPort!;

// A page that was slow to work out changes little in a minute, so the same question gets the same answer.
const SLOW = 250, KEEP = 60_000;
const kept = new Map<string, { at: number; body: unknown }>();
function answer(path: string, query: string) {
  const key = `${path}?${query}`, now = Date.now();
  for (const [k, v] of kept) if (now - v.at >= KEEP) kept.delete(k);
  const old = kept.get(key);
  if (old) return old.body;
  const body = api(db, path, new URLSearchParams(query));
  if (Date.now() - now >= SLOW) kept.set(key, { at: now, body });
  return body;
}

async function take(notice: Notice) {
  if (notice === 'owners') await loadSavedOwners(workerData);
  if (notice === 'lists') loadSavedLists(workerData);
  if (notice === 'history') forgetDays(db);
  changed(db);
  kept.clear();
}

port.on('message', async ({ id, path, query, notice }) => {
  if (notice) return take(notice).catch((e) => console.error(`pages: ${notice}: ${e.message}`));
  await breathe();
  try { port.postMessage({ id, body: answer(path, query) }); } catch (e: any) {
    if (!(e instanceof BadRequest)) console.error(e);
    port.postMessage({ id, error: e.message ?? 'failed', bad: e instanceof BadRequest });
  }
});
