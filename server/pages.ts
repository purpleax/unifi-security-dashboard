import { Worker } from 'node:worker_threads';
import { BadRequest } from './api.ts';

// Looking back over a month can take a slow machine seconds, and nothing else can happen on
// the same thread meanwhile. So pages are worked out on a thread of their own, which only
// reads, and this one stays free to record connections and answer everything else.
export type Notice = 'owners' | 'lists' | 'history' | 'behaviour';
export interface Pages { ask(path: string, query: string): Promise<unknown>; tell(notice: Notice): void; close(): Promise<unknown> }

export function openPages(dir: string): Pages {
  let worker: Worker | undefined, last = 0, closed = false;
  const waiting = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  // What a replacement thread has to load again.
  const loaded = new Set<Notice>();
  const start = () => {
    const w = new Worker(new URL('./pages-thread.ts', import.meta.url), { workerData: dir });
    worker = w;
    w.on('message', ({ id, body, error, bad }) => {
      const asked = waiting.get(id);
      waiting.delete(id);
      if (error === undefined) asked?.resolve(body); else asked?.reject(bad ? new BadRequest(error) : new Error(error));
    });
    w.on('error', (e) => console.error('pages:', e));
    w.on('exit', () => {
      if (worker === w) worker = undefined;
      if (closed) return;
      for (const { reject } of waiting.values()) reject(new Error('the page could not be worked out'));
      waiting.clear();
    });
    for (const notice of loaded) w.postMessage({ notice });
    return w;
  };
  start();
  return {
    ask: (path, query) => new Promise((resolve, reject) => {
      if (closed) return reject(new Error('closing'));
      const id = ++last, w = worker ?? start();
      waiting.set(id, { resolve, reject });
      w.postMessage({ id, path, query });
    }),
    tell(notice) {
      if (notice === 'owners' || notice === 'lists') loaded.add(notice);
      worker?.postMessage({ notice });
    },
    close() { closed = true; return worker?.terminate() ?? Promise.resolve(); },
  };
}
