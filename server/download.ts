import { renameSync, writeFileSync } from 'node:fs';

// Public lists are fetched whole and searched here. Nothing about your network is in the request.
export async function download(url: string, maxBytes: number) {
  const res = await fetch(url, { signal: AbortSignal.timeout(120_000) });
  if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const part of res.body) {
    if ((size += part.length) > maxBytes) throw new Error('the list is too large');
    parts.push(part);
  }
  return Buffer.concat(parts);
}

// A crash part way through a write must not leave half a list behind.
export function replaceFile(file: string, bytes: Uint8Array) {
  writeFileSync(`${file}.new`, bytes);
  renameSync(`${file}.new`, file);
}
