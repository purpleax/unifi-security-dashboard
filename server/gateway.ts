// Read-only connection to the gateway, with certificate pinning.
import https from 'node:https';
import tls from 'node:tls';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const dataDir = process.env.DATA_DIR ?? join(import.meta.dirname, '..', 'data');
export const [host = '', port = '443'] = (process.env.UNIFI_HOST ?? '').split(':');
const key = (process.env.UNIFI_API_KEY ?? '').trim();
const pinFile = join(dataDir, 'gateway-cert');

export class CertificateChanged extends Error {}

export function requireConfig() {
  if (!host || !key) {
    console.error('Set UNIFI_HOST and UNIFI_API_KEY in .env first.');
    process.exit(1);
  }
}

// The gateway's certificate is self-signed, so remember its fingerprint on first
// use and refuse a different one. Checked before the API key is ever sent.
function connect(): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port: Number(port), rejectUnauthorized: false });
    socket.setTimeout(20_000, () => socket.destroy(new Error('timed out')));
    socket.once('error', reject);
    socket.once('secureConnect', () => {
      const seen = socket.getPeerCertificate().fingerprint256;
      const pinned = existsSync(pinFile) ? readFileSync(pinFile, 'utf8').trim() : null;
      if (!pinned) {
        mkdirSync(dataDir, { recursive: true });
        writeFileSync(pinFile, seen + '\n');
        console.log(`Trusting gateway certificate on first use: ${seen}`);
      } else if (pinned !== seen) {
        socket.destroy();
        return reject(new CertificateChanged('Gateway certificate changed, so the API key was not sent. If you expected this, delete data/gateway-cert and restart.'));
      }
      resolve(socket);
    });
  });
}

export async function call(method: 'GET' | 'POST', path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const socket = await connect();
  const payload = body === undefined ? undefined : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    socket.once('error', reject);
    const req = https.request({
      method, path, host, port: Number(port),
      createConnection: () => socket, // only honoured when no agent option is set
      headers: {
        'X-API-KEY': key, Accept: 'application/json', Connection: 'close',
        ...(payload && { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }),
      },
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', reject);
      res.on('end', () => {
        let json: any;
        try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* not JSON */ }
        resolve({ status: res.statusCode ?? 0, json });
      });
    });
    req.on('error', reject);
    req.end(payload);
  });
}
