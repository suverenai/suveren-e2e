/**
 * A real HTTP relay between a gateway and the REAL Authority Server, so a test decides WHEN an answer arrives (a slow or cut
 * network after a sleep). It never makes up an answer: every status and body comes from the Authority Server.
 */
import http from 'node:http';

export interface Relay {
  url: string;
  /** Every request seen: method, path, the Authorization header's last characters, the status the server answered. */
  seen: Array<{ method: string; path: string; auth?: string; status?: number }>;
  /** Hold each answer until this resolves; undefined: pass at once. Called when the server has answered, before it is passed on. */
  hold?: (r: { method: string; path: string; status: number }) => Promise<void> | undefined;
  /** True: cut every connection without an answer (no network). */
  offline: boolean;
  close(): Promise<void>;
}

export async function asRelay(port: number, asUrl: string): Promise<Relay> {
  const target = new URL(asUrl);
  const relay: Relay = { url: `http://localhost:${port}`, seen: [], offline: false, close: async () => undefined };
  const server = http.createServer((req, res) => {
    if (relay.offline) { req.socket.destroy(); return; }
    const path = (req.url ?? '/').split('?')[0];
    const entry: Relay['seen'][number] = { method: req.method ?? 'GET', path, auth: req.headers.authorization?.slice(-6) };
    relay.seen.push(entry);
    const up = http.request({ host: target.hostname, port: target.port, method: req.method, path: req.url, headers: req.headers }, (ans) => {
      entry.status = ans.statusCode;
      const chunks: Buffer[] = [];
      ans.on('data', (c: Buffer) => chunks.push(c));
      ans.on('end', () => {
        void Promise.resolve(relay.hold?.({ method: entry.method, path, status: ans.statusCode ?? 0 })).then(() => {
          if (res.destroyed) return;
          const headers = { ...ans.headers };
          delete headers['transfer-encoding'];
          res.writeHead(ans.statusCode ?? 502, { ...headers, 'content-length': String(Buffer.concat(chunks).length) });
          res.end(Buffer.concat(chunks));
        });
      });
    });
    up.on('error', () => req.socket.destroy());
    req.pipe(up);
  });
  await new Promise<void>((ok, no) => { server.once('error', no); server.listen(port, () => ok()); });
  relay.close = () => new Promise((ok) => { server.closeAllConnections(); server.close(() => ok()); });
  return relay;
}
