/**
 * A relay on the gateway's Authority Server address. It forwards every request to the real server unchanged. When armed, it
 *   - keeps ONE ticket answer from reaching the gateway: the server has issued the ticket, the gateway does not learn it (the lost
 *     answer, or the power cut, the exactly-once rules are about); or
 *   - lets ONE ticket request wait before it is passed on, so a test can bring other triggers into that window.
 * It never answers in the server's place.
 */
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http';

/** What the Authority Server answered to a ticket request. */
export interface TicketAnswer { status: number; body: Record<string, any> }

export interface AsRelay {
  /** The body of every ticket request that reached the real Authority Server, in order. */
  ticketRequests: Array<Record<string, any>>;
  /**
   * Arm the relay: the next ticket answer is read in full and NOT delivered. `then` runs first (e.g. kill the gateway); after it
   * the gateway's connection is closed without an answer. Resolves with the withheld answer.
   */
  withholdNextTicketAnswer(then?: () => Promise<void>): Promise<TicketAnswer>;
  /** Arm the relay: the next ticket request waits until `release()`. `arrived` resolves when it is here; later ones pass at once. */
  holdNextTicketRequest(): { arrived: Promise<void>; release: () => void };
  /** How often this path was asked for with GET (answers delivered to the gateway). */
  reads(path: string): number;
  close(): Promise<void>;
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export async function startAsRelay(o: { port: number; asPort: number }): Promise<AsRelay> {
  const ticketRequests: AsRelay['ticketRequests'] = [];
  const readCounts = new Map<string, number>();
  let gate: { arrived: () => void; released: Promise<void> } | null = null;
  let armed: { then: () => Promise<void>; resolve: (a: TicketAnswer) => void; reject: (e: unknown) => void } | null = null;

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const body = await readBody(req);
    const url = req.url ?? '/';
    const isTicket = req.method === 'POST' && url.startsWith('/api/as/ticket');
    if (isTicket) ticketRequests.push(JSON.parse(body.toString('utf8')) as Record<string, any>);
    if (isTicket && gate) {
      const g = gate;
      gate = null;
      g.arrived();
      await g.released;
    }
    const up = httpRequest(
      { host: '127.0.0.1', port: o.asPort, path: url, method: req.method, headers: { ...req.headers, host: `localhost:${o.asPort}` } },
      (ur) => {
        if (isTicket && armed) {
          const hold = armed;
          armed = null;
          readBody(ur)
            .then(async (raw) => {
              const answer = { status: ur.statusCode ?? 0, body: JSON.parse(raw.toString('utf8')) as Record<string, any> };
              await hold.then();
              res.destroy();
              hold.resolve(answer);
            })
            .catch((e) => { res.destroy(); hold.reject(e); });
          return;
        }
        res.writeHead(ur.statusCode ?? 502, ur.headers);
        ur.pipe(res);
        if (req.method === 'GET') res.on('finish', () => readCounts.set(url, (readCounts.get(url) ?? 0) + 1));
      },
    );
    up.on('error', (e) => { res.writeHead(502, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: String(e) })); });
    up.end(body);
  }

  const server = createServer((req, res) => { handle(req, res).catch(() => res.destroy()); });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(o.port, '127.0.0.1', () => resolve());
  });
  return {
    ticketRequests,
    withholdNextTicketAnswer: (then = async () => {}) =>
      new Promise<TicketAnswer>((resolve, reject) => { armed = { then, resolve, reject }; }),
    holdNextTicketRequest: () => {
      let arrivedNow!: () => void;
      let release!: () => void;
      const arrived = new Promise<void>((r) => { arrivedNow = r; });
      gate = { arrived: arrivedNow, released: new Promise<void>((r) => { release = r; }) };
      return { arrived, release };
    },
    reads: (path) => readCounts.get(path) ?? 0,
    close: () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }),
  };
}
