/**
 * A local SMTP receiver: the Authority Server's real SMTP transport (EMAIL_TRANSPORT=smtp, nodemailer) delivers to it, and
 * a test reads the email exactly as it was sent. Used where the subject is what a person does with the email (open its
 * link, type its code), so the test takes the link from the delivered message, never from a log line or a URL it builds.
 *
 * Plain SMTP on 127.0.0.1, no STARTTLS offered (nodemailer then sends in the clear), no authentication. Multipart and
 * quoted-printable / base64 bodies are decoded; nothing else of MIME is needed for the mails the AS sends.
 */
import { createServer, type Server } from 'node:net';

export interface Mail {
  raw: string;
  to: string;
  subject: string;
  html: string;
  text: string;
}

export interface SmtpSink {
  mails: Mail[];
  close(): Promise<void>;
  /** The newest mail to this address whose subject matches, once it arrived. */
  waitFor(to: string, subject: RegExp, ms?: number): Promise<Mail>;
}

function decodeQuotedPrintable(s: string): string {
  const bytes: number[] = [];
  const soft = s.replace(/=\r?\n/g, '');
  for (let i = 0; i < soft.length; i++) {
    const c = soft[i];
    if (c === '=' && /^[0-9A-Fa-f]{2}$/.test(soft.slice(i + 1, i + 3))) {
      bytes.push(parseInt(soft.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(...Buffer.from(c, 'utf8'));
    }
  }
  return Buffer.from(bytes).toString('utf8');
}

function decodePart(headers: string, body: string): string {
  const enc = /content-transfer-encoding:\s*([^\s;]+)/i.exec(headers)?.[1]?.toLowerCase();
  if (enc === 'quoted-printable') return decodeQuotedPrintable(body);
  if (enc === 'base64') return Buffer.from(body.replace(/\s+/g, ''), 'base64').toString('utf8');
  return body;
}

/** Split one MIME entity into its leaf parts: [headers, decoded body]. */
function leafParts(entity: string): Array<[string, string]> {
  const split = entity.search(/\r?\n\r?\n/);
  const headers = split < 0 ? entity : entity.slice(0, split);
  const body = split < 0 ? '' : entity.slice(split).replace(/^\r?\n\r?\n/, '');
  const unfolded = headers.replace(/\r?\n[ \t]+/g, ' ');
  const boundary = /content-type:\s*multipart\/[^;]+;[^\n]*boundary="?([^";\r\n]+)"?/i.exec(unfolded)?.[1];
  if (!boundary) return [[unfolded, decodePart(unfolded, body)]];
  return body
    .split(`--${boundary}`)
    .slice(1)
    .filter((p) => !p.startsWith('--'))
    .flatMap((p) => leafParts(p.replace(/^\r?\n/, '')));
}

function parse(raw: string): Mail {
  const split = raw.search(/\r?\n\r?\n/);
  const top = (split < 0 ? raw : raw.slice(0, split)).replace(/\r?\n[ \t]+/g, ' ');
  const header = (name: string) => new RegExp(`^${name}:\\s*(.*)$`, 'im').exec(top)?.[1]?.trim() ?? '';
  const parts = leafParts(raw);
  const html = parts.find(([h]) => /content-type:\s*text\/html/i.test(h))?.[1] ?? '';
  const text = parts.find(([h]) => /content-type:\s*text\/plain/i.test(h))?.[1] ?? '';
  return { raw, to: header('To'), subject: header('Subject'), html, text };
}

export async function startSmtpSink(port: number): Promise<SmtpSink> {
  const mails: Mail[] = [];
  const server: Server = createServer((sock) => {
    sock.write('220 e2e-sink ESMTP\r\n');
    let buf = '';
    let inData = false;
    let data: string[] = [];
    sock.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let i: number;
      while ((i = buf.indexOf('\r\n')) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 2);
        if (inData) {
          if (line === '.') {
            inData = false;
            mails.push(parse(data.join('\r\n')));
            data = [];
            sock.write('250 queued\r\n');
          } else data.push(line.startsWith('..') ? line.slice(1) : line);
          continue;
        }
        const cmd = line.slice(0, 4).toUpperCase();
        if (cmd === 'EHLO' || cmd === 'HELO') sock.write('250 e2e-sink\r\n');
        else if (cmd === 'DATA') { inData = true; sock.write('354 end with .\r\n'); }
        else if (cmd === 'QUIT') sock.end('221 bye\r\n');
        else sock.write('250 ok\r\n');
      }
    });
    sock.on('error', () => undefined);
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve());
  });
  return {
    mails,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
    async waitFor(to, subject, ms = 30_000) {
      const end = Date.now() + ms;
      while (Date.now() < end) {
        const m = [...mails].reverse().find((x) => x.to.includes(to) && subject.test(x.subject));
        if (m) return m;
        await new Promise((r) => setTimeout(r, 200));
      }
      throw new Error(`no mail to ${to} with subject ${subject} within ${ms} ms (${mails.length} mails received)`);
    },
  };
}
