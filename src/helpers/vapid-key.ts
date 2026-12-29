import { createECDH } from 'node:crypto';

/**
 * A new push (VAPID) key pair for an Authority Server the suite starts.
 *
 * The Authority Server loads `SUVEREN_VAPID_PRIVATE_KEY` only if it decodes to exactly 32 bytes
 * (apps/as/src/lib/device-keys/web-push.ts, `vapidKeys`); otherwise push is off and `/api/push/key` answers
 * 503 PUSH_NOT_CONFIGURED. Node's `ECDH.getPrivateKey()` drops leading zero bytes, so about 1 key in 256 comes out
 * 31 bytes (or shorter). Pad it back to 32 bytes on the left, exactly as the Authority Server's own
 * `suveren-as generate-vapid-key` does (apps/as/src/selfhost/cli.ts).
 */
export function newVapidKey(): { privateKey: string; publicKey: string } {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return {
    privateKey: Buffer.concat([Buffer.alloc(32), ecdh.getPrivateKey()]).subarray(-32).toString('base64url'),
    publicKey: ecdh.getPublicKey().toString('base64url'),
  };
}
