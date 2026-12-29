/**
 * The push key the suite hands its Authority Servers (src/helpers/vapid-key.ts) is always 32 bytes: the Authority
 * Server refuses any other length and runs without push. Before the padding, about 1 run in 240 of
 * phone-notifications.test.ts failed with 503 PUSH_NOT_CONFIGURED (84 short keys in 20 000). Offline: no server.
 */
import { createECDH } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { newVapidKey } from '../src/helpers/vapid-key.js';

describe('the suite\'s push (VAPID) key', () => {
  it('is 32 bytes every time, over 5 000 keys (about 20 short ones expected without padding)', () => {
    const lengths = new Map<number, number>();
    for (let i = 0; i < 5_000; i++) {
      const n = Buffer.from(newVapidKey().privateKey, 'base64url').length;
      lengths.set(n, (lengths.get(n) ?? 0) + 1);
    }
    expect(Object.fromEntries(lengths)).toEqual({ 32: 5_000 });
  });

  it('the padded key is the same key: it gives back the public key that came with it', () => {
    for (let i = 0; i < 200; i++) {
      const k = newVapidKey();
      const ecdh = createECDH('prime256v1');
      ecdh.setPrivateKey(Buffer.from(k.privateKey, 'base64url'));
      expect(ecdh.getPublicKey().toString('base64url')).toBe(k.publicKey);
    }
  });
});
