/**
 * The ERP journey's expected VIES day (src/helpers/vies-day.ts) is the day in the COMPANY's time zone
 * (hap-erp-mcp records the check as a date there; the gateway shows it as written), whatever zone the test
 * process runs in. Offline: no server.
 *
 * The process zone (TZ) does not reach Node's clock from inside the test runner, so each zone runs the helper in a
 * child process of its own with a fixed instant.
 */
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { viesCheckedDay } from '../src/helpers/vies-day.js';

const HELPER = join(import.meta.dirname, '..', 'src', 'helpers', 'vies-day.ts');

/** viesCheckedDay(at) on a computer in time zone `tz`. */
function dayIn(tz: string, at: string): string {
  const code = `import(${JSON.stringify(HELPER)}).then(m => process.stdout.write(m.viesCheckedDay(new Date(${JSON.stringify(at)}))))`;
  return execFileSync(process.execPath, ['--experimental-strip-types', '--no-warnings', '--input-type=module', '-e', code], {
    env: { ...process.env, TZ: tz }, encoding: 'utf8',
  });
}

describe('the VIES check day the card shows', () => {
  it('23:44 UTC on a UTC runner (CI run 50184337828): already the next day in Vienna', () => {
    expect(dayIn('UTC', '2026-12-17T23:44:47Z')).toBe('2026-12-18');
  });

  it('the same instant gives the same day on a computer in Vienna or in New York', () => {
    expect(dayIn('Europe/Vienna', '2026-12-17T23:44:47Z')).toBe('2026-12-18');
    expect(dayIn('America/New_York', '2026-12-17T23:44:47Z')).toBe('2026-12-18');
  });

  it('00:30 Vienna time (23:30 UTC the day before): the Vienna day', () => {
    expect(viesCheckedDay(new Date('2026-11-20T23:30:00Z'))).toBe('2026-11-21');
  });

  it('midday: the same day everywhere; summer time is honoured', () => {
    expect(viesCheckedDay(new Date('2026-12-17T12:00:00Z'))).toBe('2026-12-17');
    expect(viesCheckedDay(new Date('2026-06-30T22:30:00Z'))).toBe('2026-07-01');
  });

  it('another company zone is honoured', () => {
    expect(viesCheckedDay(new Date('2026-12-17T23:44:47Z'), 'America/New_York')).toBe('2026-12-17');
  });
});
