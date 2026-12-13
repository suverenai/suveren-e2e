/**
 * The Authority Server's dashboard, opened while signed out, sends the browser to the login page.
 *
 * Why this exists: the middleware's sign-in redirect became a relative Location ('/login'), and Next 14.2's middleware
 * wrapper parses every middleware Location with `new NextURL(location)` and no base. It threw "Invalid URL", so anyone
 * signed out who opened a /dashboard link got a 500 — with the device-keys switch on or off. The unit test called
 * middleware() directly and passed; nothing opened /dashboard signed out on a real `next start` AS. This does, in both
 * switch settings (the spec runs in both full-suite jobs).
 *
 * A self-hosted server (the image legs) must send the browser to its own public address (SUVEREN_PUBLIC_URL): a Location
 * built from the container's own listening address cannot be reached from outside. The Location is recorded with every
 * run (annotation `location`) and named in every failure message.
 */
import { test, expect, SP_URL } from './fixtures';

test.describe('the AS dashboard, signed out', () => {
  for (const path of ['/dashboard', '/dashboard/mandates']) {
    test(`${path} redirects to /login (never a 500)`, async ({ request, browser }, info) => {
      // The raw answer: a redirect to the login page, not a server error.
      const raw = await request.get(`${SP_URL}${path}`, { maxRedirects: 0 });
      const loc = raw.headers()['location'] ?? '';
      info.annotations.push({ type: 'location', description: `${path} → ${raw.status()} Location: ${loc || '(none)'}` });
      expect(raw.status(), `GET ${path} signed out (Location: ${loc || 'none'})`).toBe(307);
      const target = new URL(loc, SP_URL);
      expect(target.pathname, `Location: ${loc}`).toBe('/login');
      // The address the browser was given is the server's own public one (relative, or absolute on the same origin).
      expect(target.origin, `Location: ${loc}`).toBe(new URL(SP_URL).origin);

      // In a browser with no session cookie: the login page renders.
      const context = await browser.newContext();
      try {
        const page = await context.newPage();
        const res = await page.goto(`${SP_URL}${path}`).catch((e: Error) => {
          throw new Error(`following the redirect failed (Location: ${loc}): ${e.message}`);
        });
        expect(res?.status(), 'the page the browser lands on').toBe(200);
        expect(new URL(page.url()).pathname).toBe('/login');
      } finally {
        await context.close();
      }
    });
  }
});
