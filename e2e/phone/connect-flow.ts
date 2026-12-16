/**
 * The pieces of "Connect this computer" that several gateway-page journeys need: a registered account with a known email,
 * the 6-digit code the Authority Server mails, and the Authority Server's own /connect page. The same steps as
 * gateway-start-setup.spec.ts walks (that file keeps its own copies; this module is for the specs added later).
 */
import { expect, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { http, show, type PhoneStack } from '../../src/helpers/phone-app';

export interface Account { name: string; email: string; userId: string; apiKey: string }

/** A registered account the Connect email sign-in accepts. */
export async function newAccount(stack: PhoneStack, name: string): Promise<Account> {
  const email = `${name.toLowerCase().replace(/\W+/g, '-')}-${randomBytes(4).toString('hex')}@test.local`;
  const r = await http(stack.asUrl, 'POST', '/api/auth/register', { body: { name, email } });
  expect([200, 201], show(r)).toContain(r.status);
  return { name, email, userId: r.json.user.id as string, apiKey: r.json.apiKey as string };
}

/** The newest 6-digit Connect code mailed to `email`, from the Authority Server's console mailer. */
export async function connectCode(email: string): Promise<string> {
  const log = process.env.HAP_E2E_PHONE_MAIL_LOG;
  expect(log, 'the phone suite global setup writes the mail log').toBeTruthy();
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    const text = readFileSync(log!, 'utf8');
    const at = text.lastIndexOf(`To: ${email}`);
    if (at >= 0) {
      const m = /6-digit code[^:]*:\s*(\d{6})/.exec(text.slice(at));
      if (m) return m[1];
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`no Connect code mailed to ${email}`);
}

/** On the Authority Server's /connect page (a browser that never signed in): the email sign-in with the code, then Connect. */
export async function confirmOnAs(popup: Page, email: string): Promise<void> {
  await popup.waitForLoadState('domcontentloaded');
  const emailField = popup.getByLabel('Email address');
  const ask = popup.getByText('Connect this computer to your account?');
  await expect(emailField.or(ask)).toBeVisible({ timeout: 30_000 });
  if (await emailField.isVisible()) {
    await emailField.fill(email);
    await popup.getByRole('button', { name: 'Send the link' }).click();
    const codeField = popup.getByLabel('Code from the email');
    await expect(codeField).toBeVisible({ timeout: 30_000 });
    await codeField.fill(await connectCode(email));
    await popup.getByRole('button', { name: 'Continue' }).click();
  }
  await expect(ask).toBeVisible({ timeout: 30_000 });
  await popup.getByRole('button', { name: 'Connect', exact: true }).click();
  // The Authority Server redirects to the gateway's own callback on 127.0.0.1, which answers "You can close this tab."
  await popup.waitForURL((u) => u.hostname === '127.0.0.1', { timeout: 30_000 });
  await expect(popup.getByText(/You can close this tab/)).toBeVisible({ timeout: 30_000 });
  await popup.close();
}
