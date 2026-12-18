/**
 * The day the gateway's card shows for a VIES check ("checked <day>").
 *
 * The connector (hap-erp-mcp 0.10.1+, src/live/local/tools/customers.ts `onBusinessDay`) records the check as a
 * calendar DATE in the company file's `timezone`, default Europe/Vienna, not as a UTC instant. The gateway's `|date`
 * shows a bare date as written. So the expected day is the day of the moment the connector checked (the VIES stub
 * logs it) in the company's time zone, never the test process's own zone: the CI runner is UTC and a check at
 * 23:44 UTC is already the next day in Vienna (CI run 50184337828).
 *
 * The suite's company file (COMPANY in erp-local-stack.ts) sets no timezone, so the default applies.
 */
export const COMPANY_DEFAULT_TIMEZONE = 'Europe/Vienna';

export function viesCheckedDay(checkedAt: Date | number, timeZone: string = COMPANY_DEFAULT_TIMEZONE): string {
  return new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(checkedAt));
}
