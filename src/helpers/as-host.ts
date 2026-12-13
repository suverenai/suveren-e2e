import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { GW_DIR } from './gateway-stack';

/**
 * The Authority Server's name in the gateway's own texts (the AI's answers, reports, the CLI).
 *
 * The texts are written for the hosted server and say "suveren.ai". Gateways with bundle/lib/as-host-words.mjs name a
 * company's own server by its host instead (URL host with port, lower case); on suveren.ai, written with or without
 * "www.", they stay exactly as written. A test stack runs its own Authority Server, so against such a gateway the texts
 * name that server: `localhost:<port>`.
 *
 * Computed here from the address the stack gives the gateway, not with the gateway's own helper: the test checks the
 * gateway's words, it does not reuse them.
 *
 * TODO: once a gateway release ships as-host-words.mjs, guard the check with gatewayHas(…, '<that release>', …) so a
 * moved file fails loudly instead of expecting the hosted text.
 */
export const GATEWAY_NAMES_OWN_AS = existsSync(join(GW_DIR, 'bundle', 'lib', 'as-host-words.mjs'));

const HOSTED = 'suveren.ai';

/** The name the gateway under test gives the Authority Server at `asUrl` in its texts. */
export function asHostNamed(asUrl: string, namesOwnAs: boolean = GATEWAY_NAMES_OWN_AS): string {
  if (!namesOwnAs) return HOSTED;
  const host = new URL(asUrl).host.toLowerCase();
  return host === HOSTED || host === `www.${HOSTED}` ? HOSTED : host;
}
