/**
 * Runs in every test file (vitest `setupFiles`). After the file's own hooks —
 * sequence.hooks is 'stack', so this root-level afterAll, registered first,
 * runs last — stop every server any ProcessManager of this file started, pass
 * or fail. This is what catches a stack whose boot helper threw before the
 * suite could hold on to its ProcessManager. See process-registry.ts.
 *
 * Then fail a file of the conformance map that negotiated another protocol version than its entry says (version-guard.ts).
 */
import { afterAll, expect } from 'vitest';
import { ProcessManager } from './process-manager';
import { checkMappedFile, watchMandateRequests } from './version-guard';

watchMandateRequests();

afterAll(async (file) => {
  await ProcessManager.killEverything();
  checkMappedFile(expect.getState().testPath!, file);
}, 60_000);
