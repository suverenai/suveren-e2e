/**
 * Preloaded (`node --require`) into the gateway's control plane only: the process reads its CPU type as x64, so on an Apple
 * silicon Mac the gateway behaves as on a computer without Touch ID and makes the password check key (platform-checks.ts
 * `noTouchHere`). No Touch ID prompt can appear. Changes nothing on Linux CI, where that is the real case.
 */
'use strict';
if (process.platform === 'darwin' && process.arch === 'arm64') Object.defineProperty(process, 'arch', { value: 'x64' });
