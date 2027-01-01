# suveren-e2e — Suveren's end-to-end and conformance suite

The only place Suveren's HAP enforcement is proven end to end: a real Authority Server,
a real gateway built from source, and real MCP servers over stdio. No mocks,
no stubbed transports.

MIT licensed. This file is the reference for testing across the whole project —
what exists, where it lives, how to run it, and what is deliberately not
covered.

## Three layers, and what each one needs

The suite has three layers. Read this table before cloning: each layer needs
more than the one before.

| Layer | What it proves | What you need |
|---|---|---|
| **1. Offline conformance** | Canonicalisation bytes and hashes match the published vectors; every profile declares `actionTypes` and `appliesTo`; every mapped MUST resolves to a real test or a recorded gap | This repo, Node 22 and git. `npm ci && npm run test:offline` fetches the three public repositories it reads (spec, profiles, gateway) and runs 130 tests. No server, no build, no credentials. It runs under its own `vitest.offline.config.ts`, which skips the build step the live suites need |
| **2. Live suite against Suveren** | The invariant itself: pre-flight tickets, fail-closed on an unreachable Authority Server, bounds, revocation, review flows, read governance, content binding | All six repositories next to this one, including [`suveren-authority-server`](https://github.com/suverenai/suveren-authority-server) (open source), plus Postgres 16 and pnpm. See *Running it*. Without the Authority Server checkout, `npm test` fails in the build step |
| **3. Live suite against your own Authority Server** | That *your* implementation satisfies the same MUSTs | Not possible yet — see *Bring your own Authority Server* |

**Everything is open source:** Suveren's Gateway and Authority Server, the
profiles, the core library, the connectors, the specification and this suite.
The layer-2 tests start the Authority Server from source, so clone it next to
this repo (layout below). Suveren's report of where it stands against the
specification is [`CONFORMANCE.md`](https://github.com/suverenai/suveren-gateway/blob/main/docs/CONFORMANCE.md).

## Bring your own Authority Server

Not supported today, and the reason is a gap in the specification rather than a
gap here.

HAP fixes **payloads, canonicalisation, error codes and refusals**. It
deliberately defines **no endpoints, no request authentication, no proposal or
approval transport, and no response envelope** beyond the `{approved, errors}`
shape. Two conformant implementations therefore verify each other's mandates
and tickets and still cannot talk to each other. This suite speaks Suveren's
HTTP API through one file — `src/helpers/sp-client.ts` — so pointing it at a
different Authority Server means reimplementing that file for that server.

What would make it portable, in order:

1. **A wire binding.** The protocol ledger tracks a non-normative companion
   (`hap-http-binding@0.1`): paths, methods, an auth header, the envelope, and
   `.well-known` key discovery. Until that exists, "portable live suite" has
   nothing to be portable *to*.
2. **An adapter seam here.** Split `sp-client.ts` into protocol operations
   every Authority Server must offer (issue a mandate, issue a ticket, revoke,
   verify, publish a key) and product operations only some will have (register
   a user, create a group, configure approvers). Point the suite at a running
   server with an environment variable instead of spawning one; tests that need
   product operations skip loudly when an adapter lacks them, exactly as the
   credential-gated suites already do.

In the meantime, an independent implementation can check itself against
**layer 1** — the vectors are implementation-neutral by construction — and use
`conformance/core-musts.ts` as the checklist of what a live suite would have to
prove.

## Kit with a gateway

One more job, `kit-gateway.yml` (nightly, on its own pull requests, and called by the Authority Server repository's pull
requests that touch `deploy/compose` or the Dockerfile): a real gateway against a real self-hosted Authority Server kit,
both installed the way a customer installs them. The kit with `install.sh --yes` behind Caddy, a company CA made in the
job and two `.test` names (an `/etc/hosts` line); the gateway as an `npm pack` tarball installed with `npm install -g`,
with IT's system policy file (`AsUrl`, `CaFile`, `InstallMethod`, `Team`, `AppOrigin`); the administrator enables one
profile for the team and adds one person with `suveren-as create-user`; the person connects in a real browser, gives a
records mandate with the unlock password; the AI reads (no ticket), writes (a ticket the server signed, verified against
its published key), writes over the limit (refused), and with the Authority Server stopped a write is refused.
The steps are `ci/kit-gateway/*.sh` and `e2e/kit/*.spec.ts` (`playwright.kit.config.ts`). It needs a Linux machine with
Docker, sudo and port 443; it is not part of `npm test`. Not covered: a phone, Touch ID, email, push, a second computer.

## Going back to the previous gateway

`test/going-back.test.ts` (run for every release candidate, not part of the default run: it skips, saying so, unless both
variables are set). It installs two gateways from npm into temp prefixes and starts each through its installed `server.js`,
on ONE data folder: set up on the old version, update to the new one, use it, go back (leg `old`); and set up on the new one,
use it, go back (leg `new`). After going back it checks: the old version starts; the unlock password opens the vault and the
device key signs in; the mandate is still listed and a read runs; a write that waited across the downgrade is approved on
the old page, gets a ticket and runs once; a fresh write gets its own ticket. It prints the data folder's diff.

```bash
HAP_E2E_GOING_BACK_NEW=@suveren/gateway@0.56.0 HAP_E2E_GOING_BACK_OLD=@suveren/gateway@0.55.0 \
  npx vitest run test/going-back.test.ts
```

A value is anything `npm install` takes, so an unpublished candidate is its packed tarball. On an Apple silicon Mac set
`HAP_E2E_HELPER_APP` to the unlock helper's debug build (`CONFIG=debug ./build-app.sh <dir>` in
`suveren-gateway/packages/unlock-helper/macos`); elsewhere the check key is the unlock password. Not covered: Touch ID with a
real sensor, Windows, a phone, a team, connectors other than records.

## Repository layout

The suite spans six repositories, which is why it lives in its own. It resolves
siblings from the parent directory, so check them out alongside this one, not
inside it:

```
<workspace>/
  suveren-e2e/        ← you are here                                  (public)
  hap-protocol/       ← specification, vectors, ledger                (public)
  hap-profiles/       ← published profiles                            (public)
  suveren-gateway/    ← Gatekeeper + Executor                         (public)
  hap-records-mcp/    ← connector used by several suites (must be BUILT) (public)
  suveren-authority-server/ ← Authority Server                        (public)
```

The Authority Server's app lives at `suveren-authority-server/apps/as/` (an
npm-workspaces monorepo; a standalone app at the checkout root also works). To
use a checkout somewhere else, set `HAP_E2E_AS_REPO_DIR` to its root folder.
There is no fallback to the old `suveren-as` checkout.

All six repositories are public. Layer 1 needs only the spec, the profiles and
the gateway, and fetches them itself when they are missing. Layer 2 needs all six.

## Running it

Layer 1, from a fresh clone of this repo:

```bash
npm ci
npm run test:offline      # 130 tests: vectors, profiles, the MUST map, the AS_DIR layout resolver
```

The first run fetches `hap-protocol`, `hap-profiles` and `suveren-gateway` into
the folder that holds this repo. It fetches them at the commits pinned in
`scripts/offline-siblings.mjs`. A checkout that is already there is used as it
is. If a fetch fails, the run stops and names what to clone. Set
`HAP_E2E_OFFLINE_FETCH=0` to stop with that message instead of fetching.

Layer 2 needs more than the six repositories checked out as siblings:

- Node 22 or newer, and pnpm 9 for the gateway.
- Postgres 16. Set `SUVEREN_DB_URL` to it, for example
  `postgres://postgres:e2e@localhost:5432/suveren_as`. Each suite makes its own
  throwaway database there.
- Chromium for Playwright. The phone app suite also needs WebKit.

Install the siblings once, from this repo's folder:

```bash
(cd ../suveren-gateway && pnpm install --frozen-lockfile)
(cd ../suveren-authority-server && npm ci)
(cd ../hap-records-mcp && npm ci && npm run build)
npm ci
npx playwright install chromium webkit
```

Then run layer 2:

```bash
npx vitest run            # protocol conformance
npx playwright test       # browser journeys, production gateway
npx playwright test -c playwright.simulation.config.ts   # the specs that use the practice CRM/ERP/mailbox (simulation gateway)
```

A gateway is EITHER in simulation mode OR in production, never both: suites that use the practice CRM / ERP / mailbox start their gateway with `simulation: true` (vitest) or are listed in `e2e/simulation-specs.ts` (Playwright); a suite that needs a real connector (records, calendar, ERP/CRM live, email in Gmail mode) runs on a production gateway. They cannot be mixed in one gateway.

All of them spawn their own Authority Server and gateway on dedicated ports and tear
them down afterwards. **Do not run them concurrently** — they compete for those
ports.

`hap-records-mcp` must be built (`npm ci && npm run build`) — its `dist/` is
gitignored, and three suites spawn it directly. A fresh checkout does not have
it; a developer machine usually does, which is why its absence only ever broke
CI.

**Node ≥ 22 is required.** The MCP connectors and their `better-sqlite3`
dependency declare it. npm only *warns* on an engine mismatch and installs
anyway, so on Node 20 everything looks fine until the native binding fails at
runtime and every connector call returns "Tool not found".

Builds happen **once per run** in a vitest `globalSetup` (the gateway, and a
production build of the AS). Suites still start their own AS process, so
per-suite isolation is unchanged — only compilation is shared. Set
`HAP_E2E_SKIP_BUILD=1` to reuse existing output while iterating on one suite;
never in CI, where a stale build would test code that is not under review.

**Unpublished connector builds.** Suites run the connectors the gateway installs
from npm at each manifest's pinned `npmVersion`. To run them against local
builds instead, `npm install` the packed builds (`npm pack`) into a folder, then
set `HAP_E2E_PREINSTALLED_INTEGRATIONS=<that folder>` and `SUVEREN_OFFLINE=1`:
every suite's gateway gets that folder as its integrations dir and never calls
npm (suites with their own data dir via `gateway-stack.ts` too). The packed
versions must equal the pins, or the gateway refuses to start them. Include
every connector the suites start, not only the one under test: the
personal defaults (erp, crm, records) and also mail (`email-mcp`), deploy,
google-calendar and linkedin — with `SUVEREN_OFFLINE=1` a connector missing
from the folder fails to start instead of being installed.

**The one stand-in: EU VIES.** `erp-local-production` (vitest + Playwright)
runs the erp connector in live mode "local", which asks the European
Commission's VIES service whether a customer's VAT ID is valid. That outside
service — and only it — is replaced by a local HTTP server
(`src/helpers/vies-stub.ts`) reached through the connector's own `ERP_VIES_URL`
setting, so valid / invalid / unreachable answers and a changed answer between
card and execution are deterministic. One opt-in case asks the real VIES and
skips, saying so, without network. The stand-in's address is set through the
connector's own "VAT-ID check address" setting (erp.json `viesUrl`), saved and
activated the way the gateway UI does it.

The AS runs as `next start`, not `next dev`. That is deliberate: the two are
not the same server, and the difference is not academic — a route prerendered
at build time was serving a stale signing key, which only production mode
revealed.

## A note on vocabulary

The specification moved to one vocabulary at v0.7: **mandate** (was
attestation), **mandate ticket** or **ticket** (was execution receipt),
**scope** (was context), **Mandate Owner** (was Decision Owner). The invariant
is *no mandate, no ticket; no ticket, no execution.*

Test names, helper files and assertions here still use the older words, because
they test the running implementation and its wire has not been renamed yet. The
rename is tracked in the protocol's changelog and in `CONFORMANCE.md`; this
README uses the current words for concepts and the old ones when naming a file
or a field that really is still called that.

## Which protocol version the tests run

Every test asks for a mandate the way a released gateway does, so it runs under
**v0.8**. The default is set in one place, `src/helpers/hap-version.ts`.

The Authority Server still issues v0.7 to a gateway that offers nothing newer
(up to 0.40), and v0.7 mandates given earlier run until they expire. Tests about
that ask for it by name (`V07_ONLY`) and say v0.7 in their title:

- `v07-compat`: through the real gateway, automatic and review.
- The v0.7 half of `team-approval`, `team-roles-caps`, `pe-proposal-encrypted`
  and, in the browser, `e2e/team-roles-caps`.
- Single cases in `area-settings-existing-mandates-as`, `sec-as-062`,
  `security-batch-c`, `per-transaction-required-for` and `as-key-pinning`.

Remove them only when the Authority Server stops issuing v0.7.

A test in the conformance map that negotiates another version than the map says
fails (`TEST_VERSIONS` in `conformance/core-musts.ts`, checked by
`src/helpers/version-guard.ts`). A mandate given in the gateway's own page is not
seen by that check; there the gateway negotiates, as in production.

## Where the tests are

Counts measured 2026-12-16, from the latest CI run on each repository's `main`. Counts are what the runners report (parameterised cases expand at runtime, so
grepping the files under-counts).

| Repo | Location | Cases | Runs in CI |
|---|---|---|---|
| **suveren-e2e** | `test/` (vitest, real stack) | 1051 + 42 skipped (device keys on) | ✅ `e2e.yml` |
| | `e2e/` (Playwright, browser journeys) | 40 (production gateway) + 71 (simulation gateway) | ✅ same workflow |
| | `e2e/phone/` (Playwright, phone app, device keys on) | 48 + 54 skipped | ✅ same workflow |
| | `conformance/` (the MUST map — data, not tests) | — | ✅ checked by `test/conformance-map.test.ts` |
| **suveren-authority-server** | `apps/as/src/__tests__/` | 2220 | ✅ `ci.yml` |
| **suveren-gateway** | `apps/mcp-server/test/` | 3395 + 7 skipped | ✅ `test.yml` |
| | `apps/control-plane/src/__tests__/` | 1723 + 45 skipped | ✅ same |
| | `apps/ui/src/**` | 1106 + 1 skipped | ✅ same |
| | `apps/approve/src/**` (phone app) | 549 | ✅ same |
| | `packages/approval-card`, `pairing`, `unlock-helper` | 954, 23, 30 + 12 skipped | ✅ same |
| **hap-core** | `test/` | 835 | ✅ `ci.yml` |
| **hap-crm-mcp** | `src/` | 155 | ✅ `ci.yml` |
| **hap-email-mcp** | `src/` | 100 + 4 skipped | ✅ `ci.yml` |
| **hap-erp-mcp** | `src/`, `test/` | 529 | ✅ `ci.yml` |
| **hap-deploy-mcp** | `src/` | 34 | ✅ `ci.yml` |
| **hap-records-mcp** | `src/` | 5 | ✅ `ci.yml` |
| **hap-files-mcp** | `test/` | 114 + 2 skipped | ✅ `ci.yml` |
| **hap-profiles** | — | 0 | validated from here (below) |
| **hap-linkedin-mcp**, **hap-googlecalendar-mcp** | — | 0 | their CI builds only; see *Connectors without a suite* |

`hap-profiles` has no test tooling of its own. Two suites here hold it to its
contract instead, because the checks are cross-repo by nature:
`profile-conformance.test.ts` (every profile's latest version declares
`actionTypes` and `appliesTo`) and `hap-core-parity.test.ts` (the AS and the
gateway agree on the `hap-core` version).

### Which layer to put a test in

Default to **suveren-e2e, against real servers**. Use an in-repo unit test only
where the wire boundary cannot reach the state under test, and say so in the
file. Current legitimate examples:

- time-warped cumulative windows (`suveren-authority-server/cumulative-windows.test.ts`) —
  needs control of the clock;
- multi-owner coverage (`suveren-authority-server/receipt-owner-coverage.test.ts`) — no live
  endpoint can mint a two-owner authorization;
- canonicalization vectors (`hap-core`) — byte-level, no server involved.

## What is covered

Enforcement, end to end: per-transaction and cumulative bounds; rolling
daily/weekly and calendar-month windows; TTL expiry and revocation;
exactly-once tickets (replay, lost response, mismatch); review-mode proposals
including *approve X, execute Y* refusal; above-cap team escalation and
approval; team roles and cap configuration; encrypted intent sharing; identity
assurance; content binding and verification footers; per-ceremony authorization
identity; and read authorization (age windows, resource scopes, capability
gates, query-injection containment).

The central invariant has its own suite: `as-outage-fail-closed.test.ts` stops
the Authority Server mid-session and proves the next write is refused — with a
positive control first, so "blocked" cannot be confused with "broken".

Which Authority Server the gateway trusts is covered by five suites that start
the whole gateway (control plane and MCP server): `as-key-pinning` (the AS
signing key is pinned at sign-in; a different key is refused and the gateway
locks), `as-url-repairing` (changing the AS URL re-pairs; old mandates do not
carry over, vault and ticket archive do; upgrades keep grants),
`as-url-cli` (`--as-url` / `--ca-file` precedence and internal-CA TLS),
`as-untrusted-server` (an AS that cannot sign the sign-in challenge never
receives the API key; tickets must name the proposal and the request they
authorize) and `as-tls-pinning` (with `pin-tls` on, a relay with a different
certificate receives no credential). Without `pin-tls`, only TLS protects the
connection — recorded as an explicit skipped case, not a gap.

`conformance/core-musts.ts` maps 52 normative MUSTs from *Ticket Issuance*,
*Mandate Issuance*, *Proposals*, *Gatekeeper & Executor* and *Read
Authorization*. 44 of them point to the tests that hold them. 8 point to where
their gap is recorded.
It doubles as the checklist an independent implementation would work through.
Every entry resolves to real test files **or** to where its gap is recorded —
never neither. The checker fails if a referenced file disappears or a ledger
claim is not actually written where it says.

## Known gaps

Recorded so that "untested" is never silently read as "not required". The
authoritative list is **[`CONFORMANCE.md`](https://github.com/suverenai/suveren-gateway/blob/main/docs/CONFORMANCE.md)** in the Suveren Gateway repository — Suveren's
implementation report. (It used to be a register inside the specification's
`review.md`; implementation status left the specification on 2026-09-03,
because a spec must be checkable by readers who cannot see the implementation,
and one component of this one was not open source then.)

| Gap | Status |
|---|---|
| **Multi-owner approval** | The *check* at ticket time is implemented and tested, but multi-owner ceremonies are **not reachable**: personal groups resolve to one owner, team groups to the attester, and the only endpoint that could require two returns 410. There is no feature to test end to end. Team governance is expressed through above-cap approvers instead. |
| **Displayed-must-be-bound** | No enforcement. An approval surface shows `bcc` while the binding omits it; defensible only because review-mode proposal matching pins the whole argument set. |
| **Per-correspondent read overrides** | Specified, not built. |
| **Owner mandate signatures** | Specification-led; nothing implemented (phased P1–P5 in the ledger). |
| **Mollie reads** | Its MCP server is remote and publishes no tool list, so anything unclassified is gated as a **write** — safe, but reads consume a write budget and need a ticket. Classifying them needs credentials to capture the live tool list. |
| **`read_daily_max`** | Declared on the email profile, never enforced — reads carry no ticket, so nothing counts them. Marked `enforced: false`, and `appliesTo: []`. |
| **Credential-gated suites** | Two suites (`calendar-read`, `calendar-limits-gateway`) and the Stripe half of `e2e.test.ts` skip themselves in CI (below). |

## Test processes worth knowing

- **A new test must be able to fail.** Every enforcement test added here was
  verified by breaking the thing it checks and watching it go red. A test that
  has never failed has not been shown to test anything.
- **Confirm the state, not the signal.** `stopProcess` polls until the port
  stops answering, because signalling a process is not the same as the service
  being gone: `npx` spawns a child, and killing the wrapper left the server
  running — a test that passed locally while asserting nothing in CI.
- **Prefer the real trigger path.** A mocked trigger hides a dead feature;
  several bugs here were only visible with a real provider, a real build, or a
  cold CI machine.
- **Timeouts are wall-clock.** Suites set generous limits on purpose: a test
  that goes red because the machine was busy teaches people to hit re-run, and
  that habit is how a broken nightly survives for days.
- **A skip must be loud.** Anything that self-skips says so and is listed
  below, with when it must be run by hand.

## The release walkthrough

The owner's walk before a gateway release, as a test: everything in it that a test can do (owner decision 2026-12-30).
Two Playwright configs, both with real servers and no mocks.

- `e2e/walkthrough/` (macOS, Apple silicon only). It starts on the RELEASED previous gateway from npm, with a real
  Authority Server, a local SMTP sink, and two people in one team: Anna, the admin, with a mandate from before device
  keys, and Ben. On the old version it sets up the unlock password, device keys, Connect by the email code, the master
  code, a second device, the signed member list and the identity codes on both sides. Then it updates to the candidate
  the way a person does: `npm install -g <tarball>` and `suveren-gateway restart`. After that it checks the unlock, the
  real `suveren-gateway open` (only `osascript` is stood in), give again, Ben's approval above the team cap, the quote
  that runs, Anna's Tickets page, and Setup for 1 year (400 days refused out loud). After every give it reads the mandate
  back through the AI and compares it with what the sign page showed. Touches go through the unlock helper's DEBUG build
  (software keys). `02-release-helper.spec.ts` starts the RELEASE helper under the shipped node flags and shows that it
  accepts the gateway and starts the evaluation, up to the finger.
- `e2e/matrix/` (any OS). Every commitment mode × with or without a team cap × personal or team × under or above the cap.
  For each row it asserts where the action ends: it runs, it waits for whom (each one named has the card on their own
  page, nobody else does, and it runs once all of them approved), or it is refused with which sentence.

Known red steps are marked `test.fail` with the pull request that fixes them. The run stays green while they fail as
expected and turns red when one passes, so the marker is removed when the fix lands. Nothing is skipped silently.

Not automatable, still the owner's: the finger on the Touch ID sensor and how the Mac's window looks, real Windows Hello
hardware, a real phone with push, and the impression.

Run it locally (one line each; Postgres on `SUVEREN_DB_URL`, the sibling checkouts as for layer 2):

```bash
SUVEREN_DB_URL=postgres://postgres:e2e@localhost:5432/postgres npm run test:walkthrough
SUVEREN_DB_URL=postgres://postgres:e2e@localhost:5432/suveren_as npm run test:matrix
```

On a Mac the matrix needs the debug helper (`HAP_E2E_HELPER_APP=<…>/Suveren.app`, built with
`CONFIG=debug packages/unlock-helper/macos/build-app.sh <dir>`). Without it, Touch ID is the check key and there is no
password to use, so the matrix skips and says why. On Linux it uses the password.

The walkthrough builds in the sibling checkouts: `pnpm install` and `pnpm build` in `../suveren-gateway` (its
`package.json` gets a version stamp for the build, then is restored), and `npm run build` in the Authority Server.
Run it from a copy of the repos made for it, never from the checkouts a running dev gateway or Authority Server
serves from.

The walkthrough packs `@suveren/gateway@0.58.0` from npm (`HAP_E2E_WALK_PREVIOUS` picks another version) and builds the
candidate from `../suveren-gateway` with `ci/walkthrough/build-candidate.sh`: the release helper inside, as
`publish-npm.yml` builds it. If the checkout still carries the released version number, the build gets a test-only stamp
(`<patch+1>-walk.<sha>`), so the page can show that the update happened. The stamp is never committed or published.
`HAP_E2E_WALK_PREVIOUS_TGZ` and `HAP_E2E_WALK_CANDIDATE_TGZ` reuse tarballs. `HAP_E2E_HELPER_APP` reuses a debug
helper. Ports: `HAP_E2E_WALK_AS_PORT` (and +1 for SMTP) and `HAP_E2E_WALK_GW_PORT` (six ports). The matrix uses the
phone suite's `HAP_E2E_PHONE_*_PORT` and `HAP_E2E_MATRIX_PORT`. Each gateway gets its own HOME and data folder, so
nothing touches the gateways on the machine.

In CI: `.github/workflows/walkthrough.yml`, by hand before a release, and on pull requests that change these files:

```bash
gh workflow run walkthrough.yml -f gateway_ref=<candidate> -f as_ref=main -f previous_version=<released> [-f profiles_ref=profile/delegation-0.7]
```

The jobs to check are `Release walkthrough (macOS)` and `Mode × cap matrix (ubuntu, password)`. GitHub's macOS runners
have no Secure Enclave, so there the release-helper step can only show that the helper answers without secure hardware.
The step up to the finger runs on a real Mac.

## What runs in CI

`.github/workflows/e2e.yml` runs both suites on every push to `main`, on every
PR, and nightly at 06:00 UTC (the macOS Touch ID journeys are their own workflow, `touchid.yml`, with the same
triggers, so a missing macOS runner does not turn this run red). It checks out all six repos, installs each,
builds `hap-records-mcp`, installs Chromium, then runs vitest followed by
Playwright (sequentially — they compete for the same ports). A leg from source
runs vitest on six runners (`--shard`), each with its own Postgres and its own
servers. Each Playwright config (production, simulation, phone) runs whole on
one runner, because its specs build on each other's state; the device-keys-on
leg has a seventh runner for the phone suite. `ci/shard.mjs` decides what runs
where; `ci/shard-weights.json` (measured seconds) only balances the runners.
Every test file runs in exactly one shard. The job named after the
leg (`Full suite, device keys on, Authority Server from source (needs the
Suveren Authority Server)`) passes only when every shard of that leg passed: that is the name to check. The nightly also
runs the self-hosted image legs (see *Running the suite against the self-hosted
image*). The offline job checks out only this repo and fetches its three
siblings the way a fresh clone does. Chromium is
installed before vitest because one vitest suite drives a real browser too:
`report-e2e.test.ts` lays out the gateway's rendered report and the gateway UI
in Chromium (box overlap, the CSS-only switch, phone width) inside the same
real-stack run that produced the report.

Two harness tools exist for suites that need them, both opt-in:
`src/helpers/local-profiles.ts` serves the spawned Authority Server the local
`hap-profiles` checkout (its bundled-profiles mode, from a throwaway working
directory) instead of GitHub `main`, so a profile on a branch can be tested;
`src/helpers/clock.ts` runs the AS and the gateway on a shifted clock, so a
ticket can genuinely be days old (its signed timestamp is real) without waiting
days.

The nightly is not redundant with the PR run: this suite spans six repos, and
several breakages were pure cross-repo drift where nothing in *this* repo
changed — a footer string altered in the gateway, a profile moving 0.4 → 0.5, a
connector raising its Node floor.

Other repos run their own unit suites on push (`ci.yml` / `test.yml`); none of
them can see cross-repo drift, which is what this one is for.

## Running the full suite on any branch

The full job can be dispatched against any `suveren-authority-server` branch and any
`suveren-gateway` branch, with the device-keys switch off, on, or both. `both`
runs two parallel legs and uploads logs per shard (`e2e-logs-device-keys-<off|on>-as-source-shard-<i>-of-<n>`):

```
gh workflow run e2e.yml -f as_ref=<branch> -f gateway_ref=<branch> -f device_keys=both
```

A release check dispatches both workflows, and both must be checked by name: `e2e.yml` (Protocol conformance E2E) no
longer includes the macOS Touch ID journeys, which run in `touchid.yml` (Touch ID journeys (macOS)):

```
gh workflow run touchid.yml -f as_ref=<branch> -f gateway_ref=<branch>
```

A green `e2e.yml` alone is not a green release check.

The suite needs gateway 0.52.0 or newer: it hands the gateway its internal secret the way the installed gateway does.

Defaults are `main`, `main` and `both` (device keys are on in production; older gateways still run with them off). Dispatches for different refs run side
by side; the same refs dispatched again replace the earlier run. The Authority
Server applies its migrations when it starts, so a branch with new migrations
needs nothing extra. A dispatch runs the workflow file from the branch it
names with `--ref` (default: `main`). To try a change to this file before it is
merged, dispatch it with `--ref <your branch>`.

## Running the suite against the self-hosted image

By default the suites start the Authority Server from the checkout (`next start`). With two variables they start
the **shipped self-hosted container image** instead, and everything else stays the same (the gateway built from
source, real connectors, Playwright):

```bash
docker build -t suveren-as:e2e ../suveren-authority-server      # its own Dockerfile
E2E_AS_MODE=image E2E_AS_IMAGE=suveren-as:e2e SUVEREN_DB_URL=postgres://… npx vitest run
E2E_AS_MODE=image E2E_AS_IMAGE=suveren-as:e2e SUVEREN_DB_URL=postgres://… npx playwright test
```

`src/helpers/as-image.ts` starts it the way the install kit does: `SUVEREN_EDITION=self-hosted`, its own public
address and company name, the signing key from a key file, profiles from its bundled folder (the local
`hap-profiles` checkout is mounted over it, as source mode serves it too), migrations and the first administrator
made by the image's own `suveren-as migrate` / `suveren-as create-admin`, named in `ADMIN_USER_IDS`. The container
listens on the suite's port (published on 127.0.0.1 and ::1) and reaches the harness's Postgres as
`host.docker.internal`; it cannot reach stand-in services a suite runs on the host's loopback. `E2E_AS_CONTAINER_PREFIX` names the containers
(default `suveren-e2e`); they are removed when their suite stops them, also on a failed run.

What is different, on purpose, in the self-hosted edition, and what the harness does about it:

| Self-hosted difference | Harness |
|---|---|
| No public registration (`POST /api/auth/register` is 404) | Accounts are made with `docker exec <container> suveren-as create-admin` (`registerAccount`, `SPClient.register`) |
| Accounts are team only: `create-admin` puts every account into the company team (the first one creates it and is its team admin); there is no Personal workspace, and creating, leaving or deleting a team is refused | Nothing added. `seedOperatorGroup` uses the company team the operator leads. Suites that make their own team or use Personal mandates cannot pass on such an image as written |
| Images from before team-only accounts made accounts in no workspace at all | `E2E_AS_IMAGE_PERSONAL_WORKSPACE=auto` (default) adds the Personal workspace registration makes only for such an account and says so in the log; `on` always adds it, `off` never |
| The seeded test operator (`SUVEREN_SEED_DEV_USERS`) is refused | The operator is the administrator `create-admin` made for that server (`seedOperator(asUrl)`) |
| Every server has its own operator key | `as-key-pinning` and `as-url-repairing` need one key on two servers: skipped in image mode, with a message |
| It signs as the company it is configured with, not `suveren.ai` | `public-receipt`'s case that expects `suveren.ai` is skipped in image mode |
| A push key needs a contact address (`SUVEREN_VAPID_SUBJECT`) | Supplied when a suite gives only the key, as the kit does |
| (harness, not product) The container cannot reach a stand-in service on the host's loopback | `phone-notifications` cases 1, 3, 4b (they need the stand-in push service) are skipped in image mode |

The macOS Touch ID job does not run against the image. The phone app suite runs against the image only for the
phone specs that `ci/team-only-image.specs` names.

`test/self-hosted-image.test.ts` runs only in image mode and uses none of the stand-ins: the administrator signs in to
a real gateway, grants a review-mode mandate in the company team, approves the AI's proposal, and the ticket the
gateway archived verifies against the image's `/api/as/pubkey`.

`test/self-hosted-team-only.test.ts` (image mode, team-only image): the administrator leads the company team, a second
`create-admin` account is a member with no Personal workspace, its real gateway gives a mandate without naming a team
and it lands in the company team, its AI acts under it and gets a ticket; creating, leaving and deleting a team are
refused; once the team admin removes it, its lists answer `NO_TEAM` and its gateway refuses a new mandate.

In CI, the nightly runs the image legs on `ci/team-only-image.specs`, with device keys off and on. To run them on
demand: `gh workflow run e2e.yml -f as_mode=image -f image_specs=ci/team-only-image.specs`. Without `image_specs`, the
image legs run the whole suite. The image is built from the checked-out `as_ref`'s Dockerfile. Its phone app comes
from the gateway commit pinned in that Dockerfile, unless `image_gateway_sha` names another one.

## Credential-gated suites

**Decision (2026-08-26): no provider credentials in CI.** These suites detect
their missing environment and self-skip, so CI stays green and honest rather
than red-by-default. The cost is that they only run when someone runs them.

| Suite | Needs | Covers |
|---|---|---|
| `calendar-read` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_CALENDAR_REFRESH_TOKEN` | Resource scope on reads, pre-fetch container filtering |
| `calendar-limits-gateway` (11 tests) | The same three Google variables | The gateway's calendar limits before any ticket: a delete limit of 0 refuses every delete; event length and look-ahead come from start and end, not from numbers the AI states; unclear times are refused |
| `e2e` (Stripe half) | `STRIPE_TEST_KEY` | Charge bounds against a real payment API |

### Connectors with no suite of their own — recorded, not overlooked

`hap-linkedin-mcp` has no tests here and none in its own repo. That is a
decision, not a gap nobody noticed:

- The **gating path** it uses is covered. `identity-assurance` and
  `verification-footer-local` exercise the `publish` profile end to end —
  bounds, tickets, content binding, the verification footer — using a local
  stand-in connector, so what the Gatekeeper does for a publish-profile write
  is tested without LinkedIn in the loop.
- What is **not** covered is the connector itself: its argument mapping and
  the shape LinkedIn actually returns. Testing that needs real LinkedIn
  credentials and would post to a real account, which puts it in the same
  category as the credential-gated suites above.

The distinction that matters: a connector bug here cannot bypass the
Gatekeeper — it runs after the ticket is signed. It can only make a call fail or
send something malformed. That is why this is acceptable while an untested
*enforcement* path would not be.

`hap-googlecalendar-mcp` likewise has no tests in its own repo. Suites here
drive it directly (`calendar-read`, `calendar-limits-gateway`), but only with
Google credentials, so CI does not run them.

**When they must be run by hand:**

- before an Authority Server or gateway **release**;
- after any change to read governance, content binding, footers, or an
  integration manifest;
- when a connector's provider changes an argument or response shape.

They are the only tests that exercise a provider that can mangle what we send.
The em-dash subject that arrived corrupted — RFC 5322 headers are ASCII, the
connector wrote raw UTF-8 — was caught by a real delivery, and could not have
been caught by a mocked one. A green CI run does not cover this class of
defect; say so plainly rather than implying full coverage.

```bash
GOOGLE_CLIENT_ID=… GOOGLE_CLIENT_SECRET=… GOOGLE_CALENDAR_REFRESH_TOKEN=… \
  npx vitest run test/calendar-read.test.ts test/calendar-limits-gateway.test.ts
```

**Email is not in this table any more.** The third-party Gmail connector is gone: email runs through
Suveren's own `mail` connector (email-mcp), whose test mailbox needs no account. `email-lifecycle`,
`email-read-age` and `verification-footer` run on it in CI, on a simulation gateway. Gmail as the mail
connector's data source (live mode, adapter `gmail`) has no suite here, because the public suite has no
Google account. It is proven against a real test account by the Rehearsal (scenarios A3, A14, A16 and A17: send,
attachment, refused arguments, reply in the thread read back raw from Gmail) and by email-mcp's own contract
test. A mocked Gmail would prove nothing.
