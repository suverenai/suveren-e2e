#!/usr/bin/env bash
# Step 3 of the kit-with-gateway job: the gateway as npm ships it. Builds the package from a checkout of the gateway
# (default main) and packs it with `npm pack` in bundle/dist, the same files `npm publish` would publish (the published
# package is a subset of the build folder: see the gateway's bundle-smoke.yml). The tarball is what step 4 installs.
#
#   ci/kit-gateway/02-build-gateway.sh <suveren-gateway checkout> <hap-profiles checkout>
set -euo pipefail
GW="$(cd "${1:?usage: 02-build-gateway.sh <suveren-gateway checkout> <hap-profiles checkout>}" && pwd)"
PROFILES="$(cd "${2:?}" && pwd)"
S="${KITGW_DIR:?set KITGW_DIR}"
cd "$GW"
echo "=== gateway commit $(git rev-parse --short HEAD 2>/dev/null || echo ?)"
pnpm install --frozen-lockfile
pnpm build
HAP_PROFILES_SRC="$PROFILES" node bundle/build.mjs
(cd bundle/dist && npm pack --silent --pack-destination "$S" | tee "$S/gateway-tarball.name")
TARBALL="$S/$(tail -1 "$S/gateway-tarball.name")"
ls -l "$TARBALL"
echo "ok: $TARBALL"
