#!/usr/bin/env bash
# The release candidate as npm would ship it, built the way the gateway's publish-npm.yml builds it:
#   pnpm install --frozen-lockfile, pnpm build (no NODE_ENV: React's production build),
#   on an Apple silicon Mac the RELEASE Touch ID helper (packages/unlock-helper/macos/build-app.sh, ad-hoc signed),
#   node bundle/build.mjs [--with-helper] with HAP_PROFILES_SRC, npm pack in bundle/dist.
# Then the same checks as publish-npm.yml on a throwaway install of the tarball (helper present, executable, signature valid,
# no debug helper inside).
#
#   ci/walkthrough/build-candidate.sh <suveren-gateway checkout> <hap-profiles checkout> <out folder> [version stamp]
#
# Version stamp: the walkthrough checks that the page shows the NEW version after the update, so the candidate must differ
# from the released previous version. When the checkout's package.json still carries the released number (the release commit
# sets the real one), the stamp is written into the checkout's root package.json for this build (bundle/build.mjs takes the
# package's version from there) and put back afterwards. Never committed, never published.
# Prints the tarball's path on its last line.
set -euo pipefail
GW="$(cd "${1:?usage: build-candidate.sh <gateway> <profiles> <out> [stamp]}" && pwd)"
PROFILES="$(cd "${2:?}" && pwd)"
mkdir -p "${3:?}"; OUT="$(cd "$3" && pwd)"
STAMP="${4:-}"
cd "$GW"
echo "=== gateway $(git rev-parse --short HEAD 2>/dev/null || echo '?'), profiles $PROFILES" >&2
if [ -n "$STAMP" ]; then
  cp package.json "$OUT/package.json.orig"
  trap 'cp "$OUT/package.json.orig" "$GW/package.json"' EXIT
  node -e 'const f=process.argv[1],v=process.argv[2],fs=require("fs");const j=JSON.parse(fs.readFileSync(f,"utf8"));console.error("stamp "+j.version+" -> "+v+" (this build only)");j.version=v;fs.writeFileSync(f,JSON.stringify(j,null,2)+"\n")' package.json "$STAMP"
fi
pnpm install --frozen-lockfile >&2
env -u NODE_ENV pnpm build >&2
WITH_HELPER=""
if [ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ]; then
  (cd packages/unlock-helper/macos && ./build-app.sh) >&2
  WITH_HELPER="--with-helper"
fi
HAP_PROFILES_SRC="$PROFILES" node bundle/build.mjs $WITH_HELPER >&2
rm -f "$OUT"/suveren-gateway-*.tgz
(cd bundle/dist && npm pack --silent --pack-destination "$OUT") >&2
TGZ="$(ls "$OUT"/suveren-gateway-*.tgz | head -1)"
CHK="$OUT/check"; rm -rf "$CHK"; mkdir -p "$CHK"
npm install -g --prefix "$CHK" --no-audit --no-fund "$TGZ" >&2
PKG="$CHK/lib/node_modules/@suveren/gateway"
if [ -n "$WITH_HELPER" ]; then
  test -x "$PKG/helper/Suveren.app/Contents/MacOS/suveren-unlock-helper" || { echo "helper missing in the package" >&2; exit 1; }
  test -f "$PKG/dist/control-plane/helper-manifest.json" || { echo "helper manifest missing in the package" >&2; exit 1; }
  codesign --verify --strict "$PKG/helper/Suveren.app" >&2
  if grep -aqE "software-test|--allow-any-caller" "$PKG/helper/Suveren.app/Contents/MacOS/suveren-unlock-helper"; then
    echo "the DEBUG helper is in the package" >&2; exit 1
  fi
fi
rm -rf "$CHK"
echo "$TGZ"
