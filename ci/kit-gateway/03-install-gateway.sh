#!/usr/bin/env bash
# Step 4 of the kit-with-gateway job: the gateway installed on a company computer the way IT does it.
#
#   ci/kit-gateway/03-install-gateway.sh
#
#   - `npm install -g <the tarball of step 3>` (a customer: `npm install -g @suveren/gateway`);
#   - IT's SYSTEM policy file /etc/suveren/gateway-policy.json, owned by root and not writable by the person:
#     AsUrl, CaFile (the company CA, also a root-owned file), InstallMethod "managed", Team (the id of the company team),
#     AppOrigin (the phone app's address). The person cannot change any of these (docs/managed-settings.md);
#   - `suveren-gateway start --detach` as the ordinary user, then `suveren-gateway open`, which would open the person's
#     browser: here a stand-in for xdg-open writes the address it was given into $KITGW_DIR/open-url (the address holds a
#     single-use opener, so nobody has to type the first-start code).
# The gateway runs as the current (non-root) user with its own data folder (~/.suveren by default; SUVEREN_DATA_DIR moves it).
set -euo pipefail
S="${KITGW_DIR:?set KITGW_DIR}"
STATE="$S/state.json"
TEAM="$(node -p "JSON.parse(require('fs').readFileSync('$STATE','utf8')).teamId || ''")"
ASURL="$(node -p "JSON.parse(require('fs').readFileSync('$STATE','utf8')).asUrl")"
APPORIGIN="$(node -p "JSON.parse(require('fs').readFileSync('$STATE','utf8')).appOrigin")"
[ -n "$TEAM" ] || { echo "state.json has no teamId: run the team step first" >&2; exit 1; }
TARBALL="$S/$(tail -1 "$S/gateway-tarball.name")"
unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy ALL_PROXY all_proxy NODE_EXTRA_CA_CERTS SUVEREN_DATA_DIR

echo "=== npm install -g $(basename "$TARBALL")"
if [ -w "$(npm prefix -g)/lib" ] || [ -w "$(npm prefix -g)" ]; then npm install -g --no-audit --no-fund "$TARBALL"
else sudo env "PATH=$PATH" npm install -g --no-audit --no-fund "$TARBALL"; fi
command -v suveren-gateway
npm ls -g --depth=0 @suveren/gateway

echo "=== IT policy: /etc/suveren/gateway-policy.json (root-owned, mode 644)"
sudo install -d -m 755 -o root -g root /etc/suveren
sudo install -m 644 -o root -g root "$S/ca/ca.pem" /etc/suveren/company-ca.pem
node -e "
console.log(JSON.stringify({AsUrl:process.argv[1],CaFile:'/etc/suveren/company-ca.pem',InstallMethod:'managed',Team:process.argv[2],AppOrigin:process.argv[3]},null,2))
" "$ASURL" "$TEAM" "$APPORIGIN" | sudo tee /etc/suveren/gateway-policy.json >/dev/null
sudo chown root:root /etc/suveren/gateway-policy.json; sudo chmod 644 /etc/suveren/gateway-policy.json
ls -l /etc/suveren
cat /etc/suveren/gateway-policy.json

echo "=== the person cannot change the policy (this user is $(id -un))"
if (echo x >> /etc/suveren/gateway-policy.json) 2>/dev/null; then echo "FAIL: the policy file is writable by $(id -un)" >&2; exit 1; fi
echo "ok: not writable"

echo "=== suveren-gateway start --detach"
suveren-gateway start --detach
for i in $(seq 1 60); do curl -fsS http://127.0.0.1:3400/health >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:3400/health; echo
echo "=== what the gateway reads from the policy"
suveren-gateway config get

echo "=== suveren-gateway open (browser stand-in records the address)"
mkdir -p "$S/bin"
printf '#!/bin/sh\nprintf "%%s" "$1" > "%s/open-url"\n' "$S" > "$S/bin/xdg-open"; chmod +x "$S/bin/xdg-open"
PATH="$S/bin:$PATH" suveren-gateway open
for i in $(seq 1 20); do [ -s "$S/open-url" ] && break; sleep 0.5; done
[ -s "$S/open-url" ] || { echo "suveren-gateway open did not call the browser" >&2; exit 1; }
sed -E 's/#open=.*/#open=<single-use opener>/' "$S/open-url"; echo
