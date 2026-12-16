#!/usr/bin/env bash
# Step 1 of the kit-with-gateway job: the Authority Server install kit, installed as a company's IT installs it.
#
#   ci/kit-gateway/01-install-kit.sh <suveren-authority-server checkout>
#
# What it does, in the order the kit README gives:
#   - two DNS names (an /etc/hosts line, see below), a company CA made here, one certificate for both names;
#   - the Authority Server image, built from the checkout's Dockerfile (a customer pulls the released one);
#   - the kit (a copy of deploy/compose, the README's "copy of the repository" path), `install.sh --yes` with every
#     answer in the environment: bundled Postgres, no email, push off, TLS mode 2 (own certificate files), port 443.
# It then waits for health over HTTPS and prints what a customer sees: the key fingerprint, the health answer.
#
# State for the later steps goes to $KITGW_DIR (state.json, ca/, kit/). Needs docker with compose, openssl, curl, sudo.
#
# Why these names: the README asks for two names that never change and that phones and computers can resolve.
# `.test` is reserved (RFC 2606): it can never exist in public DNS, so a CI run can never reach a real server by
# mistake. An /etc/hosts line is what an IT department's DNS record is on this one machine, and it works the same for
# curl, Node, npm and Chromium. `*.localhost` was not chosen: Chromium and curl map it to loopback by themselves, but
# Node and glibc on the runner do not reliably, and the job must not depend on which resolver the image ships.
# sslip.io-style names would need public DNS during the run.
set -euo pipefail

AS_REPO="${1:?usage: 01-install-kit.sh <suveren-authority-server checkout>}"
AS_REPO="$(cd "$AS_REPO" && pwd)"
S="${KITGW_DIR:?set KITGW_DIR}"
ASH=as.company.test
APPH=approve.company.test
PORT=443
EMAIL=admin@company.test
ISSUER="Company Test"

mkdir -p "$S/ca" "$S/kit"
unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy ALL_PROXY all_proxy NODE_EXTRA_CA_CERTS
step() { echo; echo "=== $*"; }

step "two names, both pointing at this machine: $ASH and $APPH"
grep -q " $ASH" /etc/hosts || echo "127.0.0.1 $ASH $APPH" | sudo tee -a /etc/hosts >/dev/null
getent hosts "$ASH" "$APPH"

step "the company CA, and one certificate for both names signed by it"
(
  cd "$S/ca"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=Company Test CA" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=$ASH" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s,DNS:%s\nbasicConstraints=CA:FALSE\n' "$ASH" "$APPH" > ext.cnf
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile ext.cnf >/dev/null 2>&1
  openssl verify -CAfile ca.pem server.crt
)

# The company CA is installed in the computer's own trust store the way IT does it for a browser: the person's browser
# trusts it. (The gateway does not use this store: it gets the CA from its IT policy, CaFile, in step 4.)
step "the browser on this computer trusts the company CA (NSS database of the user)"
if command -v certutil >/dev/null 2>&1; then
  mkdir -p "$HOME/.pki/nssdb"
  [ -f "$HOME/.pki/nssdb/cert9.db" ] || certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password
  certutil -d "sql:$HOME/.pki/nssdb" -A -t "C,," -n "Company Test CA" -i "$S/ca/ca.pem"
  certutil -d "sql:$HOME/.pki/nssdb" -L | grep "Company Test CA"
else
  echo "certutil is missing (apt-get install libnss3-tools)" >&2; exit 1
fi

step "the Authority Server image, built from the checkout's Dockerfile"
IMAGE="kitgw-as:check"
(cd "$AS_REPO" && docker build -q -t "$IMAGE" . ) 

step "the kit: a copy of deploy/compose, then install.sh --yes"
tar -C "$AS_REPO/deploy/compose" --exclude=./.env --exclude=./secrets --exclude=./certs --exclude=./backups --exclude=./caddy/tls.caddy -cf - . | tar -C "$S/kit" -xf -
(cd "$S/kit" && env AS_IMAGE="$IMAGE" AS_HOST="$ASH" APP_HOST="$APPH" ISSUER_NAME="$ISSUER" ADMIN_EMAIL="$EMAIL" \
  HTTPS_PORT="$PORT" BIND_ADDR=127.0.0.1 DB_MODE=bundled EMAIL_TRANSPORT=none PUSH=off TLS_MODE=2 \
  TLS_CERT_FILE="$S/ca/server.crt" TLS_KEY_FILE="$S/ca/server.key" COMPOSE_PROJECT_NAME=kitgw \
  sh ./install.sh --yes) 2>&1 | tee "$S/install.out"

step "health over HTTPS, checked against the company CA (what a gateway does before it pairs)"
curl -sS --fail --max-time 20 --cacert "$S/ca/ca.pem" "https://$ASH/api/health" | tee "$S/health.json"; echo
FP="$(sed -n 's/^ Key fingerprint (SHA-256): //p' "$S/install.out")"
[ -n "$FP" ] || { echo "install.sh printed no key fingerprint" >&2; exit 1; }
KEY="$(tr -d '\n' < "$S/kit/secrets/admin_api_key")"
node -e "
const fs=require('fs');
fs.writeFileSync(process.argv[1], JSON.stringify({asUrl:'https://$ASH',appOrigin:'https://$APPH',asHost:'$ASH',appHost:'$APPH',ca:process.argv[2],kitDir:process.argv[3],adminEmail:'$EMAIL',adminApiKey:process.argv[4],fingerprint:process.argv[5]},null,2),{mode:0o600});
" "$S/state.json" "$S/ca/ca.pem" "$S/kit" "$KEY" "$FP"
echo "ok: kit installed, key fingerprint $FP"
