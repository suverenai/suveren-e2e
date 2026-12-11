#!/usr/bin/env bash
# Run one test runner on the specs a selection file names for it.
#
#   ci/selected.sh <runner> <command...>      e.g.  ci/selected.sh vitest npx vitest run
#
# E2E_SELECTION unset or empty: runs <command> as given (the whole suite).
# E2E_SELECTION=<file>: reads the lines "<runner> <spec path>" of that file (# starts a comment).
#   - no line for <runner>: nothing runs, and the step says so;
#   - "<runner> all": <command> runs as given;
#   - otherwise: <command> runs with those paths appended. A path that does not exist fails the step.
#     Playwright runners also take "<path>:<line>" (one test, or a whole describe block when the line is the describe's).
set -euo pipefail

runner="$1"; shift
sel="${E2E_SELECTION:-}"
if [ -z "$sel" ]; then exec "$@"; fi
if [ ! -f "$sel" ]; then echo "selection file not found: $sel" >&2; exit 1; fi

specs=()
all=0
while read -r r path _; do
  [ "$r" = "$runner" ] || continue
  if [ "$path" = all ]; then all=1; continue; fi
  if [ ! -f "${path%%:*}" ]; then echo "$sel names $path for $runner, and it does not exist" >&2; exit 1; fi
  specs+=("$path")
done < <(sed -e 's/#.*//' "$sel")

if [ "$all" = 1 ]; then echo "[selection $sel] $runner: all specs"; exec "$@"; fi
if [ "${#specs[@]}" -eq 0 ]; then echo "[selection $sel] $runner: none selected, nothing runs"; exit 0; fi
echo "[selection $sel] $runner: ${specs[*]}"
exec "$@" "${specs[@]}"
