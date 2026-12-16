#!/usr/bin/env bash
# Upload a SARIF report to ShipGate and print the release verdict.
#
#   SHIPGATE_URL=...  SHIPGATE_TOKEN=...  scripts/shipgate-upload.sh PROJECT VERSION results.sarif [BUILD] [COMMIT] [COMPONENT]
#
# COMPONENT (or $SHIPGATE_COMPONENT) is optional: use it when a release is built
# as several artifacts, e.g. one image per architecture.
#
# Exit codes: 0 this upload passes, 3 blocked, 1 upload failed. Use the exit
# code to stop a release in CI.
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 PROJECT VERSION results.sarif [BUILD] [COMMIT] [COMPONENT]" >&2
  exit 1
fi
: "${SHIPGATE_URL:?set SHIPGATE_URL to the address on the ShipGate page}"
: "${SHIPGATE_TOKEN:?set SHIPGATE_TOKEN to the token on the ShipGate page}"

project=$1 version=$2 sarif=$3
build=${4:-${GITHUB_RUN_ID:-${CI_PIPELINE_ID:-$(date -u +%Y%m%dT%H%M%SZ)}}}
commit=${5:-${GITHUB_SHA:-${CI_COMMIT_SHA:-$(git rev-parse HEAD 2>/dev/null || true)}}}
component=${6:-${SHIPGATE_COMPONENT:-}}

enc() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }

reply=$(curl -fsS -X POST \
  "${SHIPGATE_URL}?project=$(enc "$project")&version=$(enc "$version")&component=$(enc "$component")&build=$(enc "$build")&commit=$(enc "$commit")" \
  -H "X-ShipGate-Token: ${SHIPGATE_TOKEN}" -H 'Content-Type: application/json' \
  --data-binary @"$sarif") || { echo "ShipGate upload failed" >&2; exit 1; }

echo "$reply" | python3 -c '
import json, sys
r = json.load(sys.stdin)
part = "" if r.get("component", "default") == "default" else " [" + r["component"] + "]"
print("ShipGate: %s %s%s build %s: %s (%s findings)" % (r["project"], r["version"], part, r["build"], r["verdict"].upper(), r["findings"]))
for reason in r.get("reasons", []):
    print("  - " + reason)
if r.get("release_verdict") and part:
    print("  release %s as a whole: %s" % (r["version"], r["release_verdict"].upper()))
for note in r.get("actions", []):
    print("  * " + note)
sys.exit(0 if r["verdict"] == "ready" else 3)
'
