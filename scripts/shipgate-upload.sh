#!/usr/bin/env bash
# Upload a SARIF report to ShipGate and print the release verdict.
#
#   SHIPGATE_URL=...  SHIPGATE_TOKEN=...  scripts/shipgate-upload.sh PROJECT VERSION results.sarif [BUILD] [COMMIT]
#
# Exit codes: 0 ready, 3 blocked, 1 upload failed. Use the exit code to stop a
# release in CI.
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 PROJECT VERSION results.sarif [BUILD] [COMMIT]" >&2
  exit 1
fi
: "${SHIPGATE_URL:?set SHIPGATE_URL to the address on the ShipGate page}"
: "${SHIPGATE_TOKEN:?set SHIPGATE_TOKEN to the token on the ShipGate page}"

project=$1 version=$2 sarif=$3
build=${4:-${GITHUB_RUN_ID:-${CI_PIPELINE_ID:-$(date -u +%Y%m%dT%H%M%SZ)}}}
commit=${5:-${GITHUB_SHA:-${CI_COMMIT_SHA:-$(git rev-parse HEAD 2>/dev/null || true)}}}

enc() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }

reply=$(curl -fsS -X POST \
  "${SHIPGATE_URL}?project=$(enc "$project")&version=$(enc "$version")&build=$(enc "$build")&commit=$(enc "$commit")" \
  -H "X-ShipGate-Token: ${SHIPGATE_TOKEN}" -H 'Content-Type: application/json' \
  --data-binary @"$sarif") || { echo "ShipGate upload failed" >&2; exit 1; }

echo "$reply" | python3 -c '
import json, sys
r = json.load(sys.stdin)
head = "ShipGate: %s %s build %s: %s (%s findings)" % (r["project"], r["version"], r["build"], r["verdict"].upper(), r["findings"])
print(head)
for reason in r.get("reasons", []):
    print("  - " + reason)
sys.exit(0 if r["verdict"] == "ready" else 3)
'
