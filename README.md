# ShipGate

**Is this release safe to ship?** ShipGate answers that inside Jira. It brings
together three things teams usually check in three places:

- **What the build contains:** the security scan results CI produces for every
  build (vulnerabilities, secrets, hardening problems), in SARIF, the format
  nearly every scanner writes.
- **What the team decided:** triage decisions such as "not affected" or
  "accepted risk", each with a justification, kept across builds.
- **What work is still open:** unresolved top-priority issues (Highest,
  Blocker or Critical) in the release.

From these, ShipGate gives each Jira release a verdict, **ready** or
**blocked**, with the reasons, and tells CI so a blocked build stops there.

Built on [Forge](https://developer.atlassian.com/platform/forge/) for
Codegeist 2026 (Apps for Software Teams).

## What it adds to Jira

| Part | What it does |
|---|---|
| **ShipGate on every issue** | A panel beside each issue: whether its release is ready or blocked and why, whether the issue itself is a blocker, and for fix issues, whether the finding is gone from the latest build. |
| **ShipGate project page** | Each release's verdict and reasons, the blocking findings, what changed since the previous build, and buttons to triage a finding or create a fix issue. Tabs to connect CI and set the policy. |
| **Release Gatekeeper** (Rovo agent) | Ask "Can we ship 2.4?" or "What's blocking the release?" in Rovo. It explains the verdict, lists findings, records triage decisions with your justification, and creates fix issues. |
| **Upload address** (web trigger) | CI posts each build's SARIF report here and gets the verdict back. |

Rovo actions: `get-release-readiness`, `list-findings`, `compare-builds`,
`triage-finding`, `create-fix-issue`. The same actions are exposed as an MCP
server (`rovo:mcp`), so agents built in Rovo Studio, and MCP clients a site
admin allows, can use them as tools.

## The gate

A release is **blocked** when a finding the team has not cleared matches the
project's policy, or when a top-priority issue in the release is still
open. The default policy:

| Finding | Blocks when |
|---|---|
| Secret (private key, token, password) | always |
| Known exploited vulnerability (marked `kev` by the scanner) | always |
| Vulnerability | critical |
| Hardening problem | high or above |
| Other security finding | high or above |
| Open issue with priority Highest, Blocker or Critical (whichever the site uses) and fix version = the release | always |

Project administrators change it on the **Policy** tab. A finding is cleared by
a triage decision: **not affected**, **false positive** or **accepted risk**,
each with a written justification (the same idea as a VEX statement). Creating a
fix issue tracks the work but does not clear the finding.

Findings are matched across builds by fingerprint, so a decision made once
stays with the finding, and each build shows how many findings are new and how
many were fixed.

## Connect CI

Open **ShipGate** in your Jira project → **Connect CI**. It shows the upload
address and, for project administrators, the token. Then add one step after
your scanner:

```bash
export SHIPGATE_URL=...      # from the Connect CI tab
export SHIPGATE_TOKEN=...    # from the Connect CI tab, stored as a CI secret
scripts/shipgate-upload.sh CE 2.4 results.sarif
```

`shipgate-upload.sh` prints the verdict and exits **0** when the release is
ready and **3** when it is blocked. Without the script, any HTTP client works:

```bash
curl -fsS -X POST "$SHIPGATE_URL?project=CE&version=2.4&build=$BUILD_ID&commit=$COMMIT_SHA" \
  -H "X-ShipGate-Token: $SHIPGATE_TOKEN" -H "Content-Type: application/json" \
  --data-binary @results.sarif
```

Scanners that write SARIF include Grype, Trivy, Semgrep, CodeQL, gitleaks and
[qnx-security-pipeline](https://github.com/delightverse/qnx-security-pipeline).

## Install and run it yourself

You need Node.js 22 or later and the Forge CLI (`npm install -g @forge/cli`),
logged in with `forge login`.

```bash
git clone https://github.com/delightverse/shipgate && cd shipgate
npm install
forge register            # gives the app your own app ID
forge deploy -e development
forge install -e development --site <your-site>.atlassian.net --product jira
```

Then open a Jira project → **Apps** → **ShipGate**, and in Rovo pick the
**Release Gatekeeper** agent.

## Development

```bash
npm test          # unit tests for the SARIF import and the gate
forge lint        # checks manifest.yml and the code
forge logs -e development
```

| File | Role |
|---|---|
| `manifest.yml` | Modules: project page, web trigger, Rovo agent and actions |
| `src/lib/sarif.js` | SARIF 2.1.0 → ShipGate findings (category, severity, fingerprint) |
| `src/lib/policy.js` | The gate: policy, triage, open issues → verdict; build comparison |
| `src/store.js` | Forge key-value storage: releases, triage, policy, upload token |
| `src/ingest.js` | The upload address (web trigger) |
| `src/jira.js` | Jira REST calls, made as the signed-in user |
| `src/release.js` | Shared release logic for the page and the agent |
| `src/resolvers.js` | Backend for the project page |
| `src/actions.js` | Rovo actions (also the MCP tools) |
| `src/issue-panel.js` | Backend for the panel on issues |
| `src/frontend/index.jsx` | The project page (UI Kit) |
| `src/frontend/issue-panel.jsx` | The panel on issues (UI Kit) |
| `test/` | Tests using real reports from qnx-sensor-gateway's CI |

## Security

- Uploads need the project's token; it is stored as a Forge secret and only
  project administrators can see or replace it.
- Changing the policy is limited to project administrators.
- Jira calls run as the signed-in user, so Jira's own permissions apply.
- Data stays in Forge storage on Atlassian's platform; the app calls no outside
  service.

## License

Apache-2.0. See [LICENSE](LICENSE).
