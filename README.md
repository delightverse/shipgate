<p align="center"><img src="assets/shipgate-logo.svg" alt="ShipGate logo" width="96"></p>

# ShipGate

**Is this release safe to ship?** ShipGate answers that inside Jira, for every
release, from evidence:

- **What the build contains:** the security scan results CI produces for every
  build (vulnerabilities, secrets, hardening problems), in SARIF, the format
  nearly every scanner writes.
- **What the team decided:** triage decisions such as "not affected" or
  "accepted risk", each with a justification, kept across builds, and with an
  expiry for accepted risks.
- **What work is still open:** unresolved top-priority issues (Highest,
  Blocker or Critical) in the release.

From these, ShipGate gives each Jira release a verdict, **ready** or
**blocked**, with the reasons, and tells CI so a blocked build stops there.

Built on [Forge](https://developer.atlassian.com/platform/forge/) for
Codegeist 2026 (Apps for Software Teams). Runs entirely on Atlassian's
platform: no outside service, no data leaves the site.

## What it adds to Jira

| Part | What it does |
|---|---|
| **ShipGate project page** | Each release's verdict and reasons, the blocking findings, what each build fixed or introduced, triage and fix-issue buttons, an OpenVEX export, the audit log, CI setup and the policy. |
| **ShipGate dashboard gadget** | Add it to any Jira dashboard: the verdict and reasons of each project's latest releases, and accepted risks expiring in the next 30 days. It shows only projects the viewer can see. |
| **ShipGate on every issue** | A panel beside each issue: whether its release is ready or blocked and why, whether the issue itself is a blocker, and for fix issues, whether the finding is gone from the latest build. |
| **Release Gatekeeper** (Rovo agent) | Ask "Can we ship 2.4?", "What did the last build fix?" or "Who accepted this risk?". It explains the verdict, lists and compares findings, records triage decisions with your justification, creates fix issues and reads the audit log. |
| **MCP tools** (`rovo:mcp`) | The same actions as tools for agents built in Rovo Studio, and for MCP clients a site admin allows. |
| **Upload address** (web trigger) | CI posts each build's SARIF report and gets the verdict back; it can also download the team's decisions as OpenVEX. |

Rovo actions and MCP tools: `get-release-readiness`, `list-findings`,
`compare-builds`, `triage-finding`, `create-fix-issue`, `get-audit-log`.

## The gate

A release is **blocked** when a finding the team has not cleared matches the
project's policy, or when a top-priority issue in the release is still open.
The default policy:

| Finding | Blocks when |
|---|---|
| Secret (private key, token, password) | always |
| Known exploited vulnerability (marked `kev` by the scanner) | always |
| Vulnerability | critical |
| Hardening problem | high or above |
| Other security finding | high or above |
| Open issue with priority Highest, Blocker or Critical and fix version = the release | always |

Project administrators change it on the **Policy** tab.

**Triage.** A finding is cleared by a decision: **not affected**, **false
positive** or **accepted risk**, each with a written justification (the same
idea as a VEX statement). An **accepted risk expires**, after 90 days at most
by default; then the finding blocks again until someone decides anew. Creating
a fix issue tracks the work but does not clear the finding.

**Builds.** Findings are matched across builds by fingerprint, so a decision
made once stays with the finding, and each build shows which findings are new
and which were fixed. When a finding with a fix issue disappears from a build,
ShipGate comments on that issue.

**Components.** A release can be built as several artifacts, for example one
image per CPU architecture, or a frontend and a backend. Upload each with its
own `component`; the release is ready only when every component passes.
Project administrators can remove a component that is no longer built.

**Two-person rule.** Clearing a critical, known-exploited or secret finding
needs a project administrator, so the developer who found a problem cannot
wave it through alone (on by default; a policy setting).

**Sign-off.** When a release is ready, a project administrator signs it off.
ShipGate keeps the evidence: every component's build and findings, each
decision that cleared a finding, and the policy, with the SHA-256 of all of it
and the head of the audit chain. If a build, finding or decision changes
afterwards, the page and the agent show that the sign-off no longer applies.
Auditors can download the evidence as JSON.

**Expiry reminders.** Once a day ShipGate checks accepted risks. Seven days
before one expires it comments on the finding's fix issue (when there is one)
and writes to the audit log; when it expires, it says so the same way. Each
reminder is sent once, and deciding again starts over.

**Automation (optional).** With **Create fix issues automatically** on, each
upload opens a fix issue for every new blocking finding (up to 5 per upload).

## Trust and security

- **Per-project upload tokens**, stored as Forge secrets. Only project
  administrators (and Jira administrators) can see or replace them; a token
  works for one project only. A token from ShipGate 0.3 or earlier keeps
  working until someone presses **Replace token**.
- **Only project administrators** (and Jira administrators) can change the
  policy or the token.
- **Tamper-evident audit log** of every upload, decision (with its
  justification), fix issue, sign-off, policy change and token change: who,
  when and what. Each entry holds the SHA-256 of the one before it, so an
  edited or removed entry breaks the chain, and the page says whether the
  chain is intact. The agent can read it.
- **Two-person rule** for critical, known-exploited and secret findings, and
  **signed-off release evidence** with a SHA-256 digest (see above).
- Jira calls run **as the signed-in user**, so Jira's own permissions apply.
  Only the automation after an upload (comments, optional fix issues) runs as
  the app.
- **OpenVEX export** of the team's decisions, for auditors, customers and
  regulations that ask for vulnerability handling evidence (such as the EU
  Cyber Resilience Act).
- Data stays in Forge storage on Atlassian's platform; the app calls no outside
  service.

## Connect CI

Open **ShipGate** in your Jira project → **Connect CI**. It shows the upload
address and, for project administrators, the project's token. Then add one
step after your scanner:

```bash
export SHIPGATE_URL=...      # from the Connect CI tab
export SHIPGATE_TOKEN=...    # from the Connect CI tab, stored as a CI secret
scripts/shipgate-upload.sh SG 2.4 results.sarif                         # one artifact
scripts/shipgate-upload.sh SG 2.4 results.sarif "$BUILD" "$SHA" x86_64  # one of several
```

`shipgate-upload.sh` prints the verdict and exits **0** when the upload passes
and **3** when it is blocked. Without the script, any HTTP client works:

```bash
curl -fsS -X POST "$SHIPGATE_URL?project=SG&version=2.4&component=x86_64&build=$BUILD_ID&commit=$COMMIT_SHA" \
  -H "X-ShipGate-Token: $SHIPGATE_TOKEN" -H "Content-Type: application/json" \
  --data-binary @results.sarif

curl -fsS "$SHIPGATE_URL?project=SG&version=2.4&format=openvex" \
  -H "X-ShipGate-Token: $SHIPGATE_TOKEN" > shipgate.openvex.json

curl -fsS "$SHIPGATE_URL?project=SG&version=2.4&format=status" \
  -H "X-ShipGate-Token: $SHIPGATE_TOKEN" | jq -e .ready   # before deploying

curl -fsS "$SHIPGATE_URL?project=SG&version=2.4&format=evidence" \
  -H "X-ShipGate-Token: $SHIPGATE_TOKEN" > shipgate.evidence.json   # after sign-off
```

**Read-only status.** `GET …&format=status` returns the verdict, reasons,
components and sign-off as JSON, so a deploy pipeline (Jenkins, Argo CD,
GitHub Actions) or a Jira Automation rule ("Send web request") can check
ShipGate before releasing. Reports larger than 5 MB are refused.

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

Then open a Jira project → the **+** at the end of its tabs → **ShipGate**, and
in Rovo pick the **Release Gatekeeper** agent.

## Development

```bash
npm test          # unit tests: SARIF import, the gate, components, OpenVEX, reminders, audit chain, evidence
forge lint        # checks manifest.yml and the code
forge logs -e development
```

| File | Role |
|---|---|
| `manifest.yml` | Modules: project page, issue panel, dashboard gadget, web trigger, daily check, Rovo agent, actions, MCP |
| `src/lib/sarif.js` | SARIF 2.1.0 → ShipGate findings (category, severity, fingerprint) |
| `src/lib/policy.js` | The gate: policy, triage and expiry, components, open issues → verdict; build comparison |
| `src/lib/vex.js` | OpenVEX export |
| `src/lib/evidence.js` | Hashing: the audit chain and release evidence |
| `src/lib/reminders.js` | Which accepted risks need a reminder |
| `src/reminders.js` | The daily check (scheduled trigger) |
| `src/dashboard.js` | Backend for the dashboard gadget |
| `src/store.js` | Forge key-value storage: releases, triage, policy, tokens, audit log |
| `src/ingest.js` | The upload address (web trigger) and the automation after an upload |
| `src/jira.js` | Jira REST calls |
| `src/release.js` | Shared release logic for the page, the issue panel and the agent |
| `src/resolvers.js` | Backend for the project page |
| `src/issue-panel.js` | Backend for the panel on issues |
| `src/actions.js` | Rovo actions (also the MCP tools) |
| `src/frontend/index.jsx` | The project page (UI Kit) |
| `src/frontend/issue-panel.jsx` | The panel on issues (UI Kit) |
| `src/frontend/dashboard.jsx` | The dashboard gadget (UI Kit) |
| `test/` | Tests using real reports from qnx-sensor-gateway's CI |

## Roadmap

- **Fix deadlines by severity.** Record when each finding first appeared and
  set deadlines in the policy (for example 7 days for critical, 30 for high);
  overdue findings are flagged or block, and the page shows how long fixes take.
- **Baseline mode.** Block only on findings introduced after a chosen release,
  so teams with older code can switch ShipGate on without being blocked on
  everything at once; older findings stay visible.
- **Approval requests.** A developer asks for a risky finding to be cleared and
  a project administrator approves or rejects it from the page or in Rovo.

## Support, privacy and security

- Support: [GitHub issues](https://github.com/delightverse/shipgate/issues)
- [Privacy policy](PRIVACY.md) and [terms of service](TERMS.md)
- Security problems: report privately, see [SECURITY.md](SECURITY.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
