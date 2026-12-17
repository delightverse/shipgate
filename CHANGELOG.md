# Changelog

## 0.7.0 - 2026-12-17

- Read-only verdict for deploy pipelines and Jira Automation: `GET …&format=status`.
- Reports over 5 MB are refused with a clear message.
- Privacy policy, terms of service and security policy.

## 0.6.1 - 2026-12-17

- ShipGate logo on the project page tab, the issue panel, the Release Gatekeeper agent and the dashboard gadget.

## 0.6.0 - 2026-12-17

- Two-person rule: only project administrators can clear critical, known-exploited or secret findings (policy setting, on by default).
- Tamper-evident audit log: each entry holds the SHA-256 of the one before; the page and the agent report whether the chain is intact.
- Release sign-off with evidence (builds, findings, decisions, policy) and its SHA-256; shown as out of date when anything changes; download with `format=evidence`.
- README roadmap: fix deadlines, baseline mode, approval requests.

## 0.5.0 - 2026-12-17

- Dashboard gadget: release verdicts across projects (only those the viewer can see) and accepted risks expiring soon.
- Daily check: a reminder 7 days before an accepted risk expires and a notice when it has, on the fix issue and in the audit log.

## 0.4.1 - 2026-12-16

- Project administrators can remove a component from a release (audited).
- The agent asks how long to accept a risk instead of assuming the maximum.
- `app.rovo` metadata (tag, description, keywords) for the MCP tools.
- Jira administrators can see the upload token and change the policy.

## 0.4.0 - 2026-12-17

- Releases built as several components (for example one image per architecture); every component must pass.
- Accepted risks expire (90 days at most by default, set in the policy); expired decisions block again.
- Audit log of uploads, decisions, fix issues, policy and token changes, on the page and for the agent (`get-audit-log`).
- OpenVEX export of the team's decisions, on the page and from the upload address (`GET …&format=openvex`).
- Per-project upload tokens.
- When a later build no longer has a finding, ShipGate comments on its fix issue.
- Optional: create a fix issue for every new blocking finding on upload.
- Open issues block at Highest, Blocker or Critical priority, without needing an extra permission.

## 0.3.0 - 2026-12-16

- A ShipGate panel on every issue; build comparison (`compare-builds`); MCP tools (`rovo:mcp`).

## 0.2.0 - 2026-12-16

- Upload script output on Python 3.12; a single page title.

## 0.1.0 - 2026-12-16

- First version: CI upload, the gate, the project page and the Release Gatekeeper agent.
