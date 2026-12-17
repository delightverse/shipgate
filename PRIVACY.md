# ShipGate privacy policy

_Last updated: 17 December 2026_

ShipGate is a Jira app built on Atlassian Forge by Ubah Delight Godson
Okechukwu ("delightverse"). This page explains what data it keeps, where, and
why.

## Where data is kept

All data stays on Atlassian's platform, in the app's Forge storage for your
Jira site. ShipGate runs no servers of its own, calls no outside services, and
sends nothing to the developer or any third party. It has no analytics or
tracking.

## What ShipGate keeps

For each Jira project that uses it:

- **Scan results that your CI uploads:** for each finding, its rule or CVE id,
  severity, category, file location and the scanner's message; plus the build
  name, commit id and scanner name. Use scanners that mask secret values (most
  do); ShipGate stores the message as the scanner wrote it.
- **Triage decisions and sign-offs:** the decision, the justification you
  write, its expiry, and the **Atlassian account ID** of the person who made it.
- **An audit log** of uploads, decisions, fix issues, sign-offs, policy and
  token changes, with the account ID of who did each (the latest 300 entries
  per project).
- **The project's policy** and its **upload token** (in Forge's encrypted
  secret storage).

ShipGate reads Jira issues, versions and permissions through Jira's API, as
the signed-in user, to work out a release's verdict. It does not copy issue
content, except the keys of the fix issues it creates.

## Personal data

The only personal data ShipGate keeps is Atlassian account IDs (not names or
email addresses; Jira shows names from its own directory) and any personal
data people choose to write into justifications or notes.

## Retention and deletion

Data is kept while the app is installed. Project administrators can remove a
release component's results from the ShipGate page. When the app is
uninstalled, its Forge storage is handled under Atlassian's Forge data
retention rules. To ask for any data to be removed, open an issue at
https://github.com/delightverse/shipgate/issues (do not include secrets).

## Contact

https://github.com/delightverse/shipgate/issues
