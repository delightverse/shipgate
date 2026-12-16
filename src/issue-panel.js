// Backend for the ShipGate panel on Jira issues: the gate verdict of each
// release the issue is planned for, and the finding the issue tracks, if any.

import Resolver from '@forge/resolver';
import { issueBasics } from './jira.js';
import { releaseStatus, findingTrackedBy } from './release.js';

const resolver = new Resolver();

resolver.define('getIssueContext', async ({ context }) => {
  const issueKey = context?.extension?.issue?.key;
  if (!issueKey) throw new Error('Open ShipGate from a Jira issue.');
  const issue = await issueBasics(issueKey);

  const releases = [];
  for (const version of issue.fixVersions.slice(0, 5)) {
    const status = await releaseStatus(issue.projectKey, version);
    if (status) {
      releases.push({
        version,
        verdict: status.verdict,
        reasons: status.reasons,
        build: status.build,
        // Is this very issue one of the reasons the release is blocked?
        blockedByThisIssue: status.openIssues.some((open) => open.key === issueKey),
      });
    } else {
      releases.push({ version, verdict: 'unknown', reasons: [], build: null, blockedByThisIssue: false });
    }
  }

  const tracked = await findingTrackedBy(issue.projectKey, issueKey);
  let finding = null;
  if (tracked && issue.fixVersions[0]) {
    const status = await releaseStatus(issue.projectKey, issue.fixVersions[0], { withJira: false });
    const current = status?.findings.find((entry) => entry.fingerprint === tracked.fingerprint);
    finding = {
      ruleId: tracked.ruleId,
      severity: current?.severity ?? null,
      message: current?.message ?? null,
      location: current?.location ?? null,
      // Gone from the latest build means the fix has landed.
      stillPresent: Boolean(current),
      latestBuild: status?.build ?? null,
    };
  }
  return { issueKey, projectKey: issue.projectKey, releases, finding };
});

export const handler = resolver.getDefinitions();
