// OpenVEX (https://openvex.dev) export of the team's decisions, so they can be
// kept with the release, given to customers or auditors, or fed to scanners.

import { CLEARING_STATUSES } from './policy.js';

const VULNERABILITY_ID = /^(CVE-\d{4}-\d+|GHSA-[\w-]+|OSV-[\w-]+|PYSEC-[\w-]+|RUSTSEC-[\w-]+)$/i;

/**
 * Build an OpenVEX document for one release.
 *   findings  the release's findings (each with .triage, as releaseStatus returns them)
 *   now       timestamp to put in the document
 */
export function openVex(projectKey, version, findings, now = new Date()) {
  const product = `pkg:generic/${encodeURIComponent(projectKey.toLowerCase())}@${encodeURIComponent(version)}`;
  const statements = [];
  const seen = new Set();

  for (const finding of findings) {
    if (!VULNERABILITY_ID.test(finding.ruleId) || seen.has(finding.ruleId)) continue;
    seen.add(finding.ruleId);
    const decision = finding.triage;
    const statement = { vulnerability: { name: finding.ruleId }, products: [{ '@id': product }] };

    if (decision?.status === 'not_affected' || decision?.status === 'false_positive') {
      statement.status = 'not_affected';
      statement.impact_statement = `${decision.status === 'false_positive' ? 'False positive: ' : ''}${decision.justification}`;
    } else if (decision?.status === 'accepted_risk' && CLEARING_STATUSES.includes(decision.status)) {
      statement.status = 'affected';
      statement.action_statement = `Risk accepted${decision.expiresAt ? ` until ${decision.expiresAt.slice(0, 10)}` : ''}: ${decision.justification}${decision.issueKey ? ` Fix tracked in ${decision.issueKey}.` : ''}`;
    } else if (decision?.issueKey) {
      statement.status = 'affected';
      statement.action_statement = `Fix tracked in ${decision.issueKey}.`;
    } else {
      statement.status = 'under_investigation';
    }
    if (decision?.at) statement.timestamp = decision.at;
    statements.push(statement);
  }

  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': `urn:shipgate:vex:${encodeURIComponent(projectKey)}:${encodeURIComponent(version)}:${now.getTime()}`,
    author: `ShipGate (${projectKey})`,
    timestamp: now.toISOString(),
    version: 1,
    statements,
  };
}
