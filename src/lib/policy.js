// The release gate: given a build's findings, the team's triage decisions and
// the release's open Jira work, decide whether the release may ship and why.

import { severityRank } from './sarif.js';

/** The policy a project starts with; every field can be changed per project. */
export const DEFAULT_POLICY = {
  blockOnSecrets: true, // any secret (private key, token, password) blocks
  blockOnKev: true, // any known-exploited vulnerability blocks
  vulnerabilitySeverity: 'critical', // vulnerabilities at or above this block
  hardeningSeverity: 'high', // hardening problems at or above this block
  codeSeverity: 'high', // other security findings at or above this block
  blockOnOpenIssues: true, // unresolved Highest, Blocker or Critical issues in the release block
};

/** Triage decisions that take a finding out of the gate (VEX-style). */
export const CLEARING_STATUSES = ['not_affected', 'false_positive', 'accepted_risk'];

export const TRIAGE_LABELS = {
  not_affected: 'Not affected',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  tracked: 'Fix tracked',
};

function blockingReason(finding, policy) {
  if (finding.category === 'secret' && policy.blockOnSecrets) return 'secret in the build';
  if (finding.kev && policy.blockOnKev) return 'known exploited vulnerability';
  const threshold = {
    vulnerability: policy.vulnerabilitySeverity,
    hardening: policy.hardeningSeverity,
    code: policy.codeSeverity,
  }[finding.category];
  if (threshold && threshold !== 'never' && severityRank(finding.severity) >= severityRank(threshold)) {
    return `${finding.severity} ${finding.category}`;
  }
  return '';
}

/**
 * Evaluate a release.
 *   findings   from parseSarif()
 *   triage     { [fingerprint]: { status, justification, by, at, issueKey } }
 *   openIssues [{ key, summary, priority }] unresolved top-priority issues in the release
 * Returns { verdict: "ready" | "blocked", reasons: [...], blocking: [...], cleared: [...], counts }.
 */
export function evaluate(findings, triage = {}, openIssues = [], policy = DEFAULT_POLICY) {
  const effective = { ...DEFAULT_POLICY, ...policy };
  const blocking = [];
  const cleared = [];
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, secrets: 0, kev: 0 };

  for (const finding of findings) {
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    if (finding.category === 'secret') counts.secrets += 1;
    if (finding.kev) counts.kev += 1;

    const reason = blockingReason(finding, effective);
    if (!reason) continue;
    const decision = triage[finding.fingerprint];
    if (decision && CLEARING_STATUSES.includes(decision.status)) {
      cleared.push({ ...finding, reason, triage: decision });
    } else {
      blocking.push({ ...finding, reason, triage: decision });
    }
  }

  const reasons = [];
  const byReason = new Map();
  for (const finding of blocking) byReason.set(finding.reason, (byReason.get(finding.reason) ?? 0) + 1);
  for (const [reason, count] of byReason) reasons.push(`${count} × ${reason}`);
  if (effective.blockOnOpenIssues && openIssues.length > 0) {
    reasons.push(`${openIssues.length} open top-priority issue${openIssues.length === 1 ? '' : 's'} in this release`);
  }

  return {
    verdict: reasons.length === 0 ? 'ready' : 'blocked',
    reasons,
    blocking,
    cleared,
    openIssues: effective.blockOnOpenIssues ? openIssues : [],
    counts,
  };
}

/** What changed between two builds of the same release, by fingerprint. */
export function compareBuilds(previousFingerprints = [], findings = []) {
  const before = new Set(previousFingerprints);
  const now = new Set(findings.map((finding) => finding.fingerprint));
  return {
    introduced: findings.filter((finding) => !before.has(finding.fingerprint)).map((finding) => finding.fingerprint),
    fixed: [...before].filter((fingerprint) => !now.has(fingerprint)),
  };
}
