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
  maxRiskDays: 90, // an accepted risk lasts at most this many days, then blocks again
  autoCreateIssues: false, // create a fix issue for each new blocking finding on upload
  adminForHighRisk: true, // only project admins may clear critical, known-exploited or secret findings
};

/**
 * Whether clearing this finding needs a project administrator (two people:
 * the developer who found it cannot wave it through alone).
 */
export function needsAdmin(finding, policy = DEFAULT_POLICY) {
  if (!policy.adminForHighRisk) return false;
  return finding.severity === 'critical' || Boolean(finding.kev) || finding.category === 'secret';
}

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

/** A decision clears a finding only while it is a clearing status and not expired. */
export function decisionClears(decision, now = new Date()) {
  if (!decision || !CLEARING_STATUSES.includes(decision.status)) return false;
  return !decision.expiresAt || new Date(decision.expiresAt) > now;
}

export function isExpired(decision, now = new Date()) {
  return Boolean(decision?.expiresAt && CLEARING_STATUSES.includes(decision.status) && new Date(decision.expiresAt) <= now);
}

function emptyCounts() {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0, secrets: 0, kev: 0 };
}

/**
 * Evaluate one set of findings.
 *   findings   from parseSarif()
 *   triage     { [fingerprint]: { status, justification, by, at, issueKey, expiresAt } }
 *   openIssues [{ key, summary, priority }] unresolved top-priority issues in the release
 * Returns { verdict: "ready" | "blocked", reasons, blocking, cleared, openIssues, counts }.
 */
export function evaluate(findings, triage = {}, openIssues = [], policy = DEFAULT_POLICY, now = new Date()) {
  const effective = { ...DEFAULT_POLICY, ...policy };
  const blocking = [];
  const cleared = [];
  const counts = emptyCounts();

  for (const finding of findings) {
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    if (finding.category === 'secret') counts.secrets += 1;
    if (finding.kev) counts.kev += 1;

    const reason = blockingReason(finding, effective);
    if (!reason) continue;
    const decision = triage[finding.fingerprint];
    if (decisionClears(decision, now)) {
      cleared.push({ ...finding, reason, triage: decision });
    } else {
      blocking.push({ ...finding, reason, triage: decision ? { ...decision, expired: isExpired(decision, now) } : undefined });
    }
  }

  const reasons = [];
  const byReason = new Map();
  for (const finding of blocking) byReason.set(finding.reason, (byReason.get(finding.reason) ?? 0) + 1);
  for (const [reason, count] of byReason) reasons.push(`${count} × ${reason}`);
  const expired = blocking.filter((finding) => finding.triage?.expired).length;
  if (expired) reasons.push(`${expired} accepted risk${expired === 1 ? '' : 's'} expired`);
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

/**
 * Evaluate a release built as several components (for example one image per
 * CPU architecture). Every component must pass; open issues count once.
 *   components [{ name, findings }]
 */
export function evaluateComponents(components, triage = {}, openIssues = [], policy = DEFAULT_POLICY, now = new Date()) {
  const several = components.length > 1;
  const perComponent = components.map((component) => {
    const gate = evaluate(component.findings, triage, [], policy, now);
    const tag = (finding) => ({ ...finding, component: component.name });
    return { name: component.name, ...gate, blocking: gate.blocking.map(tag), cleared: gate.cleared.map(tag) };
  });

  const reasons = [];
  for (const component of perComponent) {
    for (const reason of component.reasons) reasons.push(several ? `${component.name}: ${reason}` : reason);
  }
  const effective = { ...DEFAULT_POLICY, ...policy };
  if (effective.blockOnOpenIssues && openIssues.length > 0) {
    reasons.push(`${openIssues.length} open top-priority issue${openIssues.length === 1 ? '' : 's'} in this release`);
  }

  const counts = emptyCounts();
  for (const component of perComponent) {
    for (const [key, value] of Object.entries(component.counts)) counts[key] = (counts[key] ?? 0) + value;
  }

  return {
    verdict: reasons.length === 0 ? 'ready' : 'blocked',
    reasons,
    blocking: perComponent.flatMap((component) => component.blocking),
    cleared: perComponent.flatMap((component) => component.cleared),
    openIssues: effective.blockOnOpenIssues ? openIssues : [],
    counts,
    components: perComponent.map(({ name, verdict, reasons: componentReasons }) => ({ name, verdict, reasons: componentReasons })),
  };
}

/** What changed between two builds of the same component, by fingerprint. */
export function compareBuilds(previousFingerprints = [], findings = []) {
  const before = new Set(previousFingerprints);
  const now = new Set(findings.map((finding) => finding.fingerprint));
  return {
    introduced: findings.filter((finding) => !before.has(finding.fingerprint)).map((finding) => finding.fingerprint),
    fixed: [...before].filter((fingerprint) => !now.has(fingerprint)),
  };
}
