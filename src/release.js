// Shared logic used by the Jira page, the issue panel, the Rovo agent and the
// web trigger: load a release with everything needed to judge it, and act on
// its findings.

import { evaluateComponents, compareBuilds, needsAdmin, DEFAULT_POLICY } from './lib/policy.js';
import { evidenceDigest, releaseEvidence, verifyChain } from './lib/evidence.js';
import { openVex } from './lib/vex.js';
import {
  DEFAULT_COMPONENT,
  addSignoff,
  audit,
  getAudit,
  getComponentBuild,
  getSignoffs,
  getPolicy,
  getTriage,
  listReleases,
  releaseComponents,
  setTriage,
} from './store.js';
import { openBlockers, createFixIssue } from './jira.js';

/** Fingerprints start with the rule id ("CVE-2025-1:abc…"); list each rule once. */
function ruleIds(fingerprints) {
  return [...new Set(fingerprints.map((fingerprint) => fingerprint.split(':')[0]))];
}

/** Every uploaded component of a release, latest build of each. */
async function loadComponents(projectKey, version) {
  const names = await releaseComponents(projectKey, version);
  const builds = await Promise.all(names.map((name) => getComponentBuild(projectKey, version, name)));
  return builds.filter(Boolean).map((build) => ({ ...build, name: build.component ?? DEFAULT_COMPONENT }));
}

/**
 * A release with its gate verdict, or null if CI never uploaded it.
 * withJira: also check open top-priority issues (needs a signed-in user).
 */
export async function releaseStatus(projectKey, version, { withJira = true } = {}) {
  const components = await loadComponents(projectKey, version);
  if (!components.length) return null;
  const [triage, policy, openIssues] = await Promise.all([
    getTriage(projectKey),
    getPolicy(projectKey),
    withJira ? openBlockers(projectKey, version).catch(() => []) : Promise.resolve([]),
  ]);
  const gate = evaluateComponents(components, triage, openIssues, policy);

  const details = components.map((component) => {
    const diff = component.previousFingerprints ? compareBuilds(component.previousFingerprints, component.findings) : null;
    const componentGate = gate.components.find((entry) => entry.name === component.name);
    return {
      name: component.name,
      build: component.build,
      commit: component.commit,
      receivedAt: component.receivedAt,
      tool: component.tool,
      total: component.findings.length,
      verdict: componentGate.verdict,
      reasons: componentGate.reasons,
      previousBuild: component.previousBuild,
      diff: diff && {
        introduced: diff.introduced.length,
        fixed: diff.fixed.length,
        introducedIds: ruleIds(diff.introduced),
        fixedIds: ruleIds(diff.fixed),
      },
      history: component.history ?? [],
    };
  });
  const latest = [...details].sort((a, b) => String(b.receivedAt).localeCompare(String(a.receivedAt)))[0];
  const findings = components.flatMap((component) =>
    component.findings.map((finding) => ({ ...finding, component: component.name, triage: triage[finding.fingerprint] ?? null })));

  return {
    projectKey,
    version,
    components: details,
    // The most recent upload, for one-line summaries.
    build: latest.build,
    commit: latest.commit,
    receivedAt: latest.receivedAt,
    tool: latest.tool,
    previousBuild: details.length === 1 ? details[0].previousBuild : null,
    diff: details.length === 1 ? details[0].diff : null,
    total: findings.length,
    policy,
    verdict: gate.verdict,
    reasons: gate.reasons,
    blocking: gate.blocking,
    cleared: gate.cleared,
    openIssues: gate.openIssues,
    counts: gate.counts,
    findings,
  };
}

/** The most recently uploaded release, for when nobody names one. */
export async function latestVersion(projectKey) {
  const releases = await listReleases(projectKey);
  return releases[0]?.version ?? null;
}

/** Find findings by fingerprint, or by rule id (e.g. a CVE), across a release's components. */
export async function findFinding(projectKey, version, idOrRule) {
  const components = await loadComponents(projectKey, version);
  if (!components.length) throw new Error(`No ShipGate upload for ${projectKey} release ${version}.`);
  const wanted = String(idOrRule ?? '').trim();
  const all = components.flatMap((component) => component.findings.map((finding) => ({ ...finding, component: component.name })));
  const exact = all.filter((finding) => finding.fingerprint === wanted);
  if (exact.length) return exact;
  return all.filter((finding) => finding.ruleId.toLowerCase() === wanted.toLowerCase());
}

/** When an accepted risk ends: the requested days, capped by the project's policy. */
export function riskExpiry(days, policy = DEFAULT_POLICY, now = new Date()) {
  const max = policy.maxRiskDays ?? DEFAULT_POLICY.maxRiskDays;
  const wanted = Number.parseInt(days, 10);
  const effective = Number.isFinite(wanted) && wanted > 0 ? Math.min(wanted, max) : max;
  return new Date(now.getTime() + effective * 86400000).toISOString();
}

/** Record a triage decision for every finding matching idOrRule. */
export async function triageFinding(projectKey, version, idOrRule, status, justification, by, expiresInDays, { isAdmin = false } = {}) {
  const matches = await findFinding(projectKey, version, idOrRule);
  if (matches.length === 0) throw new Error(`No finding "${idOrRule}" in ${projectKey} ${version}.`);
  const policy = await getPolicy(projectKey);
  const risky = matches.find((finding) => needsAdmin(finding, policy));
  if (risky && !isAdmin) {
    const why = risky.category === 'secret' ? 'a secret' : risky.kev ? 'known to be exploited' : 'critical';
    throw new Error(
      `${risky.ruleId} is ${why}, so only a project administrator can clear it in ${projectKey}. Ask one to review it, or create a fix issue.`,
    );
  }
  const at = new Date().toISOString();
  const expiresAt = status === 'accepted_risk' ? riskExpiry(expiresInDays, policy) : null;
  for (const fingerprint of new Set(matches.map((finding) => finding.fingerprint))) {
    await setTriage(projectKey, fingerprint, { status, justification, by, at, expiresAt, version, remindedAt: null, expiredNotedAt: null });
  }
  await audit(
    projectKey,
    by,
    'triage',
    `${matches[0].ruleId} in ${version}: ${status}${expiresAt ? ` until ${expiresAt.slice(0, 10)}` : ''}. ${justification}`,
  );
  return { matches, expiresAt };
}

/** Remove a triage decision (the finding blocks again if it matches the policy). */
export async function clearTriage(projectKey, fingerprint, by) {
  await setTriage(projectKey, fingerprint, null);
  await audit(projectKey, by, 'triage removed', fingerprint.split(':')[0]);
}

/** Create a fix issue for one finding and remember it in the triage record. */
export async function trackFinding(projectKey, version, idOrRule, by, siteUrl, { asApp = false } = {}) {
  const matches = await findFinding(projectKey, version, idOrRule);
  if (matches.length === 0) throw new Error(`No finding "${idOrRule}" in ${projectKey} ${version}.`);
  const triage = await getTriage(projectKey);
  const finding = matches[0];
  const existing = triage[finding.fingerprint]?.issueKey;
  if (existing) return { key: existing, finding, existed: true };

  const issue = await createFixIssue(projectKey, version, finding, siteUrl, { asApp });
  for (const fingerprint of new Set(matches.map((match) => match.fingerprint))) {
    const current = triage[fingerprint] ?? {};
    await setTriage(projectKey, fingerprint, {
      status: current.status ?? 'tracked',
      issueKey: issue.key,
      by: current.by ?? by,
      at: current.at ?? new Date().toISOString(),
    });
  }
  await audit(projectKey, by, 'fix issue created', `${issue.key} for ${finding.ruleId} in ${version}`);
  return { ...issue, finding, existed: false };
}

/** Which finding (if any) an issue was created to fix, from the triage records. */
export async function findingTrackedBy(projectKey, issueKey) {
  const triage = await getTriage(projectKey);
  const match = Object.entries(triage).find(([, decision]) => decision.issueKey === issueKey);
  return match ? { fingerprint: match[0], ruleId: match[0].split(':')[0], ...match[1] } : null;
}

/** The release's decisions as an OpenVEX document. */
export async function releaseVex(projectKey, version) {
  const status = await releaseStatus(projectKey, version, { withJira: false });
  if (!status) return null;
  return openVex(projectKey, version, status.findings);
}

// ------------------------------------------------------------------ sign-off

/** The latest sign-off of a release, and whether the release still matches it. */
export async function signoffState(projectKey, version, status) {
  const [latest] = await getSignoffs(projectKey, version);
  if (!latest) return null;
  const current = status ?? (await releaseStatus(projectKey, version));
  const matches = Boolean(current) && evidenceDigest(releaseEvidence(current)) === latest.digest;
  return { by: latest.by, at: latest.at, note: latest.note, digest: latest.digest, auditHead: latest.auditHead, matches };
}

/**
 * A release lead signs off a READY release: ShipGate keeps a snapshot of the
 * evidence (builds, findings, decisions, policy) with its SHA-256 and the head
 * of the audit chain, so anyone can later check what was known at release.
 */
export async function signOffRelease(projectKey, version, by, note) {
  const status = await releaseStatus(projectKey, version);
  if (!status) throw new Error(`No ShipGate upload for ${projectKey} ${version}.`);
  if (status.verdict !== 'ready') throw new Error(`${version} is blocked; only a ready release can be signed off.`);
  const evidence = releaseEvidence(status);
  const digest = evidenceDigest(evidence);
  const auditHead = verifyChain(await getAudit(projectKey)).head;
  const signoff = { version, by, at: new Date().toISOString(), note: String(note ?? '').trim().slice(0, 500), digest, auditHead, evidence };
  await addSignoff(projectKey, version, signoff);
  await audit(projectKey, by, 'release signed off', `${version}: evidence sha256 ${digest}${signoff.note ? `. ${signoff.note}` : ''}`);
  return signoff;
}

/** The full evidence record of the latest sign-off, for auditors (JSON). */
export async function releaseEvidenceRecord(projectKey, version) {
  const [latest] = await getSignoffs(projectKey, version);
  if (!latest) return null;
  const status = await releaseStatus(projectKey, version);
  const currentDigest = status ? evidenceDigest(releaseEvidence(status)) : null;
  return {
    format: 'shipgate-release-evidence/1',
    ...latest,
    verification: {
      algorithm: 'sha256 over canonical JSON (sorted keys) of "evidence"',
      currentDigest,
      matchesCurrentRelease: currentDigest === latest.digest,
    },
  };
}
