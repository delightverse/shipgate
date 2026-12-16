// Shared logic used by the Jira page, the Rovo agent and the web trigger:
// load a release with everything needed to judge it, and act on findings.

import { evaluate, compareBuilds } from './lib/policy.js';
import { getRelease, getTriage, getPolicy, listReleases, setTriage } from './store.js';
import { openBlockers, createFixIssue } from './jira.js';

/** Fingerprints start with the rule id ("CVE-2025-1:abc…"); list each rule once. */
function ruleIds(fingerprints) {
  return [...new Set(fingerprints.map((fingerprint) => fingerprint.split(':')[0]))];
}

/** A release with its gate verdict, or null if CI never uploaded it. */
export async function releaseStatus(projectKey, version, { withJira = true } = {}) {
  const release = await getRelease(projectKey, version);
  if (!release) return null;
  const [triage, policy, openIssues] = await Promise.all([
    getTriage(projectKey),
    getPolicy(projectKey),
    withJira ? openBlockers(projectKey, version).catch(() => []) : Promise.resolve([]),
  ]);
  const gate = evaluate(release.findings, triage, openIssues, policy);
  const diff = release.previousFingerprints ? compareBuilds(release.previousFingerprints, release.findings) : null;
  return {
    projectKey,
    version,
    build: release.build,
    commit: release.commit,
    receivedAt: release.receivedAt,
    tool: release.tool,
    total: release.findings.length,
    previousBuild: release.previousBuild,
    diff: diff && {
      introduced: diff.introduced.length,
      fixed: diff.fixed.length,
      introducedIds: ruleIds(diff.introduced),
      fixedIds: ruleIds(diff.fixed),
    },
    history: release.history,
    policy,
    ...gate,
    findings: release.findings.map((finding) => ({ ...finding, triage: triage[finding.fingerprint] ?? null })),
  };
}

/** The most recently uploaded release, for when nobody names one. */
export async function latestVersion(projectKey) {
  const releases = await listReleases(projectKey);
  return releases[0]?.version ?? null;
}

/** Find a finding by fingerprint, or by rule id (e.g. a CVE) when unambiguous. */
export async function findFinding(projectKey, version, idOrRule) {
  const release = await getRelease(projectKey, version);
  if (!release) throw new Error(`No ShipGate upload for ${projectKey} release ${version}.`);
  const wanted = String(idOrRule).trim();
  const exact = release.findings.find((finding) => finding.fingerprint === wanted);
  if (exact) return [exact];
  return release.findings.filter((finding) => finding.ruleId.toLowerCase() === wanted.toLowerCase());
}

/** Record a triage decision for every finding matching idOrRule. */
export async function triageFinding(projectKey, version, idOrRule, status, justification, by) {
  const matches = await findFinding(projectKey, version, idOrRule);
  if (matches.length === 0) throw new Error(`No finding "${idOrRule}" in ${projectKey} ${version}.`);
  const at = new Date().toISOString();
  for (const finding of matches) {
    await setTriage(projectKey, finding.fingerprint, { status, justification, by, at });
  }
  return matches;
}

/** Create a fix issue for one finding and remember it in the triage record. */
export async function trackFinding(projectKey, version, idOrRule, by, siteUrl) {
  const matches = await findFinding(projectKey, version, idOrRule);
  if (matches.length === 0) throw new Error(`No finding "${idOrRule}" in ${projectKey} ${version}.`);
  const triage = await getTriage(projectKey);
  const finding = matches[0];
  const existing = triage[finding.fingerprint]?.issueKey;
  if (existing) return { key: existing, finding, existed: true };

  const issue = await createFixIssue(projectKey, version, finding, siteUrl);
  for (const match of matches) {
    const current = triage[match.fingerprint] ?? {};
    await setTriage(projectKey, match.fingerprint, {
      status: current.status && current.status !== 'tracked' ? current.status : 'tracked',
      issueKey: issue.key,
      by: current.by ?? by,
      at: current.at ?? new Date().toISOString(),
    });
  }
  return { ...issue, finding, existed: false };
}

/** Which finding (if any) an issue was created to fix, from the triage records. */
export async function findingTrackedBy(projectKey, issueKey) {
  const triage = await getTriage(projectKey);
  const match = Object.entries(triage).find(([, decision]) => decision.issueKey === issueKey);
  return match ? { fingerprint: match[0], ruleId: match[0].split(':')[0], ...match[1] } : null;
}
