// Rovo actions: what the Release Gatekeeper agent can do. Rovo calls these
// functions with the inputs it collected from the conversation, plus a
// context describing where the user is (for example the issue they have open).

import { releaseStatus, latestVersion, findFinding, triageFinding, trackFinding } from './release.js';
import { CLEARING_STATUSES, TRIAGE_LABELS } from './lib/policy.js';

/** Work out the project: given explicitly, or from the issue the user is on. */
function projectFrom(payload) {
  const given = String(payload.projectKey ?? '').trim().toUpperCase();
  if (given) return given;
  const issueKey = payload.context?.jira?.issueKey;
  if (typeof issueKey === 'string' && issueKey.includes('-')) return issueKey.split('-')[0];
  return '';
}

async function versionFrom(payload, project) {
  const given = String(payload.version ?? '').trim();
  return given || (await latestVersion(project));
}

function line(finding) {
  const where = finding.location ? ` at ${finding.location}` : '';
  const state = finding.triage ? ` [${TRIAGE_LABELS[finding.triage.status] ?? finding.triage.status}${finding.triage.issueKey ? ` ${finding.triage.issueKey}` : ''}]` : '';
  return `- ${finding.ruleId} (${finding.severity} ${finding.category})${where}: ${finding.message}${state}`;
}

async function resolveRelease(payload) {
  const project = projectFrom(payload);
  if (!project) return { error: 'Which Jira project? Give its key, for example CE.' };
  const version = await versionFrom(payload, project);
  if (!version) return { error: `ShipGate has no uploads for project ${project} yet.` };
  const status = await releaseStatus(project, version);
  if (!status) return { error: `ShipGate has no upload for ${project} release ${version}.` };
  return { project, version, status };
}

export async function getReleaseReadiness(payload) {
  try {
    const { error, project, version, status } = await resolveRelease(payload);
    if (error) return error;
    const parts = [
      `ShipGate verdict for ${project} ${version} (build ${status.build}${status.commit ? `, commit ${status.commit.slice(0, 12)}` : ''}, scanned by ${status.tool || 'a SARIF scanner'}): ${status.verdict.toUpperCase()}.`,
    ];
    if (status.reasons.length) parts.push(`Blocking reasons: ${status.reasons.join('; ')}.`);
    if (status.blocking.length) {
      parts.push('Blocking findings:', ...status.blocking.slice(0, 15).map(line));
      if (status.blocking.length > 15) parts.push(`(${status.blocking.length - 15} more on the ShipGate page.)`);
    }
    if (status.openIssues.length) {
      parts.push('Open top-priority issues in this release:', ...status.openIssues.map((issue) => `- ${issue.key} ${issue.summary} (${issue.priority}, ${issue.status})`));
    }
    if (status.cleared.length) {
      parts.push(`Cleared by triage (${status.cleared.length}):`, ...status.cleared.slice(0, 10).map((finding) => `${line(finding)} - ${finding.triage.justification}`));
    }
    if (status.diff) {
      parts.push(`Compared with the previous build (${status.previousBuild}): ${status.diff.introduced} new, ${status.diff.fixed} fixed.`);
    }
    parts.push(`Totals: ${status.total} findings (critical ${status.counts.critical}, high ${status.counts.high}, medium ${status.counts.medium}, low ${status.counts.low}); secrets ${status.counts.secrets}; known exploited ${status.counts.kev}.`);
    return parts.join('\n');
  } catch (error) {
    console.error('getReleaseReadiness', error);
    return `ShipGate could not read the release: ${error.message}`;
  }
}

export async function listFindings(payload) {
  try {
    const { error, project, version, status } = await resolveRelease(payload);
    if (error) return error;
    const query = String(payload.filter ?? '').trim().toLowerCase();
    const matches = status.findings.filter((finding) =>
      !query ||
      [finding.ruleId, finding.category, finding.severity, finding.location, finding.message].some((field) =>
        String(field).toLowerCase().includes(query)));
    if (!matches.length) return `No findings in ${project} ${version} match "${query}".`;
    return [`${matches.length} finding(s) in ${project} ${version}${query ? ` matching "${query}"` : ''}:`, ...matches.slice(0, 25).map(line)].join('\n');
  } catch (error) {
    console.error('listFindings', error);
    return `ShipGate could not list findings: ${error.message}`;
  }
}

export async function triage(payload) {
  try {
    const project = projectFrom(payload);
    if (!project) return 'Which Jira project? Give its key, for example CE.';
    const version = await versionFrom(payload, project);
    const status = String(payload.status ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
    if (!CLEARING_STATUSES.includes(status)) {
      return `Status must be one of: ${CLEARING_STATUSES.join(', ')}.`;
    }
    const justification = String(payload.justification ?? '').trim();
    if (justification.length < 10) return 'Ask the user for a justification: why this finding does not block the release.';
    const by = payload.context?.accountId ?? 'Rovo';
    const matches = await triageFinding(project, version, payload.finding, status, justification, by);
    return `Recorded "${TRIAGE_LABELS[status]}" for ${matches.length} finding(s) (${matches[0].ruleId}) in ${project}, with the justification: ${justification}. It applies to future builds too. Check the release again to see the new verdict.`;
  } catch (error) {
    console.error('triage', error);
    return `ShipGate could not record the decision: ${error.message}`;
  }
}

export async function createFixIssue(payload) {
  try {
    const project = projectFrom(payload);
    if (!project) return 'Which Jira project? Give its key, for example CE.';
    const version = await versionFrom(payload, project);
    const matches = await findFinding(project, version, payload.finding);
    if (!matches.length) return `No finding "${payload.finding}" in ${project} ${version}.`;
    const issue = await trackFinding(project, version, payload.finding, payload.context?.accountId ?? 'Rovo', '');
    return issue.existed
      ? `${matches[0].ruleId} is already tracked in ${issue.key}.`
      : `Created ${issue.key} to fix ${matches[0].ruleId} in ${project} ${version}. Note: tracking a fix does not unblock the release by itself.`;
  } catch (error) {
    console.error('createFixIssue', error);
    return `ShipGate could not create the issue: ${error.message}`;
  }
}

export async function compareBuilds(payload) {
  try {
    const { error, project, version, status } = await resolveRelease(payload);
    if (error) return error;
    if (!status.diff) return `${project} ${version} has only one uploaded build (${status.build}), so there is nothing to compare yet.`;
    const list = (ids) => (ids.length ? ids.join(', ') : 'none');
    return [
      `${project} ${version}: build ${status.build} compared with the previous build ${status.previousBuild}.`,
      `Fixed (${status.diff.fixed} finding(s)): ${list(status.diff.fixedIds)}.`,
      `New (${status.diff.introduced} finding(s)): ${list(status.diff.introducedIds)}.`,
      `Current verdict: ${status.verdict.toUpperCase()}${status.reasons.length ? ` (${status.reasons.join('; ')})` : ''}.`,
    ].join('\n');
  } catch (error) {
    console.error('compareBuilds', error);
    return `ShipGate could not compare the builds: ${error.message}`;
  }
}
