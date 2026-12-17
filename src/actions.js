// Rovo actions: what the Release Gatekeeper agent can do. Rovo calls these
// functions with the inputs it collected from the conversation, plus a
// context describing where the user is (for example the issue they have open).

import { releaseStatus, latestVersion, findFinding, triageFinding, trackFinding, signoffState } from './release.js';
import { isProjectAdmin } from './jira.js';
import { verifyChain } from './lib/evidence.js';
import { getAudit, getPolicy } from './store.js';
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
  const component = finding.component && finding.component !== 'default' ? ` [${finding.component}]` : '';
  const where = `${component}${finding.location ? ` at ${finding.location}` : ''}`;
  const decision = finding.triage;
  const state = decision
    ? ` [${TRIAGE_LABELS[decision.status] ?? decision.status}${decision.expired ? ' (expired)' : ''}${decision.expiresAt && !decision.expired ? ` until ${decision.expiresAt.slice(0, 10)}` : ''}${decision.issueKey ? ` ${decision.issueKey}` : ''}]`
    : '';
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
    if (status.components.length > 1) {
      parts.push(`Components: ${status.components.map((component) => `${component.name} ${component.verdict.toUpperCase()} (build ${component.build})`).join('; ')}.`);
    }
    if (status.reasons.length) parts.push(`Blocking reasons: ${status.reasons.join('; ')}.`);
    if (status.blocking.length) {
      parts.push('Blocking findings:', ...status.blocking.slice(0, 15).map(line));
      if (status.blocking.length > 15) parts.push(`(${status.blocking.length - 15} more on the ShipGate page.)`);
    }
    if (status.openIssues.length) {
      parts.push('Open top-priority issues in this release:', ...status.openIssues.map((issue) => `- ${issue.key} ${issue.summary} (${issue.priority}, ${issue.status})`));
    }
    if (status.cleared.length) {
      parts.push(`Cleared by triage (${status.cleared.length}):`, ...status.cleared.slice(0, 10).map((finding) => `${line(finding)} - ${finding.triage.justification} (decided ${finding.triage.at?.slice(0, 10) ?? ''})`));
    }
    for (const component of status.components) {
      if (!component.diff) continue;
      const name = status.components.length > 1 ? `${component.name}: ` : '';
      parts.push(`${name}compared with the previous build (${component.previousBuild}): ${component.diff.introduced} new, ${component.diff.fixed} fixed.`);
    }
    const signoff = await signoffState(project, version, status);
    if (signoff) {
      parts.push(
        `Signed off on ${signoff.at.slice(0, 10)} by ${signoff.by} (evidence sha256 ${signoff.digest.slice(0, 16)}…); ${signoff.matches ? 'the release still matches the signed-off evidence' : 'the release has CHANGED since it was signed off (new build, finding or decision), so the sign-off no longer applies'}.`,
      );
    } else if (status.verdict === 'ready') {
      parts.push('Not signed off yet: a project administrator can sign it off on the ShipGate page.');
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
      [finding.ruleId, finding.category, finding.severity, finding.location, finding.message, finding.component].some((field) =>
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
    const days = Number.parseInt(String(payload.expiresInDays ?? '').trim(), 10);
    if (status === 'accepted_risk' && !(days > 0)) {
      const { maxRiskDays } = await getPolicy(project);
      return `Not recorded yet. Ask the user how long to accept this risk, in days (at most ${maxRiskDays} in ${project}; for example 30), then call this action again with expiresInDays.`;
    }
    const by = payload.context?.accountId ?? 'Rovo';
    const { matches, expiresAt } = await triageFinding(project, version, payload.finding, status, justification, by, days, {
      isAdmin: await isProjectAdmin(project),
    });
    const until = expiresAt ? ` The accepted risk expires on ${expiresAt.slice(0, 10)}; after that the finding blocks releases again.` : '';
    return `Recorded "${TRIAGE_LABELS[status]}" for ${matches[0].ruleId} in ${project}, with the justification: ${justification}. It applies to future builds too, and it is in the audit log.${until} Check the release again to see the new verdict.`;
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
    const list = (ids) => (ids.length ? ids.join(', ') : 'none');
    const parts = [];
    for (const component of status.components) {
      const name = status.components.length > 1 ? `[${component.name}] ` : '';
      if (!component.diff) {
        parts.push(`${name}Only one build uploaded (${component.build}), so there is nothing to compare yet.`);
        continue;
      }
      parts.push(
        `${name}Build ${component.build} compared with the previous build ${component.previousBuild}.`,
        `${name}Fixed (${component.diff.fixed} finding(s)): ${list(component.diff.fixedIds)}.`,
        `${name}New (${component.diff.introduced} finding(s)): ${list(component.diff.introducedIds)}.`,
      );
    }
    parts.push(`Current verdict for ${project} ${version}: ${status.verdict.toUpperCase()}${status.reasons.length ? ` (${status.reasons.join('; ')})` : ''}.`);
    return parts.join('\n');
  } catch (error) {
    console.error('compareBuilds', error);
    return `ShipGate could not compare the builds: ${error.message}`;
  }
}

export async function getAuditLog(payload) {
  try {
    const project = projectFrom(payload);
    if (!project) return 'Which Jira project? Give its key, for example SG.';
    const query = String(payload.filter ?? '').trim().toLowerCase();
    const all = await getAudit(project);
    const integrity = verifyChain(all);
    const events = all.filter((event) =>
      !query || `${event.action} ${event.detail}`.toLowerCase().includes(query));
    if (!events.length) return `No audit events in ${project}${query ? ` matching "${query}"` : ''}.`;
    return [
      `Audit log for ${project}${query ? ` matching "${query}"` : ''} (newest first; "by" is an Atlassian account ID, CI or ShipGate).`,
      integrity.intact
        ? `Integrity: the hash chain is intact (${integrity.verified} entries verified).`
        : `Integrity WARNING: the hash chain is broken at the entry of ${integrity.brokenAt}; the log may have been changed.`,
      ...events.slice(0, 25).map((event) => `- ${event.at.slice(0, 16).replace('T', ' ')} UTC, ${event.action} by ${event.by}: ${event.detail}`),
    ].join('\n');
  } catch (error) {
    console.error('getAuditLog', error);
    return `ShipGate could not read the audit log: ${error.message}`;
  }
}
