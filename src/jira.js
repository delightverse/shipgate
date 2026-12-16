// Calls to Jira's REST API. They run as the signed-in user (asUser), so Jira
// itself checks that the user may see or create what is asked for.

import api, { route } from '@forge/api';

async function jiraJson(response, what) {
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`${what} failed (${response.status}): ${detail.slice(0, 300)}`);
  }
  return response.json();
}

/** Release names (Jira "versions") defined in a project. */
export async function projectVersions(projectKey) {
  const response = await api.asUser().requestJira(route`/rest/api/3/project/${projectKey}/versions`);
  const versions = await jiraJson(response, 'Reading versions');
  return versions.map((version) => ({
    id: version.id,
    name: version.name,
    released: Boolean(version.released),
    releaseDate: version.releaseDate ?? null,
  }));
}

/** Priority names that mean "this must be done before release", in the order sites use them. */
export const BLOCKING_PRIORITIES = ['Highest', 'Blocker', 'Critical'];

/** The blocking priorities this site actually has (JQL rejects unknown names). */
async function sitePriorities() {
  const response = await api.asUser().requestJira(route`/rest/api/3/priority/search?maxResults=100`);
  if (!response.ok) return ['Highest'];
  const body = await response.json();
  const names = new Set((body.values ?? []).map((priority) => priority.name));
  const present = BLOCKING_PRIORITIES.filter((name) => names.has(name));
  return present.length ? present : ['Highest'];
}

/**
 * Unresolved top-priority issues (Highest, Blocker or Critical) whose fix
 * version is this release. Returns [] when the release does not exist in Jira
 * (CI may upload builds for releases nobody has created yet).
 */
export async function openBlockers(projectKey, version) {
  const priorities = (await sitePriorities()).map((name) => `"${name}"`).join(', ');
  const jql = `project = "${projectKey}" AND fixVersion = "${version.replace(/"/g, '\\"')}" AND priority in (${priorities}) AND statusCategory != Done ORDER BY created DESC`;
  const response = await api
    .asUser()
    .requestJira(route`/rest/api/3/search/jql?jql=${jql}&fields=summary,priority,status&maxResults=50`);
  if (response.status === 400) return []; // the release does not exist in Jira
  const body = await jiraJson(response, 'Searching issues');
  return (body.issues ?? []).map((issue) => ({
    key: issue.key,
    summary: issue.fields?.summary ?? '',
    status: issue.fields?.status?.name ?? '',
    priority: issue.fields?.priority?.name ?? '',
  }));
}

/** An issue's fix versions and labels, for the issue panel. */
export async function issueBasics(issueKey) {
  const response = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}?fields=fixVersions,labels,project`);
  const issue = await jiraJson(response, 'Reading the issue');
  return {
    key: issue.key,
    projectKey: issue.fields?.project?.key ?? issueKey.split('-')[0],
    fixVersions: (issue.fields?.fixVersions ?? []).map((version) => version.name),
    labels: issue.fields?.labels ?? [],
  };
}

/** Pick the issue type a fix should use: Bug, then Task, then anything standard. */
async function fixIssueType(projectKey) {
  const response = await api
    .asUser()
    .requestJira(route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes?maxResults=50`);
  const body = await jiraJson(response, 'Reading issue types');
  const types = (body.issueTypes ?? body.values ?? []).filter((type) => !type.subtask);
  return types.find((type) => type.name === 'Bug') ?? types.find((type) => type.name === 'Task') ?? types[0];
}

function paragraph(text) {
  return { type: 'paragraph', content: text ? [{ type: 'text', text }] : [] };
}

/** Create the Jira issue that tracks fixing one finding. Returns its key. */
export async function createFixIssue(projectKey, version, finding, siteUrl) {
  const type = await fixIssueType(projectKey);
  if (!type) throw new Error(`No issue type available in ${projectKey}.`);

  const fields = {
    project: { key: projectKey },
    issuetype: { id: type.id },
    summary: `[ShipGate] ${finding.ruleId}: ${finding.title}`.slice(0, 250),
    labels: ['shipgate', `shipgate-${finding.category}`],
    description: {
      type: 'doc',
      version: 1,
      content: [
        paragraph(`Found by ShipGate in release ${version} (${finding.severity} ${finding.category}).`),
        paragraph(finding.message),
        paragraph(finding.location ? `Location: ${finding.location}` : ''),
        paragraph(finding.helpUri ? `Reference: ${finding.helpUri}` : ''),
        paragraph(`ShipGate fingerprint: ${finding.fingerprint}`),
      ],
    },
  };

  // Attach the issue to the release when the release exists in Jira.
  const versions = await projectVersions(projectKey).catch(() => []);
  if (versions.some((entry) => entry.name === version)) fields.fixVersions = [{ name: version }];

  const response = await api.asUser().requestJira(route`/rest/api/3/issue`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ fields }),
  });
  const created = await jiraJson(response, 'Creating the issue');
  return { key: created.key, url: siteUrl ? `${siteUrl}/browse/${created.key}` : '' };
}

/** Whether the signed-in user administers the project (Jira checks this itself). */
export async function isProjectAdmin(projectKey) {
  const response = await api
    .asUser()
    .requestJira(route`/rest/api/3/mypermissions?projectKey=${projectKey}&permissions=ADMINISTER_PROJECTS`);
  if (!response.ok) return false;
  const body = await response.json();
  return Boolean(body.permissions?.ADMINISTER_PROJECTS?.havePermission);
}
