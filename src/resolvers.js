// Backend functions behind the ShipGate page in Jira. The page calls them with
// invoke('name', payload) from @forge/bridge.

import Resolver from '@forge/resolver';
import { webTrigger } from '@forge/api';
import { getIngestToken, rotateIngestToken, listReleases, getPolicy, setPolicy, setTriage } from './store.js';
import { releaseStatus, triageFinding, trackFinding } from './release.js';
import { projectVersions, isProjectAdmin } from './jira.js';
import { CLEARING_STATUSES } from './lib/policy.js';

const resolver = new Resolver();

/** The project the page is open in; never trust a key sent by the browser. */
function projectOf(context) {
  const key = context?.extension?.project?.key;
  if (!key) throw new Error('Open ShipGate from a Jira project.');
  return key;
}

function siteOf(context) {
  return context?.siteUrl ?? '';
}

resolver.define('getOverview', async ({ context }) => {
  const project = projectOf(context);
  const [releases, versions] = await Promise.all([listReleases(project), projectVersions(project).catch(() => [])]);
  return { project, releases, versions };
});

resolver.define('getRelease', async ({ payload, context }) => {
  return releaseStatus(projectOf(context), payload.version);
});

/** Settings that let someone upload results or relax the gate are for project admins. */
async function requireAdmin(project) {
  if (!(await isProjectAdmin(project))) throw new Error('Only project administrators can change this.');
}

resolver.define('getSetup', async ({ context }) => {
  const project = projectOf(context);
  const admin = await isProjectAdmin(project);
  const url = await webTrigger.getUrl('shipgate-ingest');
  // The upload token is a secret: only project administrators see it.
  return { project, url, admin, token: admin ? await getIngestToken() : '' };
});

resolver.define('rotateToken', async ({ context }) => {
  await requireAdmin(projectOf(context));
  return { token: await rotateIngestToken() };
});

resolver.define('triage', async ({ payload, context }) => {
  const project = projectOf(context);
  const status = payload.status;
  if (status === 'clear') {
    await setTriage(project, payload.fingerprint, null);
    return { ok: true };
  }
  if (!CLEARING_STATUSES.includes(status)) throw new Error(`Unknown status ${status}.`);
  if (!String(payload.justification ?? '').trim()) throw new Error('Give a justification.');
  await triageFinding(project, payload.version, payload.fingerprint, status, payload.justification.trim(), context.accountId);
  return { ok: true };
});

resolver.define('createIssue', async ({ payload, context }) => {
  const project = projectOf(context);
  const issue = await trackFinding(project, payload.version, payload.fingerprint, context.accountId, siteOf(context));
  return { key: issue.key, existed: issue.existed };
});

resolver.define('getPolicy', async ({ context }) => getPolicy(projectOf(context)));

resolver.define('setPolicy', async ({ payload, context }) => {
  const project = projectOf(context);
  await requireAdmin(project);
  return setPolicy(project, payload.policy ?? {});
});

export const handler = resolver.getDefinitions();
