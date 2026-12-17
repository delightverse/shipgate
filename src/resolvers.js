// Backend functions behind the ShipGate page in Jira. The page calls them with
// invoke('name', payload) from @forge/bridge.

import Resolver from '@forge/resolver';
import { webTrigger } from '@forge/api';
import { audit, getAudit, getPolicy, getProjectToken, listReleases, rememberProject, removeComponent, rotateProjectToken, setPolicy } from './store.js';
import { clearTriage, releaseEvidenceRecord, releaseStatus, releaseVex, signOffRelease, signoffState, trackFinding, triageFinding } from './release.js';
import { isProjectAdmin, projectVersions } from './jira.js';
import { CLEARING_STATUSES } from './lib/policy.js';
import { verifyChain } from './lib/evidence.js';

const resolver = new Resolver();

/** The project the page is open in; never trust a key sent by the browser. */
function projectOf(context) {
  const key = context?.extension?.project?.key;
  if (!key) throw new Error('Open ShipGate from a Jira project.');
  return key;
}

/** Settings that let someone upload results or relax the gate are for project admins. */
async function requireAdmin(project) {
  if (!(await isProjectAdmin(project))) throw new Error('Only project administrators can change this.');
}

resolver.define('getOverview', async ({ context }) => {
  const project = projectOf(context);
  const [releases, versions, admin] = await Promise.all([
    listReleases(project),
    projectVersions(project).catch(() => []),
    isProjectAdmin(project),
  ]);
  if (releases.length) await rememberProject(project); // projects set up before ShipGate 0.5
  return { project, releases, versions, admin };
});

resolver.define('getRelease', async ({ payload, context }) => {
  const project = projectOf(context);
  const status = await releaseStatus(project, payload.version);
  if (!status) return null;
  return { ...status, signoff: await signoffState(project, payload.version, status) };
});

resolver.define('signOff', async ({ payload, context }) => {
  const project = projectOf(context);
  await requireAdmin(project);
  const signoff = await signOffRelease(project, payload.version, context.accountId, payload.note);
  return { digest: signoff.digest, at: signoff.at };
});

resolver.define('getEvidence', async ({ payload, context }) => releaseEvidenceRecord(projectOf(context), payload.version));

resolver.define('getSetup', async ({ context }) => {
  const project = projectOf(context);
  const admin = await isProjectAdmin(project);
  const url = await webTrigger.getUrl('shipgate-ingest');
  // The upload token is a secret: only project administrators see it.
  return { project, url, admin, token: admin ? await getProjectToken(project) : '' };
});

resolver.define('removeComponent', async ({ payload, context }) => {
  const project = projectOf(context);
  await requireAdmin(project);
  const { version, component } = payload;
  if (!(await removeComponent(project, version, component))) throw new Error(`${version} has no component ${component}.`);
  await audit(project, context.accountId, 'component removed', `${component} results removed from ${version}`);
  return { ok: true };
});

resolver.define('rotateToken', async ({ context }) => {
  const project = projectOf(context);
  await requireAdmin(project);
  const token = await rotateProjectToken(project);
  await audit(project, context.accountId, 'token replaced', 'The previous upload token no longer works.');
  return { token };
});

resolver.define('triage', async ({ payload, context }) => {
  const project = projectOf(context);
  if (payload.status === 'clear') {
    await clearTriage(project, payload.fingerprint, context.accountId);
    return { ok: true };
  }
  if (!CLEARING_STATUSES.includes(payload.status)) throw new Error(`Unknown decision ${payload.status}.`);
  const justification = String(payload.justification ?? '').trim();
  if (justification.length < 10) throw new Error('Give a justification of at least 10 characters.');
  const result = await triageFinding(project, payload.version, payload.fingerprint, payload.status, justification, context.accountId, payload.expiresInDays, {
    isAdmin: await isProjectAdmin(project),
  });
  return { ok: true, expiresAt: result.expiresAt };
});

resolver.define('createIssue', async ({ payload, context }) => {
  const project = projectOf(context);
  const issue = await trackFinding(project, payload.version, payload.fingerprint, context.accountId, context.siteUrl ?? '');
  return { key: issue.key, existed: issue.existed };
});

resolver.define('getPolicy', async ({ context }) => getPolicy(projectOf(context)));

resolver.define('setPolicy', async ({ payload, context }) => {
  const project = projectOf(context);
  await requireAdmin(project);
  const before = await getPolicy(project);
  const after = await setPolicy(project, payload.policy ?? {});
  const changes = Object.keys(after).filter((key) => before[key] !== after[key]).map((key) => `${key}: ${before[key]} → ${after[key]}`);
  if (changes.length) await audit(project, context.accountId, 'policy changed', changes.join('; '));
  return after;
});

resolver.define('getAudit', async ({ context }) => {
  const events = await getAudit(projectOf(context));
  return { events, integrity: verifyChain(events) };
});

resolver.define('getVex', async ({ payload, context }) => releaseVex(projectOf(context), payload.version));

export const handler = resolver.getDefinitions();
