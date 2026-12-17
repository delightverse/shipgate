// Everything ShipGate keeps, in Forge key-value storage (KVS). Storage is only
// reachable from backend functions, never from the browser.
//
// Keys (P = Jira project key, V = release name, C = component):
//   rel:P:V        latest build of release V (single-component releases)
//   relc:P:V:C     latest build of component C of release V (for example one image per architecture)
//                  { build, commit, receivedAt, tool, findings, previousFingerprints, previousBuild, history }
//   rels:P         index of P's releases: [{ version, components, receivedAt }]
//   triage:P       the team's decisions: { [fingerprint]: { status, justification, by, at, expiresAt, issueKey, fixedIn } }
//   policy:P       the project's gate policy (defaults in lib/policy.js)
//   audit:P        the last 300 events: uploads, decisions, issues, policy and token changes
//   secret token:P the token CI must send to upload results for project P

import { kvs } from '@forge/kvs';
import { randomBytes } from 'node:crypto';
import { DEFAULT_POLICY } from './lib/policy.js';
import { chainEntry } from './lib/evidence.js';

const HISTORY = 20;
const AUDIT_EVENTS = 300;
export const DEFAULT_COMPONENT = 'default';

/** KVS keys allow a limited character set; release names can contain anything. */
function part(value) {
  return String(value).trim().replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 100);
}

export const keys = {
  release: (project, version, component = DEFAULT_COMPONENT) =>
    component === DEFAULT_COMPONENT
      ? `rel:${part(project)}:${part(version)}`
      : `relc:${part(project)}:${part(version)}:${part(component)}`,
  releases: (project) => `rels:${part(project)}`,
  triage: (project) => `triage:${part(project)}`,
  policy: (project) => `policy:${part(project)}`,
  audit: (project) => `audit:${part(project)}`,
  token: (project) => `token:${part(project)}`,
  projects: () => 'projects',
  signoff: (project, version) => `signoff:${part(project)}:${part(version)}`,
};

// ------------------------------------------------------------------ projects

/** Projects that use ShipGate, for the daily check and the dashboard gadget. */
export async function listProjects() {
  return (await kvs.get(keys.projects())) ?? [];
}

export async function rememberProject(project) {
  const projects = await listProjects();
  if (!projects.includes(project)) await kvs.set(keys.projects(), [...projects, project].sort());
}

// ------------------------------------------------------------------ tokens

/** The project's upload token; created the first time an administrator asks for it. */
export async function getProjectToken(project) {
  let token = await kvs.getSecret(keys.token(project));
  if (!token) {
    token = randomBytes(24).toString('hex');
    await kvs.setSecret(keys.token(project), token);
  }
  return token;
}

export async function rotateProjectToken(project) {
  const token = randomBytes(24).toString('hex');
  await kvs.setSecret(keys.token(project), token);
  await kvs.deleteSecret('ingest-token').catch(() => {}); // retire the old site-wide token
  return token;
}

/** Tokens that may upload for a project: its own, and the site-wide one from version 0.1. */
export async function acceptedTokens(project) {
  const [own, legacy] = await Promise.all([kvs.getSecret(keys.token(project)), kvs.getSecret('ingest-token')]);
  return [own, legacy].filter(Boolean);
}

// ------------------------------------------------------------------ releases

export async function listReleases(project) {
  return (await kvs.get(keys.releases(project))) ?? [];
}

/** The components uploaded for a release (older index entries have none listed). */
export async function releaseComponents(project, version) {
  const entry = (await listReleases(project)).find((item) => item.version === version);
  return entry?.components?.length ? entry.components : [DEFAULT_COMPONENT];
}

export async function getComponentBuild(project, version, component = DEFAULT_COMPONENT) {
  return (await kvs.get(keys.release(project, version, component))) ?? null;
}

/**
 * Store a new build of one component of a release, keeping what the previous
 * build found so the difference can be shown, and a short history.
 */
export async function saveBuild(project, version, component, build) {
  const previous = await getComponentBuild(project, version, component);
  const history = previous
    ? [
        { build: previous.build, commit: previous.commit, receivedAt: previous.receivedAt, findings: previous.findings.length },
        ...(previous.history ?? []),
      ].slice(0, HISTORY)
    : [];
  const record = {
    ...build,
    version,
    component,
    previousFingerprints: previous ? previous.findings.map((finding) => finding.fingerprint) : null,
    previousBuild: previous?.build ?? null,
    history,
  };
  await kvs.set(keys.release(project, version, component), record);
  await rememberProject(project);

  const index = await listReleases(project);
  const existing = index.find((entry) => entry.version === version);
  const components = [...new Set([...(existing?.components ?? (existing ? [DEFAULT_COMPONENT] : [])), component])];
  const updated = [{ version, components, receivedAt: build.receivedAt }, ...index.filter((entry) => entry.version !== version)];
  await kvs.set(keys.releases(project), updated.slice(0, 50));
  return record;
}

/**
 * Remove one component's results from a release (an architecture that is no
 * longer built, or an upload made before the release was split). Returns false
 * when the release has no such component.
 */
export async function removeComponent(project, version, component) {
  const index = await listReleases(project);
  const entry = index.find((item) => item.version === version);
  const components = entry ? (entry.components?.length ? entry.components : [DEFAULT_COMPONENT]) : [];
  if (!components.includes(component)) return false;
  await kvs.delete(keys.release(project, version, component));
  const left = components.filter((name) => name !== component);
  const updated = left.length
    ? index.map((item) => (item.version === version ? { ...item, components: left } : item))
    : index.filter((item) => item.version !== version);
  await kvs.set(keys.releases(project), updated);
  return true;
}

// ------------------------------------------------------------------ triage

export async function getTriage(project) {
  return (await kvs.get(keys.triage(project))) ?? {};
}

export async function setTriage(project, fingerprint, decision) {
  const triage = await getTriage(project);
  if (decision) {
    triage[fingerprint] = { ...(triage[fingerprint] ?? {}), ...decision };
  } else {
    delete triage[fingerprint];
  }
  await kvs.set(keys.triage(project), triage);
  return triage[fingerprint] ?? null;
}

// ------------------------------------------------------------------ policy

export async function getPolicy(project) {
  return { ...DEFAULT_POLICY, ...((await kvs.get(keys.policy(project))) ?? {}) };
}

export async function setPolicy(project, policy) {
  const merged = { ...DEFAULT_POLICY };
  for (const key of Object.keys(DEFAULT_POLICY)) {
    if (policy[key] !== undefined) merged[key] = policy[key];
  }
  merged.maxRiskDays = Math.min(365, Math.max(1, Number.parseInt(merged.maxRiskDays, 10) || DEFAULT_POLICY.maxRiskDays));
  await kvs.set(keys.policy(project), merged);
  return merged;
}

// ------------------------------------------------------------------ audit log

/** Record who did what. by is an Atlassian account ID, or "CI" / "ShipGate". */
/**
 * Append to the project's audit log. Each entry carries the SHA-256 of the one
 * before it, so a changed or removed entry breaks the chain (verifyChain).
 */
export async function audit(project, by, action, detail) {
  const events = (await kvs.get(keys.audit(project))) ?? [];
  const previous = events.find((event) => event.hash)?.hash ?? null;
  events.unshift(chainEntry(previous, { at: new Date().toISOString(), by: by ?? 'unknown', action, detail: String(detail).slice(0, 500) }));
  await kvs.set(keys.audit(project), events.slice(0, AUDIT_EVENTS));
  return events[0];
}

// ------------------------------------------------------------------ sign-offs

/** Sign-offs of a release, newest first. */
export async function getSignoffs(project, version) {
  return (await kvs.get(keys.signoff(project, version))) ?? [];
}

export async function addSignoff(project, version, signoff) {
  const list = await getSignoffs(project, version);
  await kvs.set(keys.signoff(project, version), [signoff, ...list].slice(0, 20));
}

export async function getAudit(project) {
  return (await kvs.get(keys.audit(project))) ?? [];
}
