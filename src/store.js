// Everything ShipGate keeps, in Forge key-value storage (KVS). Storage is only
// reachable from backend functions, never from the browser.
//
// Keys (P = Jira project key, V = release name):
//   rel:P:V    latest build of release V: { build, commit, receivedAt, tool, findings, diff, history }
//   rels:P     index of P's releases: [{ version, build, receivedAt }]
//   triage:P   the team's decisions: { [fingerprint]: { status, justification, by, at, issueKey } }
//   policy:P   the project's gate policy (defaults in lib/policy.js)
//   secret ingest-token  shared token CI must send with every upload

import { kvs } from '@forge/kvs';
import { randomBytes } from 'node:crypto';
import { DEFAULT_POLICY } from './lib/policy.js';

const HISTORY = 20;

/** KVS keys allow a limited character set; release names can contain anything. */
function part(value) {
  return String(value).trim().replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 100);
}

export const keys = {
  release: (project, version) => `rel:${part(project)}:${part(version)}`,
  releases: (project) => `rels:${part(project)}`,
  triage: (project) => `triage:${part(project)}`,
  policy: (project) => `policy:${part(project)}`,
};

/** The token CI uses; created the first time anyone asks for it. */
export async function getIngestToken() {
  let token = await kvs.getSecret('ingest-token');
  if (!token) {
    token = randomBytes(24).toString('hex');
    await kvs.setSecret('ingest-token', token);
  }
  return token;
}

export async function rotateIngestToken() {
  const token = randomBytes(24).toString('hex');
  await kvs.setSecret('ingest-token', token);
  return token;
}

export async function getRelease(project, version) {
  return (await kvs.get(keys.release(project, version))) ?? null;
}

export async function listReleases(project) {
  return (await kvs.get(keys.releases(project))) ?? [];
}

/**
 * Store a new build of a release, keeping what the previous build found so the
 * difference can be shown, and a short history of earlier builds.
 */
export async function saveBuild(project, version, build) {
  const previous = await getRelease(project, version);
  const history = previous
    ? [
        {
          build: previous.build,
          commit: previous.commit,
          receivedAt: previous.receivedAt,
          findings: previous.findings.length,
        },
        ...(previous.history ?? []),
      ].slice(0, HISTORY)
    : [];
  const record = {
    ...build,
    version,
    previousFingerprints: previous ? previous.findings.map((finding) => finding.fingerprint) : null,
    previousBuild: previous?.build ?? null,
    history,
  };
  await kvs.set(keys.release(project, version), record);

  const index = (await listReleases(project)).filter((entry) => entry.version !== version);
  index.unshift({ version, build: build.build, receivedAt: build.receivedAt });
  await kvs.set(keys.releases(project), index.slice(0, 50));
  return record;
}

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

export async function getPolicy(project) {
  return { ...DEFAULT_POLICY, ...((await kvs.get(keys.policy(project))) ?? {}) };
}

export async function setPolicy(project, policy) {
  const merged = { ...DEFAULT_POLICY, ...policy };
  await kvs.set(keys.policy(project), merged);
  return merged;
}
