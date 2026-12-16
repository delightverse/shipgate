// Backend for the Jira dashboard gadget: every release ShipGate knows, across
// the projects the signed-in user can see.

import Resolver from '@forge/resolver';
import { getTriage, listProjects, listReleases } from './store.js';
import { canBrowse } from './jira.js';
import { releaseStatus } from './release.js';
import { expiringSoon } from './lib/reminders.js';

const RELEASES_PER_PROJECT = 3;
const resolver = new Resolver();

resolver.define('getDashboard', async () => {
  const projects = [];
  for (const project of await listProjects()) {
    if (!(await canBrowse(project))) continue; // never show a project the user cannot see
    const [index, triage] = await Promise.all([listReleases(project), getTriage(project)]);
    const releases = [];
    for (const entry of index.slice(0, RELEASES_PER_PROJECT)) {
      const status = await releaseStatus(project, entry.version);
      if (!status) continue;
      releases.push({
        version: entry.version,
        verdict: status.verdict,
        reasons: status.reasons,
        blocking: status.blocking.length,
        components: status.components.map((component) => component.name),
        receivedAt: status.receivedAt,
      });
    }
    projects.push({ project, releases, expiring: expiringSoon(triage) });
  }
  return { projects };
});

export const handler = resolver.getDefinitions();
