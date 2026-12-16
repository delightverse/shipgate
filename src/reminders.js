// Daily: remind teams before an accepted risk expires, and say when it has.
// Runs as the app (scheduled trigger); comments on the finding's fix issue
// when there is one, and always writes to the project's audit log.

import { audit, getTriage, listProjects, setTriage } from './store.js';
import { commentAsApp } from './jira.js';
import { dueReminders } from './lib/reminders.js';

function message(item) {
  const where = item.decision.version ? ` in ${item.decision.version}` : '';
  const date = item.decision.expiresAt.slice(0, 10);
  return item.kind === 'expired'
    ? `ShipGate: the accepted risk on ${item.rule}${where} expired on ${date}. The finding blocks releases again until someone fixes it or decides again.`
    : `ShipGate: the accepted risk on ${item.rule}${where} expires on ${date} (in ${item.daysLeft} day${item.daysLeft === 1 ? '' : 's'}). Fix it, or decide again before then; otherwise the release is blocked.`;
}

export async function checkProject(project, now = new Date()) {
  const due = dueReminders(await getTriage(project), now);
  const told = new Set();
  for (const item of due) {
    const once = `${item.decision.issueKey ?? ''} ${item.rule} ${item.kind}`;
    if (!told.has(once)) {
      told.add(once);
      if (item.decision.issueKey) {
        await commentAsApp(item.decision.issueKey, message(item)).catch((error) => console.warn('reminder comment failed', error));
      }
      await audit(project, 'ShipGate', item.kind === 'expired' ? 'risk expired' : 'risk expiring', message(item).replace(/^ShipGate: /, ''));
    }
    await setTriage(project, item.fingerprint, item.kind === 'expired' ? { expiredNotedAt: now.toISOString() } : { remindedAt: now.toISOString() });
  }
  return due.length;
}

export async function handler() {
  let total = 0;
  for (const project of await listProjects()) {
    try {
      total += await checkProject(project);
    } catch (error) {
      console.error(`ShipGate daily check failed for ${project}`, error);
    }
  }
  console.log(`ShipGate daily check: ${total} reminder(s)`);
}
