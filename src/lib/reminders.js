// Which accepted risks need a reminder: about to expire, or just expired.
// Pure, so it is tested without Forge.

export const REMIND_DAYS = 7;
const DAY = 86400000;

/**
 * @returns {{ fingerprint: string, rule: string, kind: 'expiring' | 'expired', decision: object, daysLeft: number }[]}
 */
export function dueReminders(triage, now = new Date(), remindDays = REMIND_DAYS) {
  const due = [];
  for (const [fingerprint, decision] of Object.entries(triage ?? {})) {
    if (decision?.status !== 'accepted_risk' || !decision.expiresAt) continue;
    const left = (new Date(decision.expiresAt).getTime() - now.getTime()) / DAY;
    const base = { fingerprint, rule: fingerprint.split(':')[0], decision, daysLeft: Math.max(0, Math.ceil(left)) };
    if (left <= 0) {
      if (!decision.expiredNotedAt) due.push({ ...base, kind: 'expired' });
    } else if (left <= remindDays && !decision.remindedAt) {
      due.push({ ...base, kind: 'expiring' });
    }
  }
  return due;
}

/** Accepted risks expiring within `days`, or already expired (for the dashboard). */
export function expiringSoon(triage, now = new Date(), days = 30) {
  return Object.entries(triage ?? {})
    .filter(([, decision]) => decision?.status === 'accepted_risk' && decision.expiresAt)
    .map(([fingerprint, decision]) => ({
      rule: fingerprint.split(':')[0],
      expiresAt: decision.expiresAt,
      daysLeft: Math.ceil((new Date(decision.expiresAt).getTime() - now.getTime()) / DAY),
    }))
    .filter((entry) => entry.daysLeft <= days)
    .sort((a, b) => a.daysLeft - b.daysLeft);
}
