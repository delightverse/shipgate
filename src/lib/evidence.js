// Hashing for the tamper-evident audit log and signed-off release evidence.
// Pure (node:crypto only), so it is tested without Forge.

import { createHash } from 'node:crypto';

/** JSON with object keys sorted, so the same data always hashes the same. */
export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

export function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

// ------------------------------------------------------------------ audit chain

/** An audit entry linked to the one before it (newest first in storage). */
export function chainEntry(previousHash, { at, by, action, detail }) {
  const prev = previousHash ?? null;
  return { at, by, action, detail, prev, hash: sha256(canonical({ at, by, action, detail, prev })) };
}

/**
 * Check the chain, newest first as stored. Entries written before ShipGate 0.6
 * have no hash and are counted, not checked. The oldest kept entry's link to
 * entries dropped by the size limit cannot be checked either.
 * @returns {{ intact: boolean, verified: number, unchained: number, head: string|null, brokenAt: string|null }}
 */
export function verifyChain(events) {
  const chained = (events ?? []).filter((event) => event.hash);
  const unchained = (events ?? []).length - chained.length;
  for (let index = 0; index < chained.length; index += 1) {
    const event = chained[index];
    const { at, by, action, detail, prev } = event;
    const older = chained[index + 1];
    const selfOk = event.hash === sha256(canonical({ at, by, action, detail, prev }));
    const linkOk = older ? prev === older.hash : true;
    if (!selfOk || !linkOk) return { intact: false, verified: index, unchained, head: chained[0]?.hash ?? null, brokenAt: event.at };
  }
  return { intact: true, verified: chained.length, unchained, head: chained[0]?.hash ?? null, brokenAt: null };
}

// ------------------------------------------------------------------ release evidence

/**
 * What a sign-off vouches for: the verdict, every component's build and
 * findings, and each decision that cleared a finding. Who signed and when are
 * kept beside it, so the evidence of an unchanged release hashes the same.
 */
export function releaseEvidence(status) {
  const decisions = {};
  for (const finding of status.cleared) {
    const decision = finding.triage;
    decisions[finding.fingerprint] = {
      rule: finding.ruleId,
      severity: finding.severity,
      status: decision.status,
      justification: decision.justification ?? null,
      by: decision.by ?? null,
      expiresAt: decision.expiresAt ?? null,
    };
  }
  return {
    project: status.projectKey,
    version: status.version,
    verdict: status.verdict,
    components: status.components.map((component) => ({
      name: component.name,
      build: component.build,
      commit: component.commit ?? null,
      tool: component.tool ?? null,
      findingsDigest: sha256(
        canonical(status.findings.filter((finding) => finding.component === component.name).map((finding) => finding.fingerprint).sort()),
      ),
      findings: component.total,
    })),
    counts: status.counts,
    decisions,
    policy: status.policy,
  };
}

export function evidenceDigest(evidence) {
  return sha256(canonical(evidence));
}
