// Turns a SARIF 2.1.0 report (the standard output of security scanners) into
// ShipGate's small, uniform list of findings.
//
// Every finding gets:
//   fingerprint  stable id, so the same problem is recognised in the next build
//   ruleId       e.g. "CVE-2025-69720" or "QSP-S001"
//   category     "vulnerability" | "secret" | "hardening" | "code" | "other"
//   severity     "critical" | "high" | "medium" | "low" | "info"
//   kev          true when the scanner marks it as known to be exploited
//   title, message, location, helpUri
//
// Only plain JavaScript is used here, so the same code runs in Forge functions
// and in the unit tests (node --test).

import { createHash } from 'node:crypto';

// Limits that keep one stored release well under Forge storage's value size.
export const MAX_FINDINGS = 500;
const MAX_TEXT = 400;

const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

/** Rank a severity so they can be compared: info=0 ... critical=4. */
export function severityRank(severity) {
  const rank = SEVERITY_ORDER.indexOf(severity);
  return rank === -1 ? 0 : rank;
}

/**
 * Map a CVSS-style "security-severity" score (0-10, used by GitHub code
 * scanning and most scanners) to a severity name.
 */
export function severityFromScore(score) {
  const value = Number.parseFloat(score);
  if (!Number.isFinite(value)) return undefined;
  if (value >= 9) return 'critical';
  if (value >= 7) return 'high';
  if (value >= 4) return 'medium';
  if (value > 0) return 'low';
  return 'info';
}

/** Fallback when a scanner gives no score: SARIF "level" only. */
function severityFromLevel(level) {
  switch (level) {
    case 'error':
      return 'high';
    case 'warning':
      return 'medium';
    case 'note':
      return 'low';
    default:
      return 'info';
  }
}

function clip(text) {
  const value = String(text ?? '').replace(/\s+/g, ' ').trim();
  return value.length > MAX_TEXT ? `${value.slice(0, MAX_TEXT - 1)}…` : value;
}

/** Decide what kind of finding this is from its tags and rule id. */
function categoryOf(ruleId, tags) {
  const lower = tags.map((tag) => String(tag).toLowerCase());
  if (lower.includes('secret') || lower.includes('secrets')) return 'secret';
  if (lower.includes('hardening') || lower.includes('configuration')) return 'hardening';
  if (lower.includes('vulnerability') || /^(CVE|GHSA|OSV|PYSEC|RUSTSEC)-/i.test(ruleId)) {
    return 'vulnerability';
  }
  if (lower.includes('security') || lower.includes('code')) return 'code';
  return 'other';
}

function firstLocation(result) {
  const physical = result.locations?.[0]?.physicalLocation;
  if (!physical) return '';
  const uri = physical.artifactLocation?.uri ?? '';
  const line = physical.region?.startLine;
  return line ? `${uri}:${line}` : uri;
}

function fingerprintOf(result, ruleId, location, message) {
  // Scanners usually provide their own stable fingerprint; prefer it.
  const given = result.fingerprints ?? result.partialFingerprints;
  if (given && typeof given === 'object') {
    const first = Object.values(given).find((value) => typeof value === 'string' && value);
    if (first) return `${ruleId}:${first}`.slice(0, 200);
  }
  // Otherwise hash what identifies the problem (not the changing build data).
  const digest = createHash('sha256').update(`${ruleId}\n${location}\n${message}`).digest('hex');
  return `${ruleId}:${digest.slice(0, 32)}`.slice(0, 200);
}

/**
 * Parse a SARIF document (object or JSON string).
 * Returns { tool, findings, truncated } and throws on input that is not SARIF.
 */
export function parseSarif(input) {
  const doc = typeof input === 'string' ? JSON.parse(input) : input;
  if (!doc || !Array.isArray(doc.runs)) {
    throw new Error('Not a SARIF document: "runs" is missing.');
  }

  const findings = [];
  const seen = new Set();
  let tool = '';
  let total = 0;

  for (const run of doc.runs) {
    const driver = run.tool?.driver ?? {};
    tool ||= [driver.name, driver.version].filter(Boolean).join(' ');

    // Rules carry the description, tags and score; results point at them.
    const rules = new Map();
    for (const rule of driver.rules ?? []) rules.set(rule.id, rule);

    for (const result of run.results ?? []) {
      total += 1;
      const rule = rules.get(result.ruleId) ??
        (typeof result.ruleIndex === 'number' ? driver.rules?.[result.ruleIndex] : undefined) ?? {};
      const ruleId = String(result.ruleId ?? rule.id ?? 'unknown');
      const props = { ...(rule.properties ?? {}), ...(result.properties ?? {}) };
      const tags = Array.isArray(props.tags) ? props.tags : [];
      const message = clip(result.message?.text ?? rule.fullDescription?.text ?? '');
      const location = clip(firstLocation(result));
      const fingerprint = fingerprintOf(result, ruleId, location, message);

      // The same problem reported twice in one run is kept once.
      if (seen.has(fingerprint)) continue;
      seen.add(fingerprint);

      if (findings.length >= MAX_FINDINGS) continue;
      findings.push({
        fingerprint,
        ruleId,
        category: categoryOf(ruleId, tags),
        severity:
          severityFromScore(props['security-severity']) ?? severityFromLevel(result.level ?? rule.defaultConfiguration?.level),
        kev: Boolean(props.kev || props.knownExploited || tags.some((tag) => /^kev$/i.test(tag))),
        title: clip(rule.shortDescription?.text ?? rule.name ?? ruleId),
        message,
        location,
        helpUri: rule.helpUri ?? '',
      });
    }
  }

  // Most severe first, so the important ones survive any truncation.
  findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  return { tool, findings, total, truncated: seen.size > findings.length };
}
