// Unit tests for the SARIF importer and the release gate, using real reports
// from qnx-sensor-gateway's CI (qnx-security-pipeline output).
// Run with: npm test

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseSarif, severityFromScore } from '../src/lib/sarif.js';
import { evaluate, evaluateComponents, compareBuilds, needsAdmin, DEFAULT_POLICY } from '../src/lib/policy.js';
import { chainEntry, evidenceDigest, releaseEvidence, verifyChain } from '../src/lib/evidence.js';
import { openVex } from '../src/lib/vex.js';
import { dueReminders, expiringSoon } from '../src/lib/reminders.js';

const load = (name) => parseSarif(readFileSync(new URL(`./fixtures/${name}.sarif`, import.meta.url), 'utf8'));
const v1 = load('gateway-v1');
const v2 = load('gateway-v2');
const demo = load('gateway-demo');

test('scores map to severities', () => {
  assert.equal(severityFromScore('9.8'), 'critical');
  assert.equal(severityFromScore('7.0'), 'high');
  assert.equal(severityFromScore('4.3'), 'medium');
  assert.equal(severityFromScore('3.0'), 'low');
  assert.equal(severityFromScore('nope'), undefined);
});

test('a real SARIF report is imported with categories and stable fingerprints', () => {
  assert.equal(v1.tool, 'qnx-security-pipeline 0.1.0');
  assert.equal(v1.findings.length, 84);
  const secrets = v1.findings.filter((finding) => finding.category === 'secret');
  assert.equal(secrets.length, 2);
  assert.ok(secrets.every((finding) => finding.severity === 'critical'));
  assert.ok(v1.findings.some((finding) => finding.ruleId === 'QSP-H001' && finding.category === 'hardening'));
  // The same problem keeps its fingerprint from one build to the next.
  const cve = (report) => report.findings.find((finding) => finding.ruleId === 'CVE-2025-69720').fingerprint;
  assert.equal(cve(v1), cve(v2));
  // Most severe first.
  assert.equal(v1.findings[0].severity, 'critical');
});

test('the first image is blocked for secrets, hardening and critical vulnerabilities', () => {
  const gate = evaluate(v1.findings);
  assert.equal(gate.verdict, 'blocked');
  assert.deepEqual(gate.reasons.sort(), ['2 × critical vulnerability', '2 × high hardening', '2 × secret in the build'].sort());
});

test('triage clears findings, and an open top-priority issue blocks', () => {
  const blocking = evaluate(v2.findings).blocking;
  assert.deepEqual(blocking.map((finding) => finding.ruleId).sort(), ['CVE-2008-3844', 'CVE-2025-69720']);

  const triage = Object.fromEntries(blocking.map((finding) => [finding.fingerprint, { status: 'accepted_risk', justification: 'test' }]));
  assert.equal(evaluate(v2.findings, triage).verdict, 'ready');
  assert.equal(evaluate(v2.findings, triage).cleared.length, 2);

  const tracked = { [blocking[0].fingerprint]: { status: 'tracked', issueKey: 'CE-1' } };
  assert.equal(evaluate(v2.findings, tracked).blocking.length, 2, 'tracking a fix does not clear a finding');

  const open = [{ key: 'CE-7', summary: 'Crash on start', status: 'In Progress' }];
  assert.equal(evaluate(v2.findings, triage, open).verdict, 'blocked');
  assert.equal(evaluate(v2.findings, triage, open, { ...DEFAULT_POLICY, blockOnOpenIssues: false }).verdict, 'ready');
});

test('the policy decides which severities block', () => {
  const relaxed = { ...DEFAULT_POLICY, vulnerabilitySeverity: 'never' };
  assert.equal(evaluate(v2.findings, {}, [], relaxed).verdict, 'ready');
  const strict = { ...DEFAULT_POLICY, hardeningSeverity: 'medium' };
  assert.ok(evaluate(demo.findings, {}, [], strict).reasons.includes('1 × medium hardening'));
});

test('builds are compared by fingerprint', () => {
  const diff = compareBuilds(v1.findings.map((finding) => finding.fingerprint), v2.findings);
  const fixed = new Set(diff.fixed);
  const ids = (report, prints) => report.findings.filter((finding) => prints.has(finding.fingerprint)).map((finding) => finding.ruleId);
  assert.ok(ids(v1, fixed).includes('QSP-S001'), 'the baked-in keys are gone');
  assert.ok(ids(v1, fixed).includes('QSP-H001'), 'qconn is gone');
});

test('input that is not SARIF is refused', () => {
  assert.throws(() => parseSarif('{"hello": 1}'), /Not a SARIF document/);
  assert.throws(() => parseSarif('not json'));
});

test('an accepted risk clears a finding only until it expires', () => {
  const [finding] = evaluate(v2.findings).blocking;
  const now = new Date('2026-12-17T00:00:00Z');
  const decision = (expiresAt) => ({ [finding.fingerprint]: { status: 'accepted_risk', justification: 'test', expiresAt } });
  assert.equal(evaluate(v2.findings, decision('2027-01-01T00:00:00Z'), [], DEFAULT_POLICY, now).cleared.length, 1);
  const expired = evaluate(v2.findings, decision('2026-12-01T00:00:00Z'), [], DEFAULT_POLICY, now);
  assert.equal(expired.cleared.length, 0);
  assert.ok(expired.reasons.includes('1 accepted risk expired'));
  assert.equal(expired.blocking.find((entry) => entry.fingerprint === finding.fingerprint).triage.expired, true);
});

test('a release built as several components passes only when every component passes', () => {
  const triage = Object.fromEntries(evaluate(v2.findings).blocking.map((finding) => [finding.fingerprint, { status: 'not_affected', justification: 'test' }]));
  const release = evaluateComponents([{ name: 'x86_64', findings: v2.findings }, { name: 'aarch64le', findings: demo.findings }], triage);
  assert.equal(release.verdict, 'blocked');
  assert.deepEqual(release.components.map((component) => component.verdict), ['ready', 'blocked']);
  assert.ok(release.reasons.every((reason) => reason.startsWith('aarch64le: ')));
  assert.ok(release.blocking.every((finding) => finding.component === 'aarch64le'));
  const single = evaluateComponents([{ name: 'default', findings: v1.findings }]);
  assert.ok(!single.reasons.some((reason) => reason.startsWith('default:')), 'no component prefix for one component');
});

test('OpenVEX export reflects the team decisions', () => {
  const findings = v2.findings.map((finding) => ({
    ...finding,
    triage:
      finding.ruleId === 'CVE-2008-3844' ? { status: 'not_affected', justification: 'Trojaned 2008 Red Hat packages only.', at: '2026-12-16T00:00:00Z' }
      : finding.ruleId === 'CVE-2025-69720' ? { status: 'tracked', issueKey: 'SG-2' }
      : null,
  }));
  const vex = openVex('SG', '1.0.0', findings, new Date('2026-12-17T00:00:00Z'));
  assert.equal(vex['@context'], 'https://openvex.dev/ns/v0.2.0');
  const byId = Object.fromEntries(vex.statements.map((statement) => [statement.vulnerability.name, statement]));
  assert.equal(byId['CVE-2008-3844'].status, 'not_affected');
  assert.match(byId['CVE-2008-3844'].impact_statement, /Trojaned/);
  assert.equal(byId['CVE-2025-69720'].status, 'affected');
  assert.match(byId['CVE-2025-69720'].action_statement, /SG-2/);
  assert.ok(vex.statements.every((statement) => /^(CVE|GHSA)-/.test(statement.vulnerability.name)), 'only vulnerabilities');
  assert.equal(byId['CVE-2007-2768'].status, 'under_investigation');
  assert.equal(byId['CVE-2007-2768'].products[0]['@id'], 'pkg:generic/sg@1.0.0');
});

test('reminders: once a week before an accepted risk expires, and once when it has', () => {
  const now = new Date('2027-01-10T00:00:00Z');
  const triage = {
    'CVE-1:a': { status: 'accepted_risk', expiresAt: '2027-01-15T00:00:00Z' },
    'CVE-2:b': { status: 'accepted_risk', expiresAt: '2027-03-01T00:00:00Z' },
    'CVE-3:c': { status: 'accepted_risk', expiresAt: '2027-01-01T00:00:00Z' },
    'CVE-4:d': { status: 'accepted_risk', expiresAt: '2027-01-12T00:00:00Z', remindedAt: '2027-01-05T00:00:00Z' },
    'CVE-5:e': { status: 'not_affected' },
  };
  const due = dueReminders(triage, now);
  assert.deepEqual(due.map((item) => `${item.rule} ${item.kind} ${item.daysLeft}`).sort(), ['CVE-1 expiring 5', 'CVE-3 expired 0']);
  triage['CVE-3:c'].expiredNotedAt = now.toISOString();
  triage['CVE-1:a'].remindedAt = now.toISOString();
  assert.equal(dueReminders(triage, now).length, 0, 'no repeated reminders');
  assert.deepEqual(expiringSoon(triage, now).map((risk) => risk.rule), ['CVE-3', 'CVE-4', 'CVE-1']);
});

test('two-person rule: critical, known-exploited and secret findings need an admin', () => {
  assert.equal(needsAdmin({ severity: 'critical', category: 'vulnerability' }), true);
  assert.equal(needsAdmin({ severity: 'high', category: 'vulnerability', kev: true }), true);
  assert.equal(needsAdmin({ severity: 'medium', category: 'secret' }), true);
  assert.equal(needsAdmin({ severity: 'high', category: 'hardening' }), false);
  assert.equal(needsAdmin({ severity: 'critical', category: 'vulnerability' }, { ...DEFAULT_POLICY, adminForHighRisk: false }), false);
});

test('the audit log is a hash chain: any edit or removal is detected', () => {
  let events = [];
  for (const [index, action] of ['upload', 'triage', 'token replaced', 'upload'].entries()) {
    events = [chainEntry(events[0]?.hash ?? null, { at: `2026-12-1${index}T00:00:00Z`, by: 'u', action, detail: `event ${index}` }), ...events];
  }
  const legacy = { at: '2026-12-01T00:00:00Z', by: 'u', action: 'upload', detail: 'before 0.6' };
  assert.deepEqual(verifyChain([...events, legacy]), { intact: true, verified: 4, unchained: 1, head: events[0].hash, brokenAt: null });

  const edited = structuredClone(events);
  edited[2].detail = 'something else';
  assert.equal(verifyChain(edited).intact, false);
  assert.equal(verifyChain(edited).brokenAt, '2026-12-11T00:00:00Z');

  const removed = [events[0], events[1], events[3]];
  assert.equal(verifyChain(removed).intact, false, 'a removed entry breaks the link');
});

test('release evidence hashes the same until a build, finding or decision changes', () => {
  const findings = v2.findings.map((finding) => ({ ...finding, component: 'default' }));
  const status = (triage) => {
    const gate = evaluate(v2.findings, triage);
    const withTriage = (list) => list.map((finding) => ({ ...finding, component: 'default' }));
    return {
      projectKey: 'SG', version: '1.0.0', verdict: gate.verdict, counts: gate.counts, policy: DEFAULT_POLICY,
      cleared: withTriage(gate.cleared), findings,
      components: [{ name: 'default', build: 'ci-e8db7c9', commit: 'e8db7c9', tool: 'qsp', total: findings.length }],
    };
  };
  const [first] = evaluate(v2.findings).blocking;
  const decided = { [first.fingerprint]: { status: 'not_affected', justification: 'not used', by: 'u' } };
  const a = evidenceDigest(releaseEvidence(status(decided)));
  assert.equal(a, evidenceDigest(releaseEvidence(status(structuredClone(decided)))), 'stable');
  assert.match(a, /^[0-9a-f]{64}$/);
  const changed = { [first.fingerprint]: { ...decided[first.fingerprint], justification: 'changed' } };
  assert.notEqual(a, evidenceDigest(releaseEvidence(status(changed))), 'a changed decision changes the digest');
  const rebuilt = status(decided);
  rebuilt.components[0].build = 'ci-new';
  assert.notEqual(a, evidenceDigest(releaseEvidence(rebuilt)), 'a new build changes the digest');
});
