// Unit tests for the SARIF importer and the release gate, using real reports
// from qnx-sensor-gateway's CI (qnx-security-pipeline output).
// Run with: npm test

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseSarif, severityFromScore } from '../src/lib/sarif.js';
import { evaluate, compareBuilds, DEFAULT_POLICY } from '../src/lib/policy.js';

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

test('triage clears findings, and an open Highest issue blocks', () => {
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
