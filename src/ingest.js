// Web trigger: the address CI talks to.
//
// Upload a build's scan results:
//   POST <address>?project=SG&version=2.4&component=x86_64&build=123&commit=abc
//   Header: X-ShipGate-Token: <the project's token>
//   Body:   the SARIF report (application/json)
// The fields can also be sent in a JSON wrapper:
//   { "project": "SG", "version": "2.4", "component": "x86_64", "build": "123", "commit": "abc", "sarif": { ... } }
// "component" is optional: use it when a release is built as several artifacts
// (one image per architecture, frontend and backend, ...). Every component must pass.
//
// Download the team's decisions as OpenVEX:
//   GET <address>?project=SG&version=2.4&format=openvex   (same token header)

import { timingSafeEqual } from 'node:crypto';
import { parseSarif } from './lib/sarif.js';
import { compareBuilds, evaluate } from './lib/policy.js';
import { DEFAULT_COMPONENT, acceptedTokens, audit, getPolicy, getTriage, saveBuild, setTriage } from './store.js';
import { commentAsApp } from './jira.js';
import { releaseEvidenceRecord, releaseStatus, releaseVex, signoffState, trackFinding } from './release.js';

const AUTO_ISSUES_PER_UPLOAD = 5;

function reply(statusCode, body) {
  return {
    statusCode,
    headers: { 'Content-Type': ['application/json'] },
    body: JSON.stringify(body, null, 2),
  };
}

/** Header and query values arrive as arrays; take the first. */
function first(map, name) {
  const value = map?.[name] ?? map?.[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}

function sameToken(given, expected) {
  const a = Buffer.from(String(given ?? ''));
  const b = Buffer.from(String(expected));
  return a.length === b.length && timingSafeEqual(a, b);
}

async function authorised(request, project) {
  const auth = first(request.headers, 'authorization') ?? '';
  const given = first(request.headers, 'x-shipgate-token') ?? auth.replace(/^Bearer\s+/i, '');
  if (!given) return false;
  const tokens = await acceptedTokens(project);
  return tokens.some((token) => sameToken(given, token));
}

function cleanProject(value) {
  const project = String(value ?? '').trim().toUpperCase();
  return /^[A-Z][A-Z0-9_]{0,19}$/.test(project) ? project : '';
}

function cleanComponent(value) {
  const component = String(value ?? '').trim();
  if (!component) return DEFAULT_COMPONENT;
  return /^[A-Za-z0-9._-]{1,40}$/.test(component) ? component : '';
}

/**
 * After an upload: comment on fix issues whose finding is gone, and, when the
 * policy asks for it, open fix issues for new blocking findings.
 */
async function automate(project, version, component, record, gate, policy) {
  const notes = [];
  const triage = await getTriage(project);

  if (record.previousFingerprints) {
    const { fixed, introduced } = compareBuilds(record.previousFingerprints, record.findings);
    const told = new Set();
    for (const fingerprint of fixed) {
      const decision = triage[fingerprint];
      if (!decision?.issueKey || decision.fixedIn?.some?.((entry) => entry.version === version && entry.component === component)) continue;
      const where = component === DEFAULT_COMPONENT ? '' : ` (${component})`;
      const rule = fingerprint.split(':')[0];
      const once = `${decision.issueKey} ${rule}`;
      await setTriage(project, fingerprint, {
        fixedIn: [...(decision.fixedIn ?? []), { version, component, build: record.build, at: record.receivedAt }],
      });
      if (told.has(once)) continue;
      told.add(once);
      await commentAsApp(
        decision.issueKey,
        `ShipGate: ${rule} is no longer reported in build ${record.build} of release ${version}${where}. Check the fix and close this issue.`,
      );
      notes.push(`${decision.issueKey} told that ${rule} is fixed`);
    }
    if (introduced.length) notes.push(`${introduced.length} new finding(s)`);
  }

  if (policy.autoCreateIssues) {
    const untracked = gate.blocking.filter((finding) => !triage[finding.fingerprint]);
    for (const finding of untracked.slice(0, AUTO_ISSUES_PER_UPLOAD)) {
      try {
        const issue = await trackFinding(project, version, finding.fingerprint, 'ShipGate', '', { asApp: true });
        notes.push(`${issue.key} created for ${finding.ruleId}`);
      } catch (error) {
        console.warn(`Could not create an issue for ${finding.ruleId}`, error);
      }
    }
  }
  return notes;
}

// Largest report ShipGate accepts (characters of JSON). Above this, ask CI to
// split the report or filter it to security results.
export const MAX_BODY = 5_000_000;

async function handleUpload(request) {
  if ((request.body ?? '').length > MAX_BODY) {
    return reply(413, { error: `The report is larger than ${MAX_BODY / 1_000_000} MB. Upload one report per component, or filter it to security results.` });
  }
  let payload;
  try {
    payload = JSON.parse(request.body ?? '');
  } catch {
    return reply(400, { error: 'The body must be JSON (a SARIF report).' });
  }

  // Either a wrapper with the SARIF inside, or bare SARIF plus query parameters.
  const wrapped = payload && payload.sarif;
  const query = request.queryParameters ?? {};
  const field = (name) => (wrapped ? payload[name] : first(query, name));
  const project = cleanProject(field('project'));
  const version = String(field('version') ?? '').trim();
  const component = cleanComponent(field('component') ?? field('arch'));
  if (!project) return reply(400, { error: 'Give the Jira project key, e.g. project=SG.' });
  if (!(await authorised(request, project))) return reply(401, { error: 'Missing or wrong X-ShipGate-Token for this project.' });
  if (!version || version.length > 100) return reply(400, { error: 'Give the release name, e.g. version=2.4.' });
  if (!component) return reply(400, { error: 'component may use letters, digits, ".", "_" and "-" (up to 40).' });

  let parsed;
  try {
    parsed = parseSarif(wrapped ? payload.sarif : payload);
  } catch (error) {
    return reply(400, { error: error.message });
  }

  const receivedAt = new Date().toISOString();
  const build = String(field('build') ?? '') || receivedAt;
  const record = await saveBuild(project, version, component, {
    build: build.slice(0, 80),
    commit: String(field('commit') ?? '').slice(0, 64),
    receivedAt,
    tool: parsed.tool,
    findings: parsed.findings,
    truncated: parsed.truncated,
  });

  const [triage, policy] = await Promise.all([getTriage(project), getPolicy(project)]);
  const gate = evaluate(record.findings, triage, [], policy);
  await audit(project, 'CI', 'upload', `${version}${component === DEFAULT_COMPONENT ? '' : ` ${component}`} build ${record.build}: ${record.findings.length} findings, ${gate.verdict}`);
  const notes = await automate(project, version, component, record, gate, policy).catch((error) => {
    console.warn('ShipGate automation after the upload failed', error);
    return ['automation after the upload failed; see the app logs'];
  });

  // The whole release (every component); open Jira issues are not checked
  // here because there is no signed-in user. The page and the agent include them.
  const release = await releaseStatus(project, version, { withJira: false });
  return reply(200, {
    project,
    version,
    component,
    build: record.build,
    findings: record.findings.length,
    truncated: parsed.truncated,
    verdict: gate.verdict,
    reasons: gate.reasons,
    release_verdict: release?.verdict ?? gate.verdict,
    release_reasons: release?.reasons ?? gate.reasons,
    actions: notes,
  });
}

async function handleVex(request) {
  const query = request.queryParameters ?? {};
  const project = cleanProject(first(query, 'project'));
  const version = String(first(query, 'version') ?? '').trim();
  if (!project || !version) return reply(400, { error: 'Give project and version.' });
  if (!(await authorised(request, project))) return reply(401, { error: 'Missing or wrong X-ShipGate-Token for this project.' });
  const format = String(first(query, 'format') ?? '').toLowerCase();
  if (format === 'status') {
    // Read-only verdict for deploy pipelines and Jira Automation.
    const status = await releaseStatus(project, version);
    if (!status) return reply(404, { error: `No upload for ${project} ${version}.` });
    const signoff = await signoffState(project, version, status);
    return reply(200, {
      project,
      version,
      verdict: status.verdict,
      ready: status.verdict === 'ready',
      reasons: status.reasons,
      blocking: status.blocking.length,
      components: status.components.map((component) => ({ name: component.name, verdict: component.verdict, build: component.build, commit: component.commit ?? null })),
      counts: status.counts,
      signedOff: signoff ? { at: signoff.at, by: signoff.by, digest: signoff.digest, stillMatches: signoff.matches } : null,
      checkedAt: new Date().toISOString(),
    });
  }
  if (format === 'evidence') {
    const record = await releaseEvidenceRecord(project, version);
    if (!record) return reply(404, { error: `${project} ${version} has not been signed off.` });
    return reply(200, record);
  }
  const vex = await releaseVex(project, version);
  if (!vex) return reply(404, { error: `No upload for ${project} ${version}.` });
  return reply(200, vex);
}

export async function handler(request) {
  try {
    const method = (request.method ?? 'POST').toUpperCase();
    if (method === 'POST') return await handleUpload(request);
    if (method === 'GET') return await handleVex(request);
    return reply(405, { error: 'Use POST to upload a report, or GET with format=status, openvex or evidence.' });
  } catch (error) {
    console.error('ShipGate web trigger failed', error);
    return reply(500, { error: 'ShipGate could not handle this request.' });
  }
}
