// Web trigger: the URL that CI calls to upload a build's scan results.
//
//   POST <web trigger URL>?project=CE&version=2.4&build=123&commit=abc
//   Header: X-ShipGate-Token: <token shown on the ShipGate page>
//   Body:   the SARIF report (application/json)
//
// The fields can also be sent in a JSON wrapper instead of the query string:
//   { "project": "CE", "version": "2.4", "build": "123", "commit": "abc", "sarif": { ... } }

import { timingSafeEqual } from 'node:crypto';
import { parseSarif } from './lib/sarif.js';
import { evaluate } from './lib/policy.js';
import { getIngestToken, saveBuild, getTriage, getPolicy } from './store.js';

function reply(statusCode, body) {
  return {
    statusCode,
    headers: { 'Content-Type': ['application/json'] },
    body: JSON.stringify(body),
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

export async function handler(request) {
  try {
    if (request.method && request.method !== 'POST') return reply(405, { error: 'Use POST.' });

    const auth = first(request.headers, 'authorization') ?? '';
    const token = first(request.headers, 'x-shipgate-token') ?? auth.replace(/^Bearer\s+/i, '');
    if (!sameToken(token, await getIngestToken())) return reply(401, { error: 'Missing or wrong X-ShipGate-Token.' });

    let payload;
    try {
      payload = JSON.parse(request.body ?? '');
    } catch {
      return reply(400, { error: 'The body must be JSON (a SARIF report).' });
    }

    // Either a wrapper with the SARIF inside, or bare SARIF plus query parameters.
    const wrapped = payload && payload.sarif;
    const query = request.queryParameters ?? {};
    const meta = {
      project: (wrapped ? payload.project : first(query, 'project')) ?? '',
      version: (wrapped ? payload.version : first(query, 'version')) ?? '',
      build: String((wrapped ? payload.build : first(query, 'build')) ?? ''),
      commit: String((wrapped ? payload.commit : first(query, 'commit')) ?? ''),
    };
    const project = String(meta.project).trim().toUpperCase();
    const version = String(meta.version).trim();
    if (!/^[A-Z][A-Z0-9_]{0,19}$/.test(project)) return reply(400, { error: 'Give the Jira project key, e.g. project=CE.' });
    if (!version || version.length > 100) return reply(400, { error: 'Give the release name, e.g. version=2.4.' });

    let parsed;
    try {
      parsed = parseSarif(wrapped ? payload.sarif : payload);
    } catch (error) {
      return reply(400, { error: error.message });
    }

    const receivedAt = new Date().toISOString();
    const saved = await saveBuild(project, version, {
      build: meta.build || receivedAt,
      commit: meta.commit.slice(0, 64),
      receivedAt,
      tool: parsed.tool,
      findings: parsed.findings,
      truncated: parsed.truncated,
    });

    // Answer with the gate decision so CI can fail the pipeline on it. Open
    // Jira issues are not checked here (there is no signed-in user); the Jira
    // page and the Rovo agent include them.
    const [triage, policy] = await Promise.all([getTriage(project), getPolicy(project)]);
    const gate = evaluate(saved.findings, triage, [], policy);
    return reply(200, {
      project,
      version,
      build: saved.build,
      findings: saved.findings.length,
      truncated: parsed.truncated,
      verdict: gate.verdict,
      reasons: gate.reasons,
    });
  } catch (error) {
    console.error('ShipGate ingest failed', error);
    return reply(500, { error: 'ShipGate could not store this upload.' });
  }
}
