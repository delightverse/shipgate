// The ShipGate page inside a Jira project. Built with UI Kit (@forge/react):
// only its components can be used here, not HTML elements.

import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Link,
  Lozenge,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalTitle,
  ModalTransition,
  RadioGroup,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Strong,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Textfield,
  Toggle,
  User,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const SEVERITY_LOZENGE = { critical: 'removed', high: 'removed', medium: 'moved', low: 'default', info: 'default' };
const STATUS_LABELS = {
  not_affected: 'Not affected',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  tracked: 'Fix tracked',
};
const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'never'].map((value) => ({
  label: value === 'never' ? 'never block' : `${value} and above`,
  value,
}));

function when(iso) {
  return iso ? new Date(iso).toLocaleString() : '';
}

// ---------------------------------------------------------------- Releases

const EXPIRY_OPTIONS = [30, 60, 90, 180, 365].map((days) => ({ label: `${days} days`, value: days }));

const ACCOUNT_ID = /^[0-9a-f]{24}$|^\d+:[0-9a-f-]{36}$/i;

function Who({ id }) {
  return ACCOUNT_ID.test(id ?? '') ? <User accountId={id} /> : <Text>{id || 'unknown'}</Text>;
}

/** Same rule as the backend (lib/policy.js needsAdmin): shown before saving, enforced on save. */
function needsAdmin(finding, policy) {
  return Boolean(policy?.adminForHighRisk) && (finding.severity === 'critical' || Boolean(finding.kev) || finding.category === 'secret');
}

function TriageModal({ finding, version, maxRiskDays, policy, admin, onClose, onSaved }) {
  const locked = needsAdmin(finding, policy) && !admin;
  const [status, setStatus] = useState(finding.triage?.status && finding.triage.status !== 'tracked' ? finding.triage.status : 'not_affected');
  const expiryOptions = EXPIRY_OPTIONS.filter((option) => option.value <= maxRiskDays);
  const [expiry, setExpiry] = useState(expiryOptions[expiryOptions.length - 1] ?? { label: `${maxRiskDays} days`, value: maxRiskDays });
  const [justification, setJustification] = useState(finding.triage?.justification ?? '');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  async function save() {
    setSaving(true);
    setError('');
    try {
      await invoke('triage', { version, fingerprint: finding.fingerprint, status, justification, expiresInDays: expiry?.value });
      onSaved();
    } catch (failure) {
      setError(failure.message);
      setSaving(false);
    }
  }

  return (
    <Modal onClose={onClose}>
      <ModalHeader>
        <ModalTitle>Triage {finding.ruleId}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.200">
          <Text>{finding.message}</Text>
          {locked && (
            <SectionMessage appearance="warning" title="A project administrator must decide this one">
              <Text>
                This finding is {finding.category === 'secret' ? 'a secret' : finding.kev ? 'known to be exploited' : 'critical'}, so the policy needs a second person
                (a project administrator) to clear it. You can still create a fix issue.
              </Text>
            </SectionMessage>
          )}
          <Label labelFor="triage-status">Decision</Label>
          <RadioGroup
            id="triage-status"
            name="triage-status"
            value={status}
            onChange={(event) => setStatus(event.target.value)}
            options={[
              { name: 'status', value: 'not_affected', label: 'Not affected: the product does not use the vulnerable part' },
              { name: 'status', value: 'false_positive', label: 'False positive: the scanner is wrong' },
              { name: 'status', value: 'accepted_risk', label: 'Accepted risk: ship anyway, with a reason' },
            ]}
          />
          {status === 'accepted_risk' && (
            <>
              <Label labelFor="triage-expiry">Accept the risk for (then the finding blocks again)</Label>
              <Select id="triage-expiry" options={expiryOptions} value={expiry} onChange={setExpiry} />
            </>
          )}
          <Label labelFor="triage-justification">Justification (kept with the decision and in the audit log)</Label>
          <TextArea id="triage-justification" value={justification} onChange={(event) => setJustification(event.target.value)} />
          {error && <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>}
        </Stack>
      </ModalBody>
      <ModalFooter>
        <ButtonGroup>
          {finding.triage && finding.triage.status !== 'tracked' && (
            <Button appearance="subtle" onClick={async () => { await invoke('triage', { version, fingerprint: finding.fingerprint, status: 'clear' }); onSaved(); }}>
              Remove decision
            </Button>
          )}
          <Button appearance="subtle" onClick={onClose}>Cancel</Button>
          <Button appearance="primary" isDisabled={locked || saving || justification.trim().length < 10} onClick={save}>
            Save decision
          </Button>
        </ButtonGroup>
      </ModalFooter>
    </Modal>
  );
}

function FindingsTable({ findings, version, onTriage, onChanged, emptyText, showComponent }) {
  const [creating, setCreating] = useState('');

  async function createIssue(finding) {
    setCreating(finding.fingerprint);
    try {
      await invoke('createIssue', { version, fingerprint: finding.fingerprint });
      onChanged();
    } finally {
      setCreating('');
    }
  }

  const head = {
    cells: [
      { key: 'severity', content: 'Severity' },
      { key: 'finding', content: 'Finding' },
      { key: 'location', content: 'Where' },
      { key: 'status', content: 'Decision' },
      { key: 'actions', content: '' },
    ],
  };
  const rows = findings.map((finding) => ({
    key: finding.fingerprint,
    cells: [
      {
        key: 'severity',
        content: (
          <Inline space="space.050">
            <Lozenge appearance={SEVERITY_LOZENGE[finding.severity]} isBold={finding.severity === 'critical'}>{finding.severity}</Lozenge>
            {finding.kev && <Lozenge appearance="removed" isBold>exploited</Lozenge>}
          </Inline>
        ),
      },
      {
        key: 'finding',
        content: (
          <Stack>
            <Text><Strong>{finding.ruleId}</Strong> · {finding.category}</Text>
            <Text>{finding.message}</Text>
          </Stack>
        ),
      },
      { key: 'location', content: <Text>{showComponent ? `[${finding.component}] ` : ''}{finding.location}</Text> },
      {
        key: 'status',
        content: (
          <Stack>
            {finding.triage?.status && (
              <Lozenge appearance={finding.triage.expired ? 'removed' : finding.triage.status === 'tracked' ? 'inprogress' : 'success'}>
                {STATUS_LABELS[finding.triage.status]}{finding.triage.expired ? ' · expired' : ''}
              </Lozenge>
            )}
            {finding.triage?.expiresAt && !finding.triage.expired && <Text>until {finding.triage.expiresAt.slice(0, 10)}</Text>}
            {finding.triage?.issueKey && <Link href={`/browse/${finding.triage.issueKey}`}>{finding.triage.issueKey}</Link>}
            {finding.triage?.justification && <Text>{finding.triage.justification}</Text>}
          </Stack>
        ),
      },
      {
        key: 'actions',
        content: (
          <ButtonGroup>
            <Button spacing="compact" onClick={() => onTriage(finding)}>Triage</Button>
            {!finding.triage?.issueKey && (
              <Button spacing="compact" isDisabled={creating === finding.fingerprint} onClick={() => createIssue(finding)}>
                {creating === finding.fingerprint ? 'Creating…' : 'Create issue'}
              </Button>
            )}
          </ButtonGroup>
        ),
      },
    ],
  }));
  return <DynamicTable head={head} rows={rows} rowsPerPage={15} emptyView={emptyText} />;
}

function SignOffModal({ version, onClose, onSigned }) {
  const [note, setNote] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  async function sign() {
    setSaving(true);
    setError('');
    try {
      await invoke('signOff', { version, note });
      onSigned();
    } catch (failure) {
      setError(failure.message);
      setSaving(false);
    }
  }
  return (
    <Modal onClose={onClose}>
      <ModalHeader>
        <ModalTitle>Sign off {version}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.200">
          <Text>
            ShipGate keeps a snapshot of the evidence: every component's build and findings, each decision that cleared a finding, and the
            policy, with its SHA-256 and the head of the audit chain. If anything changes later, the sign-off shows as out of date.
          </Text>
          <Label labelFor="signoff-note">Note (optional, for example the change or ticket this release belongs to)</Label>
          <TextArea id="signoff-note" value={note} onChange={(event) => setNote(event.target.value)} />
          {error && <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>}
        </Stack>
      </ModalBody>
      <ModalFooter>
        <ButtonGroup>
          <Button appearance="subtle" onClick={onClose}>Cancel</Button>
          <Button appearance="primary" isDisabled={saving} onClick={sign}>Sign off</Button>
        </ButtonGroup>
      </ModalFooter>
    </Modal>
  );
}

function EvidenceModal({ version, onClose }) {
  const [record, setRecord] = useState(null);
  useEffect(() => { invoke('getEvidence', { version }).then(setRecord); }, [version]);
  return (
    <Modal onClose={onClose} width="x-large">
      <ModalHeader>
        <ModalTitle>Release evidence for {version}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.100">
          <Text>What was known when {version} was signed off. CI can download it from the upload address with GET and format=evidence.</Text>
          {record ? <CodeBlock text={JSON.stringify(record, null, 2)} language="json" /> : <Spinner label="Loading the evidence" />}
        </Stack>
      </ModalBody>
      <ModalFooter>
        <Button appearance="primary" onClick={onClose}>Close</Button>
      </ModalFooter>
    </Modal>
  );
}

function SignoffBanner({ signoff, ready, admin, onSign, onEvidence }) {
  if (!signoff) {
    if (!ready) return null;
    return (
      <Inline space="space.100" alignBlock="center">
        <Text>Not signed off yet.</Text>
        {admin ? <Button appearance="primary" onClick={onSign}>Sign off release</Button> : <Text>A project administrator can sign it off.</Text>}
      </Inline>
    );
  }
  return (
    <SectionMessage appearance={signoff.matches ? 'success' : 'warning'} title={signoff.matches ? 'Signed off' : 'Changed since sign-off'}>
      <Stack space="space.100">
        <Inline space="space.050" alignBlock="center">
          <Text>Signed off on {when(signoff.at)} by</Text>
          <Who id={signoff.by} />
        </Inline>
        {signoff.note && <Text>Note: {signoff.note}</Text>}
        <Text>Evidence SHA-256: {signoff.digest.slice(0, 16)}…</Text>
        {!signoff.matches && <Text>A build, finding or decision has changed since then, so this sign-off no longer applies.</Text>}
        <Inline space="space.100">
          <Button spacing="compact" onClick={onEvidence}>Evidence</Button>
          {!signoff.matches && ready && admin && <Button spacing="compact" appearance="primary" onClick={onSign}>Sign off again</Button>}
        </Inline>
      </Stack>
    </SectionMessage>
  );
}

function VexModal({ version, onClose }) {
  const [vex, setVex] = useState(null);
  useEffect(() => { invoke('getVex', { version }).then(setVex); }, [version]);
  return (
    <Modal onClose={onClose} width="x-large">
      <ModalHeader>
        <ModalTitle>OpenVEX for {version}</ModalTitle>
      </ModalHeader>
      <ModalBody>
        <Stack space="space.100">
          <Text>The team's decisions on this release's vulnerabilities, in the OpenVEX format, for auditors, customers and scanners. CI can download it from the upload address with GET and format=openvex.</Text>
          {vex ? <CodeBlock text={JSON.stringify(vex, null, 2)} language="json" /> : <Spinner label="Building OpenVEX" />}
        </Stack>
      </ModalBody>
      <ModalFooter>
        <Button appearance="primary" onClick={onClose}>Close</Button>
      </ModalFooter>
    </Modal>
  );
}

function ComponentSummary({ component, several, admin, version, onRemoved }) {
  const [confirming, setConfirming] = useState(false);
  return (
    <Stack space="space.050">
      <Inline space="space.100" alignBlock="center">
        <Text>
          {several && <><Strong>{component.name}</Strong>{' '}<Lozenge appearance={component.verdict === 'ready' ? 'success' : 'removed'}>{component.verdict}</Lozenge>{' '}</>}
          Build {component.build}{component.commit ? ` · commit ${component.commit.slice(0, 12)}` : ''} · {component.tool || 'SARIF scanner'} · uploaded {when(component.receivedAt)}
        </Text>
        {several && admin && !confirming && <Button spacing="compact" appearance="subtle" onClick={() => setConfirming(true)}>Remove</Button>}
        {confirming && (
          <>
            <Button
              spacing="compact"
              appearance="danger"
              onClick={async () => { await invoke('removeComponent', { version, component: component.name }); setConfirming(false); onRemoved(); }}
            >
              Remove {component.name} from {version}
            </Button>
            <Button spacing="compact" appearance="subtle" onClick={() => setConfirming(false)}>Cancel</Button>
          </>
        )}
      </Inline>
      {component.diff && (
        <Text>
          Since build {component.previousBuild}: {component.diff.introduced} new, {component.diff.fixed} fixed
          {component.diff.fixedIds.length ? ` (${component.diff.fixedIds.join(', ')})` : ''}.
        </Text>
      )}
    </Stack>
  );
}

function ReleaseView({ version, admin }) {
  const [release, setRelease] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [triaging, setTriaging] = useState(null);
  const [showAll, setShowAll] = useState(false);
  const [showVex, setShowVex] = useState(false);
  const [signing, setSigning] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);

  async function load() {
    setLoading(true);
    setError('');
    try {
      setRelease(await invoke('getRelease', { version }));
    } catch (failure) {
      setError(failure.message);
    }
    setLoading(false);
  }

  useEffect(() => { load(); }, [version]);

  if (loading && !release) return <Spinner label="Loading release" />;
  if (error) return <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>;
  if (!release) return <Text>No upload for {version}.</Text>;

  const ready = release.verdict === 'ready';
  const several = release.components.length > 1;
  return (
    <Stack space="space.300">
      <SectionMessage appearance={ready ? 'success' : 'error'} title={ready ? `${version} is ready to ship` : `${version} is blocked`}>
        <Stack space="space.100">
          {release.reasons.map((reason) => <Text key={reason}>• {reason}</Text>)}
          {ready && <Text>No finding or open issue blocks this release under the project's policy.</Text>}
          {release.components.map((component) => (
            <ComponentSummary key={component.name} component={component} several={several} admin={admin} version={version} onRemoved={load} />
          ))}
        </Stack>
      </SectionMessage>

      <SignoffBanner signoff={release.signoff} ready={ready} admin={admin} onSign={() => setSigning(true)} onEvidence={() => setShowEvidence(true)} />

      <Inline space="space.200" alignBlock="center">
        <Button spacing="compact" appearance="subtle" isDisabled={loading} onClick={load}>{loading ? 'Refreshing…' : 'Refresh'}</Button>
        <Button spacing="compact" appearance="subtle" onClick={() => setShowVex(true)}>OpenVEX</Button>
        <Lozenge appearance="removed" isBold>{release.counts.critical} critical</Lozenge>
        <Lozenge appearance="removed">{release.counts.high} high</Lozenge>
        <Lozenge appearance="moved">{release.counts.medium} medium</Lozenge>
        <Lozenge>{release.counts.low} low</Lozenge>
        <Lozenge appearance={release.counts.secrets ? 'removed' : 'success'}>{release.counts.secrets} secrets</Lozenge>
        <Lozenge appearance={release.counts.kev ? 'removed' : 'success'}>{release.counts.kev} known exploited</Lozenge>
      </Inline>

      {release.openIssues.length > 0 && (
        <Stack space="space.100">
          <Heading size="small">Open top-priority issues in {version}</Heading>
          {release.openIssues.map((issue) => (
            <Text key={issue.key}><Link href={`/browse/${issue.key}`}>{issue.key}</Link> {issue.summary} ({issue.priority}, {issue.status})</Text>
          ))}
        </Stack>
      )}

      <Heading size="small">Blocking findings ({release.blocking.length})</Heading>
      <FindingsTable findings={release.blocking} version={version} showComponent={several} onTriage={setTriaging} onChanged={load} emptyText="Nothing blocks this release." />

      {release.cleared.length > 0 && (
        <>
          <Heading size="small">Cleared by triage ({release.cleared.length})</Heading>
          <FindingsTable findings={release.cleared} version={version} showComponent={several} onTriage={setTriaging} onChanged={load} emptyText="" />
        </>
      )}

      <Inline space="space.100" alignBlock="center">
        <Toggle id="show-all" isChecked={showAll} onChange={() => setShowAll(!showAll)} />
        <Label labelFor="show-all">Show all {release.total} findings</Label>
      </Inline>
      {showAll && <FindingsTable findings={release.findings} version={version} showComponent={several} onTriage={setTriaging} onChanged={load} emptyText="No findings." />}

      <ModalTransition>
        {triaging && (
          <TriageModal
            finding={triaging}
            version={version}
            maxRiskDays={release.policy.maxRiskDays}
            policy={release.policy}
            admin={admin}
            onClose={() => setTriaging(null)}
            onSaved={() => { setTriaging(null); load(); }}
          />
        )}
        {showVex && <VexModal version={version} onClose={() => setShowVex(false)} />}
        {signing && <SignOffModal version={version} onClose={() => setSigning(false)} onSigned={() => { setSigning(false); load(); }} />}
        {showEvidence && <EvidenceModal version={version} onClose={() => setShowEvidence(false)} />}
      </ModalTransition>
    </Stack>
  );
}

function ReleasesTab({ overview }) {
  const options = overview.releases.map((entry) => ({ label: entry.version, value: entry.version }));
  const [selected, setSelected] = useState(options[0] ?? null);

  if (!options.length) {
    return (
      <SectionMessage appearance="information" title="No builds uploaded yet">
        <Text>Connect your CI pipeline on the "Connect CI" tab. Each build's scan results appear here.</Text>
      </SectionMessage>
    );
  }
  return (
    <Stack space="space.300">
      <Box xcss={{ maxWidth: '320px' }}>
        <Label labelFor="release">Release</Label>
        <Select id="release" options={options} value={selected} onChange={(option) => setSelected(option)} />
      </Box>
      {selected && <ReleaseView key={selected.value} version={selected.value} admin={overview.admin} />}
    </Stack>
  );
}

// ---------------------------------------------------------------- Audit log

function AuditTab() {
  const [data, setData] = useState(null);
  useEffect(() => { invoke('getAudit').then(setData); }, []);
  if (!data) return <Spinner label="Loading the audit log" />;
  const { events, integrity } = data;
  const head = {
    cells: [
      { key: 'when', content: 'When' },
      { key: 'who', content: 'Who' },
      { key: 'what', content: 'What' },
      { key: 'detail', content: 'Detail' },
    ],
  };
  const rows = events.map((event, index) => ({
    key: `${event.at}-${index}`,
    cells: [
      { key: 'when', content: <Text>{when(event.at)}</Text> },
      { key: 'who', content: <Who id={event.by} /> },
      { key: 'what', content: <Lozenge>{event.action}</Lozenge> },
      { key: 'detail', content: <Text>{event.detail}</Text> },
    ],
  }));
  return (
    <Stack space="space.200">
      <Text>Every upload, triage decision, fix issue, sign-off, policy change and token change in this project, newest first.</Text>
      {integrity.intact ? (
        <Inline space="space.100" alignBlock="center">
          <Lozenge appearance="success" isBold>chain intact</Lozenge>
          <Text>
            Each entry holds the SHA-256 of the one before it; {integrity.verified} entr{integrity.verified === 1 ? 'y' : 'ies'} verified
            {integrity.unchained ? ` (${integrity.unchained} older entr${integrity.unchained === 1 ? 'y' : 'ies'} from before the chain started)` : ''}.
          </Text>
        </Inline>
      ) : (
        <SectionMessage appearance="error" title="The audit log has been changed">
          <Text>The hash chain is broken at the entry of {when(integrity.brokenAt)}: an entry was edited or removed.</Text>
        </SectionMessage>
      )}
      <DynamicTable head={head} rows={rows} rowsPerPage={20} emptyView="Nothing has happened yet." />
    </Stack>
  );
}

// ---------------------------------------------------------------- Connect CI

function ConnectTab() {
  const [setup, setSetup] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    invoke('getSetup').then(setSetup).catch((failure) => setError(failure.message));
  }, []);

  if (error) return <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>;
  if (!setup) return <Spinner label="Loading" />;

  const curl = [
    `curl -fsS -X POST "${setup.url}?project=${setup.project}&version=2.4&component=x86_64&build=$BUILD_ID&commit=$COMMIT_SHA" \\`,
    `  -H "X-ShipGate-Token: $SHIPGATE_TOKEN" -H "Content-Type: application/json" \\`,
    `  --data-binary @results.sarif`,
  ].join('\n');
  const status = [
    `curl -fsS "${setup.url}?project=${setup.project}&version=2.4&format=status" -H "X-ShipGate-Token: $SHIPGATE_TOKEN" > status.json`,
    'test "$(jq -r .ready status.json)" = true   # stop the deploy unless the release is ready',
  ].join('\n');
  const vex = `curl -fsS "${setup.url}?project=${setup.project}&version=2.4&format=openvex" -H "X-ShipGate-Token: $SHIPGATE_TOKEN" > shipgate.openvex.json`;
  const actions = [
    '- name: Send scan results to ShipGate',
    '  env:',
    '    SHIPGATE_URL: ${{ secrets.SHIPGATE_URL }}',
    '    SHIPGATE_TOKEN: ${{ secrets.SHIPGATE_TOKEN }}',
    '  run: |',
    `    curl -fsS -X POST "$SHIPGATE_URL?project=${setup.project}&version=\${{ github.ref_name }}&build=\${{ github.run_id }}&commit=\${{ github.sha }}" \\`,
    '      -H "X-ShipGate-Token: $SHIPGATE_TOKEN" -H "Content-Type: application/json" \\',
    '      --data-binary @results.sarif | tee shipgate.json',
    '    test "$(jq -r .verdict shipgate.json)" = ready   # fail the job when the release is blocked',
  ].join('\n');

  return (
    <Stack space="space.300">
      <Text>Any scanner that writes SARIF works: Grype, Trivy, Semgrep, CodeQL, gitleaks, qnx-security-pipeline and others. Send each build's report to this address. The reply contains the verdict, so CI can stop a blocked release.</Text>
      <Label labelFor="url">Upload address</Label>
      <CodeBlock text={setup.url} language="text" />
      <Label labelFor="token">Token for {setup.project} (store it as a CI secret; it only works for this project)</Label>
      {setup.admin ? (
        <>
          <CodeBlock text={setup.token} language="text" />
          <Button appearance="warning" onClick={async () => setSetup({ ...setup, ...(await invoke('rotateToken')) })}>Replace token</Button>
        </>
      ) : (
        <Text>Only project administrators and Jira administrators can see the token. Ask one, or ask a Jira administrator to give you the Administer Projects permission on {setup.project}.</Text>
      )}
      <Heading size="small">Upload from any CI</Heading>
      <CodeBlock text={curl} language="bash" />
      <Text>component is optional: use it when a release is built as several artifacts, such as one image per architecture. Every component must pass.</Text>
      <Heading size="small">GitHub Actions step</Heading>
      <CodeBlock text={actions} language="yaml" />
      <Heading size="small">Check the verdict before deploying (read-only)</Heading>
      <Text>For deploy pipelines and Jira Automation ("Send web request"): returns the verdict, the reasons and the sign-off as JSON.</Text>
      <CodeBlock text={status} language="bash" />
      <Heading size="small">Download the team's decisions as OpenVEX</Heading>
      <CodeBlock text={vex} language="bash" />
    </Stack>
  );
}

// ---------------------------------------------------------------- Policy

function PolicyTab() {
  const [policy, setPolicy] = useState(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => { invoke('getPolicy').then(setPolicy); }, []);
  if (!policy) return <Spinner label="Loading" />;

  function update(change) {
    setPolicy({ ...policy, ...change });
    setSaved(false);
  }
  const optionFor = (value) => SEVERITY_OPTIONS.find((option) => option.value === value);

  return (
    <Stack space="space.200">
      <Text>A release is blocked when any of these apply to a finding the team has not triaged.</Text>
      {[
        ['blockOnSecrets', 'Block on any secret (private key, token, password)'],
        ['blockOnKev', 'Block on any known exploited vulnerability'],
        ['blockOnOpenIssues', 'Block while Highest, Blocker or Critical issues in the release are open'],
        ['adminForHighRisk', 'Only project administrators can clear critical, known-exploited or secret findings'],
        ['autoCreateIssues', 'Create a fix issue for each new blocking finding when CI uploads (up to 5 per upload)'],
      ].map(([key, label]) => (
        <Inline key={key} space="space.100" alignBlock="center">
          <Toggle id={key} isChecked={policy[key]} onChange={() => update({ [key]: !policy[key] })} />
          <Label labelFor={key}>{label}</Label>
        </Inline>
      ))}
      {[
        ['vulnerabilitySeverity', 'Vulnerabilities'],
        ['hardeningSeverity', 'Hardening problems'],
        ['codeSeverity', 'Other security findings'],
      ].map(([key, label]) => (
        <Box key={key} xcss={{ maxWidth: '320px' }}>
          <Label labelFor={key}>{label} block at</Label>
          <Select id={key} options={SEVERITY_OPTIONS} value={optionFor(policy[key])} onChange={(option) => update({ [key]: option.value })} />
        </Box>
      ))}
      <Box xcss={{ maxWidth: '320px' }}>
        <Label labelFor="maxRiskDays">An accepted risk lasts at most (days)</Label>
        <Textfield id="maxRiskDays" type="number" value={String(policy.maxRiskDays)} onChange={(event) => update({ maxRiskDays: event.target.value })} />
      </Box>
      {error && <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>}
      <Inline space="space.100" alignBlock="center">
        <Button
          appearance="primary"
          onClick={async () => {
            setError('');
            try {
              setPolicy(await invoke('setPolicy', { policy }));
              setSaved(true);
            } catch (failure) {
              setError(failure.message);
            }
          }}
        >
          Save policy
        </Button>
        {saved && <Lozenge appearance="success">saved</Lozenge>}
      </Inline>
      <Text>Only project administrators can change the policy. Every change is in the audit log.</Text>
    </Stack>
  );
}

// ---------------------------------------------------------------- App

function App() {
  const [overview, setOverview] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    invoke('getOverview').then(setOverview).catch((failure) => setError(failure.message));
  }, []);

  if (error) return <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>;
  if (!overview) return <Spinner label="Loading ShipGate" />;

  return (
    <Stack space="space.300">
      <Text>
        <Strong>Is this release safe to ship?</Strong> Security results from every build of {overview.project}, the team's decisions and the release's open work, in one verdict.
      </Text>
      <Tabs id="shipgate-tabs">
        <TabList>
          <Tab>Releases</Tab>
          <Tab>Audit log</Tab>
          <Tab>Connect CI</Tab>
          <Tab>Policy</Tab>
        </TabList>
        <TabPanel><Box xcss={{ paddingTop: 'space.200', width: '100%' }}><ReleasesTab overview={overview} /></Box></TabPanel>
        <TabPanel><Box xcss={{ paddingTop: 'space.200', width: '100%' }}><AuditTab /></Box></TabPanel>
        <TabPanel><Box xcss={{ paddingTop: 'space.200', width: '100%' }}><ConnectTab /></Box></TabPanel>
        <TabPanel><Box xcss={{ paddingTop: 'space.200', width: '100%' }}><PolicyTab /></Box></TabPanel>
      </Tabs>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
