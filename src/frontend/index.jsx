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
  Toggle,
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

function TriageModal({ finding, version, onClose, onSaved }) {
  const [status, setStatus] = useState(finding.triage?.status && finding.triage.status !== 'tracked' ? finding.triage.status : 'not_affected');
  const [justification, setJustification] = useState(finding.triage?.justification ?? '');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  async function save() {
    setSaving(true);
    setError('');
    try {
      await invoke('triage', { version, fingerprint: finding.fingerprint, status, justification });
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
          <Label labelFor="triage-justification">Justification (kept with the decision)</Label>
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
          <Button appearance="primary" isDisabled={saving || justification.trim().length < 10} onClick={save}>
            Save decision
          </Button>
        </ButtonGroup>
      </ModalFooter>
    </Modal>
  );
}

function FindingsTable({ findings, version, onTriage, onChanged, emptyText }) {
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
      { key: 'location', content: <Text>{finding.location}</Text> },
      {
        key: 'status',
        content: (
          <Stack>
            {finding.triage?.status && <Lozenge appearance={finding.triage.status === 'tracked' ? 'inprogress' : 'success'}>{STATUS_LABELS[finding.triage.status]}</Lozenge>}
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

function ReleaseView({ version }) {
  const [release, setRelease] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [triaging, setTriaging] = useState(null);
  const [showAll, setShowAll] = useState(false);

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
  return (
    <Stack space="space.300">
      <SectionMessage appearance={ready ? 'success' : 'error'} title={ready ? `${version} is ready to ship` : `${version} is blocked`}>
        <Stack space="space.100">
          {release.reasons.map((reason) => <Text key={reason}>• {reason}</Text>)}
          {ready && <Text>No finding or open issue blocks this release under the project's policy.</Text>}
          <Text>
            Build {release.build}{release.commit ? ` · commit ${release.commit.slice(0, 12)}` : ''} · {release.tool || 'SARIF scanner'} · uploaded {when(release.receivedAt)}
          </Text>
          {release.diff && (
            <Text>
              Since build {release.previousBuild}: {release.diff.introduced} new, {release.diff.fixed} fixed
              {release.diff.fixedIds.length ? ` (${release.diff.fixedIds.join(', ')})` : ''}.
            </Text>
          )}
        </Stack>
      </SectionMessage>

      <Inline space="space.200" alignBlock="center">
        <Button spacing="compact" appearance="subtle" isDisabled={loading} onClick={load}>{loading ? 'Refreshing…' : 'Refresh'}</Button>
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
      <FindingsTable findings={release.blocking} version={version} onTriage={setTriaging} onChanged={load} emptyText="Nothing blocks this release." />

      {release.cleared.length > 0 && (
        <>
          <Heading size="small">Cleared by triage ({release.cleared.length})</Heading>
          <FindingsTable findings={release.cleared} version={version} onTriage={setTriaging} onChanged={load} emptyText="" />
        </>
      )}

      <Inline space="space.100" alignBlock="center">
        <Toggle id="show-all" isChecked={showAll} onChange={() => setShowAll(!showAll)} />
        <Label labelFor="show-all">Show all {release.total} findings</Label>
      </Inline>
      {showAll && <FindingsTable findings={release.findings} version={version} onTriage={setTriaging} onChanged={load} emptyText="No findings." />}

      <ModalTransition>
        {triaging && (
          <TriageModal
            finding={triaging}
            version={version}
            onClose={() => setTriaging(null)}
            onSaved={() => { setTriaging(null); load(); }}
          />
        )}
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
      {selected && <ReleaseView key={selected.value} version={selected.value} />}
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
    `curl -fsS -X POST "${setup.url}?project=${setup.project}&version=2.4&build=$BUILD_ID&commit=$COMMIT_SHA" \\`,
    `  -H "X-ShipGate-Token: $SHIPGATE_TOKEN" -H "Content-Type: application/json" \\`,
    `  --data-binary @results.sarif`,
  ].join('\n');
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
      <Label labelFor="token">Token (store it as a CI secret)</Label>
      {setup.admin ? (
        <>
          <CodeBlock text={setup.token} language="text" />
          <Button appearance="warning" onClick={async () => setSetup({ ...setup, ...(await invoke('rotateToken')) })}>Replace token</Button>
        </>
      ) : (
        <Text>Ask a project administrator for the token.</Text>
      )}
      <Heading size="small">Upload from any CI</Heading>
      <CodeBlock text={curl} language="bash" />
      <Heading size="small">GitHub Actions step</Heading>
      <CodeBlock text={actions} language="yaml" />
    </Stack>
  );
}

// ---------------------------------------------------------------- Policy

function PolicyTab() {
  const [policy, setPolicy] = useState(null);
  const [saved, setSaved] = useState(false);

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
      <Inline space="space.100" alignBlock="center">
        <Button appearance="primary" onClick={async () => { setPolicy(await invoke('setPolicy', { policy })); setSaved(true); }}>Save policy</Button>
        {saved && <Lozenge appearance="success">saved</Lozenge>}
      </Inline>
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
          <Tab>Connect CI</Tab>
          <Tab>Policy</Tab>
        </TabList>
        <TabPanel><Box xcss={{ paddingTop: 'space.200', width: '100%' }}><ReleasesTab overview={overview} /></Box></TabPanel>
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
