// The ShipGate gadget for Jira dashboards: every release's verdict at a glance,
// and accepted risks that are about to expire.

import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Box, Button, DynamicTable, Heading, Inline, Lozenge, Spinner, Stack, Text } from '@forge/react';
import { invoke } from '@forge/bridge';

function when(iso) {
  return iso ? new Date(iso).toLocaleDateString() : '';
}

function Gadget() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  async function load() {
    setError('');
    try {
      setData(await invoke('getDashboard'));
    } catch (failure) {
      setError(failure.message);
    }
  }

  useEffect(() => { load(); }, []);

  if (error) return <Text>{error}</Text>;
  if (!data) return <Spinner label="Loading ShipGate" />;
  if (!data.projects.length) {
    return <Text>No release has been checked yet. Open ShipGate in a Jira project and connect CI.</Text>;
  }

  const rows = data.projects.flatMap(({ project, releases }) =>
    releases.map((release) => ({
      key: `${project}-${release.version}`,
      cells: [
        { key: 'release', content: <Text>{project} {release.version}</Text> },
        {
          key: 'verdict',
          content: <Lozenge appearance={release.verdict === 'ready' ? 'success' : 'removed'} isBold>{release.verdict}</Lozenge>,
        },
        {
          key: 'why',
          content: (
            <Text>
              {release.verdict === 'ready' ? 'Nothing blocks it.' : release.reasons.slice(0, 2).join('; ')}
              {release.reasons.length > 2 ? ` (+${release.reasons.length - 2} more)` : ''}
            </Text>
          ),
        },
        { key: 'scanned', content: <Text>{when(release.receivedAt)}</Text> },
      ],
    })),
  );
  const expiring = data.projects.flatMap(({ project, expiring: list }) => list.map((risk) => ({ project, ...risk })));
  const ready = rows.length - data.projects.flatMap((p) => p.releases).filter((r) => r.verdict !== 'ready').length;

  return (
    <Stack space="space.200">
      <Inline space="space.100" alignBlock="center">
        <Lozenge appearance="success">{ready} ready</Lozenge>
        <Lozenge appearance="removed">{rows.length - ready} blocked</Lozenge>
        <Lozenge appearance={expiring.length ? 'moved' : 'default'}>{expiring.length} risk{expiring.length === 1 ? '' : 's'} expiring</Lozenge>
        <Button spacing="compact" appearance="subtle" onClick={load}>Refresh</Button>
      </Inline>
      <DynamicTable
        head={{
          cells: [
            { key: 'release', content: 'Release' },
            { key: 'verdict', content: 'Verdict' },
            { key: 'why', content: 'Why' },
            { key: 'scanned', content: 'Last scan' },
          ],
        }}
        rows={rows}
      />
      {expiring.length > 0 && (
        <Box>
          <Heading size="xsmall">Accepted risks expiring soon</Heading>
          {expiring.map((risk) => (
            <Text key={`${risk.project}-${risk.rule}`}>
              {risk.project} · {risk.rule}: {risk.daysLeft <= 0 ? 'expired' : `expires ${when(risk.expiresAt)} (${risk.daysLeft} days)`}
            </Text>
          ))}
        </Box>
      )}
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <Gadget />
  </React.StrictMode>,
);
