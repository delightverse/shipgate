// The ShipGate panel on a Jira issue (issue context, right-hand side).

import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Lozenge, SectionMessage, Spinner, Stack, Strong, Text } from '@forge/react';
import { invoke } from '@forge/bridge';

const VERDICT = {
  ready: { appearance: 'success', label: 'ready to ship' },
  blocked: { appearance: 'removed', label: 'blocked' },
  unknown: { appearance: 'default', label: 'no scan uploaded' },
};

function Panel() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    invoke('getIssueContext').then(setData).catch((failure) => setError(failure.message));
  }, []);

  if (error) return <Text>{error}</Text>;
  if (!data) return <Spinner label="Loading ShipGate" />;
  if (!data.releases.length && !data.finding) {
    return <Text>Set a fix version to see whether its release is safe to ship.</Text>;
  }

  return (
    <Stack space="space.200">
      {data.finding && (
        <SectionMessage
          appearance={data.finding.stillPresent ? 'warning' : 'success'}
          title={data.finding.stillPresent ? `Tracks ${data.finding.ruleId}` : `${data.finding.ruleId} is fixed`}
        >
          <Text>
            {data.finding.stillPresent
              ? `Still reported in build ${data.finding.latestBuild}${data.finding.location ? ` at ${data.finding.location}` : ''}.`
              : `No longer reported in build ${data.finding.latestBuild}.`}
          </Text>
        </SectionMessage>
      )}
      {data.releases.map((release) => (
        <Stack key={release.version} space="space.050">
          <Text>
            <Strong>{release.version}</Strong>{' '}
            <Lozenge appearance={VERDICT[release.verdict].appearance}>{VERDICT[release.verdict].label}</Lozenge>
          </Text>
          {release.reasons.map((reason) => <Text key={reason}>• {reason}</Text>)}
          {release.blockedByThisIssue && <Text><Strong>This issue is one of the blockers.</Strong></Text>}
        </Stack>
      ))}
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <Panel />
  </React.StrictMode>,
);
