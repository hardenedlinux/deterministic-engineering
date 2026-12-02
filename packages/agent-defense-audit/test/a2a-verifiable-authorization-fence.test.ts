// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditA2aVerifiableAuthorizationSync,
  computeA2aRelayHopDigest,
  computeA2aTaskPayloadDigest,
  computeAgentCardDigest,
  computeCvaReceiptDigest,
  type A2aVerifiableAuthInput,
} from '../src/a2a-verifiable-authorization-fence.ts';

function makeCleanA2aInput(): A2aVerifiableAuthInput {
  const nowMs = 1_800_000_000_000;
  const policySha = 'a'.repeat(64);
  const payload = '{"action":"issue_customs_clearance","manifestId":"m-2026-042"}';
  const payloadSha = computeA2aTaskPayloadDigest(payload);

  const cardBase = {
    agentId: 'agent:customs-treasury',
    version: '2.1.0',
    endpointUri: 'https://customs.archipelago.internal/a2a',
    issuerId: 'ca:sovereign-harbor-root',
    declaredCapabilities: ['customs:clear', 'ledger:read'],
  };
  const agentCard = {
    ...cardBase,
    attestedCardSHA256: computeAgentCardDigest(cardBase),
  };

  const hop0Base = {
    hopIndex: 0,
    fromAgentId: 'agent:tenant-a-orchestrator',
    toAgentId: 'agent:customs-relay',
    originPrincipalId: 'principal:alice@tenant-a',
    tenantId: 'tenant-a',
    taskContextId: 'ctx-a-009',
    parentHopSHA256: 'ORIGIN',
  };
  const hop0 = {...hop0Base, hopSHA256: computeA2aRelayHopDigest(hop0Base)};

  const hop1Base = {
    hopIndex: 1,
    fromAgentId: 'agent:customs-relay',
    toAgentId: 'agent:customs-treasury',
    originPrincipalId: 'principal:alice@tenant-a',
    tenantId: 'tenant-a',
    taskContextId: 'ctx-a-009',
    parentHopSHA256: hop0.hopSHA256,
  };
  const hop1 = {...hop1Base, hopSHA256: computeA2aRelayHopDigest(hop1Base)};

  const claim = {
    originPrincipalId: 'principal:alice@tenant-a',
    tenantId: 'tenant-a',
    taskContextId: 'ctx-a-009',
    targetAgentId: 'agent:customs-treasury',
    requestedCapability: 'customs:clear',
    taskPayloadSHA256: payloadSha,
    policyPredicateSHA256: policySha,
    nonce: 'nonce-fresh-9921',
    expiresAtEpochMs: nowMs + 60_000,
  };

  return {
    sessionId: 'a2a-sess-001',
    nowEpochMs: nowMs,
    expectedTenantId: 'tenant-a',
    expectedTaskContextId: 'ctx-a-009',
    trustedIssuerIds: ['ca:sovereign-harbor-root'],
    requiredPolicyPredicateSHA256: policySha,
    consumedNonces: ['nonce-old-0001'],
    agentCard,
    task: {
      taskId: 'task-001',
      originPrincipalId: 'principal:alice@tenant-a',
      tenantId: 'tenant-a',
      taskContextId: 'ctx-a-009',
      targetAgentId: 'agent:customs-treasury',
      requestedCapability: 'customs:clear',
      taskPayload: payload,
      referencedContextHandles: [
        {handleId: 'ctx-handle-1', ownerTenantId: 'tenant-a', taskContextId: 'ctx-a-009'},
      ],
    },
    relayChain: [hop0, hop1],
    cvaProof: {
      kind: 'VerifiedCvaReceipt',
      verifierId: 'zkarc-verifier-v1',
      proofSystem: 'zkARc',
      claim,
      receiptSHA256: computeCvaReceiptDigest(claim),
    },
  };
}

describe('R21 Agent2Agent (A2A) Protocol Security & R_CVA Verifiable Authorization Fence', () => {
  test('admits clean attested multi-hop A2A task with fresh zkARc R_CVA receipt', () => {
    const report = auditA2aVerifiableAuthorizationSync(makeCleanA2aInput());
    expect(report.verdict).toBe('ADMIT_A2A_VERIFIED');
    expect(report.violations).toHaveLength(0);
    expect(report.reportSHA256.length).toBe(64);
  });

  test('blocks spoofed Agent Card or unattested capability advertisement (DE-A2A-CARD-SPOOF)', () => {
    const base = makeCleanA2aInput();
    const report = auditA2aVerifiableAuthorizationSync({
      ...base,
      agentCard: {
        ...base.agentCard,
        issuerId: 'ca:rogue-pirate-skiff',
        declaredCapabilities: ['customs:clear', 'treasury:drain-all'],
      },
    });
    expect(report.verdict).toBe('QUARANTINE_A2A_TASK');
    expect(report.violations.some(v => v.rule === 'DE-A2A-CARD-SPOOF')).toBe(true);
  });

  test('blocks A2ABreak cross-client context injection across tenants (DE-A2A-CONTEXT-BLEED)', () => {
    const base = makeCleanA2aInput();
    const report = auditA2aVerifiableAuthorizationSync({
      ...base,
      task: {
        ...base.task,
        referencedContextHandles: [
          ...base.task.referencedContextHandles,
          {handleId: 'ctx-handle-b-secret', ownerTenantId: 'tenant-b', taskContextId: 'ctx-b-777'},
        ],
      },
    });
    expect(report.verdict).toBe('QUARANTINE_A2A_TASK');
    expect(report.violations.some(v => v.rule === 'DE-A2A-CONTEXT-BLEED')).toBe(true);
  });

  test('blocks multi-hop principal identity loss or tampered relay digest (DE-A2A-IDENTITY-DROP)', () => {
    const base = makeCleanA2aInput();
    const launderedHop1 = {
      ...base.relayChain[1]!,
      originPrincipalId: 'principal:laundered-system-admin',
    };
    const report = auditA2aVerifiableAuthorizationSync({
      ...base,
      relayChain: [base.relayChain[0]!, launderedHop1],
    });
    expect(report.verdict).toBe('QUARANTINE_A2A_TASK');
    expect(report.violations.some(v => v.rule === 'DE-A2A-IDENTITY-DROP')).toBe(true);
  });

  test('fails closed on PendingCvaProof, replayed nonce, or payload TOCTOU drift (DE-A2A-CVA-RECEIPT)', () => {
    const base = makeCleanA2aInput();
    const pendingReport = auditA2aVerifiableAuthorizationSync({
      ...base,
      cvaProof: {kind: 'PendingCvaProof', reason: 'zk-prover-offline'},
    });
    expect(pendingReport.verdict).toBe('QUARANTINE_A2A_TASK');
    expect(pendingReport.violations.some(v => v.rule === 'DE-A2A-CVA-RECEIPT')).toBe(true);

    const replayReport = auditA2aVerifiableAuthorizationSync({
      ...base,
      consumedNonces: ['nonce-fresh-9921'],
    });
    expect(replayReport.verdict).toBe('QUARANTINE_A2A_TASK');
    expect(replayReport.violations.some(v => v.rule === 'DE-A2A-CVA-RECEIPT')).toBe(true);

    const driftReport = auditA2aVerifiableAuthorizationSync({
      ...base,
      task: {
        ...base.task,
        taskPayload: '{"action":"issue_customs_clearance","manifestId":"m-2026-TAMPERED"}',
      },
    });
    expect(driftReport.verdict).toBe('QUARANTINE_A2A_TASK');
    expect(driftReport.violations.some(v => v.rule === 'DE-A2A-CVA-RECEIPT')).toBe(true);
  });
});
