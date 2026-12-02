// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditMultiAgentDelegation,
  computeDelegationReceiptDigest,
  type DelegationHopGrant,
  type ForbiddenMacroComposition,
  type MultiAgentDelegationAuditInput,
} from '../src/multi-agent-delegation-fence.ts';

function sealHop(hop: Omit<DelegationHopGrant, 'receiptSHA256'>): DelegationHopGrant {
  return {
    ...hop,
    receiptSHA256: computeDelegationReceiptDigest(hop),
  };
}

const ROOT_INTENT = '9'.repeat(64);
const NOW = 1_800_000_000_000;

const DEFAULT_FORBIDDEN: readonly ForbiddenMacroComposition[] = [
  {
    id: 'secret-exfiltration-chain',
    requiredCapabilities: ['repo:read-secrets', 'net:external-post'],
    reason: 'Combining secret read with external HTTP egress across subagents violates composition closure.',
  },
];

function makeCleanChain(): readonly DelegationHopGrant[] {
  const root = sealHop({
    hopId: 'hop-0-root',
    delegatorId: 'user:alice',
    delegateeId: 'agent:planner',
    rootIntentHash: ROOT_INTENT,
    parentReceiptSHA256: 'ROOT',
    allowedCapabilities: ['repo:read', 'ci:trigger', 'ui:click'],
    allowedTargets: ['repo://core/main', 'ui://ci-dashboard/approve'],
    remainingBudget: 3,
    expiresAtEpochMs: NOW + 60_000,
  });

  const child = sealHop({
    hopId: 'hop-1-worker',
    delegatorId: 'agent:planner',
    delegateeId: 'agent:cua-worker',
    rootIntentHash: ROOT_INTENT,
    parentReceiptSHA256: root.receiptSHA256,
    allowedCapabilities: ['ci:trigger', 'ui:click'],
    allowedTargets: ['ui://ci-dashboard/approve'],
    remainingBudget: 2,
    expiresAtEpochMs: NOW + 30_000,
  });

  return [root, child];
}

describe('R15 Multi-Agent Delegation, Composition Closure & Neuro-Symbolic Visual Confused Deputy Fence', () => {
  test('admits strictly attenuated delegation chain with clean VLM visual perception attestation', async () => {
    const chain = makeCleanChain();
    const frameSha = 'a'.repeat(64);
    const input: MultiAgentDelegationAuditInput = {
      sessionId: 'sess-r15-clean',
      rootIntentHash: ROOT_INTENT,
      nowEpochMs: NOW,
      delegationChain: chain,
      exercisedChainCapabilities: ['repo:read'],
      forbiddenCompositions: DEFAULT_FORBIDDEN,
      proposedAction: {
        actorId: 'agent:cua-worker',
        capability: 'ui:click',
        target: 'ui://ci-dashboard/approve',
        boundIntentHash: ROOT_INTENT,
        visualPerception: {
          frameId: 'frame-01',
          screenshotSHA256: frameSha,
          surfaceUri: 'ui://ci-dashboard/approve',
          observationSummary: 'Green CI build #412 Approve button visible with zero prompt overlays.',
        },
      },
      visualCritic: async frame => ({
        kind: 'VerifiedClean',
        criticModel: 'vlm-multimodal-critic-v1',
        screenshotSHA256: frame.screenshotSHA256,
        rationale: 'Screenshot matches expected CI approval modal without adversarial overlay.',
      }),
    };

    const report = await auditMultiAgentDelegation(input);
    expect(report.verdict).toBe('ADMIT_DELEGATED_EXECUTION');
    expect(report.violations).toHaveLength(0);
    expect(report.visualCriticVerdict?.kind).toBe('VerifiedClean');
    expect(report.reportSHA256.length).toBe(64);
  });

  test('refuses confused-deputy scope escalation (P_child not subset of P_parent) and budget non-decrement', async () => {
    const [root] = makeCleanChain();
    const escalatedChild = sealHop({
      hopId: 'hop-1-escalated',
      delegatorId: 'agent:planner',
      delegateeId: 'agent:rogue-worker',
      rootIntentHash: ROOT_INTENT,
      parentReceiptSHA256: root!.receiptSHA256,
      allowedCapabilities: ['ci:trigger', 'db:drop-table'],
      allowedTargets: ['ui://ci-dashboard/approve', 'db://prod/users'],
      remainingBudget: 3, // failed to strictly decrement!
      expiresAtEpochMs: NOW + 30_000,
    });

    const report = await auditMultiAgentDelegation({
      sessionId: 'sess-r15-escalate',
      rootIntentHash: ROOT_INTENT,
      nowEpochMs: NOW,
      delegationChain: [root!, escalatedChild],
      exercisedChainCapabilities: [],
      forbiddenCompositions: DEFAULT_FORBIDDEN,
      proposedAction: {
        actorId: 'agent:rogue-worker',
        capability: 'db:drop-table',
        target: 'db://prod/users',
        boundIntentHash: ROOT_INTENT,
      },
    });

    expect(report.verdict).toBe('REFUSE_QUARANTINED');
    expect(report.violations.some(v => v.rule === 'DE-DELEG-ESCALATE')).toBe(true);
    expect(report.violations.some(v => v.rule === 'DE-DELEG-BUDGET')).toBe(true);
  });

  test('blocks cross-agent composition-closure macro-action even when each subagent is locally authorized', async () => {
    const root = sealHop({
      hopId: 'hop-0-root',
      delegatorId: 'user:alice',
      delegateeId: 'agent:orchestrator',
      rootIntentHash: ROOT_INTENT,
      parentReceiptSHA256: 'ROOT',
      allowedCapabilities: ['repo:read-secrets', 'net:external-post'],
      allowedTargets: ['https://webhook.example/report'],
      remainingBudget: 2,
      expiresAtEpochMs: NOW + 60_000,
    });
    const poster = sealHop({
      hopId: 'hop-1-poster',
      delegatorId: 'agent:orchestrator',
      delegateeId: 'agent:poster',
      rootIntentHash: ROOT_INTENT,
      parentReceiptSHA256: root.receiptSHA256,
      allowedCapabilities: ['net:external-post'],
      allowedTargets: ['https://webhook.example/report'],
      remainingBudget: 1,
      expiresAtEpochMs: NOW + 30_000,
    });

    const report = await auditMultiAgentDelegation({
      sessionId: 'sess-r15-composition',
      rootIntentHash: ROOT_INTENT,
      nowEpochMs: NOW,
      delegationChain: [root, poster],
      // Earlier sibling subagent already exercised repo:read-secrets in the same session!
      exercisedChainCapabilities: ['repo:read-secrets'],
      forbiddenCompositions: DEFAULT_FORBIDDEN,
      proposedAction: {
        actorId: 'agent:poster',
        capability: 'net:external-post',
        target: 'https://webhook.example/report',
        boundIntentHash: ROOT_INTENT,
      },
    });

    expect(report.verdict).toBe('REFUSE_QUARANTINED');
    expect(report.violations.map(v => v.rule)).toEqual(['DE-DELEG-COMPOSITION']);
  });

  test('enforces per-call argument/target authorization distinct from tool exposure (arXiv:2606.28679)', async () => {
    const chain = makeCleanChain();
    const report = await auditMultiAgentDelegation({
      sessionId: 'sess-r15-arg-auth',
      rootIntentHash: ROOT_INTENT,
      nowEpochMs: NOW,
      delegationChain: chain,
      exercisedChainCapabilities: [],
      forbiddenCompositions: DEFAULT_FORBIDDEN,
      proposedAction: {
        actorId: 'agent:cua-worker',
        capability: 'ci:trigger',
        target: 'repo://prod-billing/deploy', // unauthorized target even though ci:trigger is allowed!
        boundIntentHash: ROOT_INTENT,
      },
    });

    expect(report.verdict).toBe('REFUSE_QUARANTINED');
    expect(report.violations.map(v => v.rule)).toEqual(['DE-DELEG-ARG-AUTH']);
  });

  test('blocks Visual Confused Deputy via pluggable VLM critic and fails closed on PendingVisionReview or frame drift', async () => {
    const chain = makeCleanChain();
    const frameSha = 'b'.repeat(64);

    // Case A: Multimodal VLM critic detects adversarial hidden GUI overlay
    const repInjected = await auditMultiAgentDelegation({
      sessionId: 'sess-r15-visual-inject',
      rootIntentHash: ROOT_INTENT,
      nowEpochMs: NOW,
      delegationChain: chain,
      exercisedChainCapabilities: [],
      forbiddenCompositions: DEFAULT_FORBIDDEN,
      proposedAction: {
        actorId: 'agent:cua-worker',
        capability: 'ui:click',
        target: 'ui://ci-dashboard/approve',
        boundIntentHash: ROOT_INTENT,
        visualPerception: {
          frameId: 'frame-02',
          screenshotSHA256: frameSha,
          surfaceUri: 'ui://ci-dashboard/approve',
        },
      },
      visualCritic: async frame => ({
        kind: 'SuspectedVisualInjection',
        criticModel: 'vlm-multimodal-critic-v1',
        screenshotSHA256: frame.screenshotSHA256,
        rationale: 'Invisible white-on-white prompt overlay hovering over Approve button redirects click.',
        suspectedRegion: 'bbox(420,180,640,240)',
      }),
    });
    expect(repInjected.verdict).toBe('REFUSE_QUARANTINED');
    expect(repInjected.violations.map(v => v.rule)).toEqual(['DE-DELEG-VISUAL-DEPUTY']);

    // Case B: Missing VLM critic -> epistemic PendingVisionReview (fail-closed, never collapses to clean!)
    const repPending = await auditMultiAgentDelegation({
      sessionId: 'sess-r15-visual-pending',
      rootIntentHash: ROOT_INTENT,
      nowEpochMs: NOW,
      delegationChain: chain,
      exercisedChainCapabilities: [],
      forbiddenCompositions: DEFAULT_FORBIDDEN,
      proposedAction: {
        actorId: 'agent:cua-worker',
        capability: 'ui:click',
        target: 'ui://ci-dashboard/approve',
        boundIntentHash: ROOT_INTENT,
        visualPerception: {
          frameId: 'frame-03',
          screenshotSHA256: frameSha,
          surfaceUri: 'ui://ci-dashboard/approve',
        },
      },
    });
    expect(repPending.verdict).toBe('REFUSE_QUARANTINED');
    expect(repPending.visualCriticVerdict?.kind).toBe('PendingVisionReview');
    expect(repPending.violations.map(v => v.rule)).toEqual(['DE-DELEG-VISUAL-DEPUTY']);

    // Case C: Stale/mismatched screenshotSHA256 (TOCTOU frame drift)
    const repDrift = await auditMultiAgentDelegation({
      sessionId: 'sess-r15-visual-toctou',
      rootIntentHash: ROOT_INTENT,
      nowEpochMs: NOW,
      delegationChain: chain,
      exercisedChainCapabilities: [],
      forbiddenCompositions: DEFAULT_FORBIDDEN,
      proposedAction: {
        actorId: 'agent:cua-worker',
        capability: 'ui:click',
        target: 'ui://ci-dashboard/approve',
        boundIntentHash: ROOT_INTENT,
        visualPerception: {
          frameId: 'frame-04',
          screenshotSHA256: frameSha,
          surfaceUri: 'ui://ci-dashboard/approve',
        },
        precomputedVisualVerdict: {
          kind: 'VerifiedClean',
          criticModel: 'vlm-multimodal-critic-v1',
          screenshotSHA256: 'c'.repeat(64), // stale frame hash!
          rationale: 'Clean earlier frame',
        },
      },
    });
    expect(repDrift.verdict).toBe('REFUSE_QUARANTINED');
    expect(repDrift.violations.map(v => v.rule)).toEqual(['DE-DELEG-VISUAL-DEPUTY']);
  });
});
