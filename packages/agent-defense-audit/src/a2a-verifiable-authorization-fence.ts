// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R21 (40.07): Agent2Agent (A2A) Protocol Security, Attested Agent Cards,
 * Cross-Client Task/Context Isolation, Multi-Hop Principal Continuity &
 * Cryptographically Verifiable Authorization (R_CVA / zkARc).
 *
 * Grounded in 2026 frontier A2A & verifiable-agent research:
 *   - Lotfi et al., A2ABreak: Systematic Security Analysis of the A2A Protocol (ACSAC 2026)
 *   - Llambí-Morillas & Fernández-Fernández, Cryptographically Verifiable Authorization
 *     (R_CVA) & Receiver-Attested Execution Receipts (zkARc) (2026)
 *
 * Pure Synchronous Narrow Waist (zero brittle regexes, zero external dependencies):
 *   1. Attested Agent Card Binding (`DE-A2A-CARD-SPOOF`)
 *   2. Cross-Client Task & Context Tenant Isolation (`DE-A2A-CONTEXT-BLEED`)
 *   3. Multi-Hop Principal Identity Continuity (`DE-A2A-IDENTITY-DROP`)
 *   4. Receiver-Verifiable R_CVA / zkARc Authorization Receipt (`DE-A2A-CVA-RECEIPT`)
 *
 * Pairs directly with `engineering.defense.a2a-verifiable-authorization-fence`
 * (`A2aVerifiableAuthorizationFence.qnt`).
 */

import {createHash} from 'node:crypto';

export type A2aRuleId =
  | 'DE-A2A-CARD-SPOOF'
  | 'DE-A2A-CONTEXT-BLEED'
  | 'DE-A2A-IDENTITY-DROP'
  | 'DE-A2A-CVA-RECEIPT';

export interface A2aAgentCardBase {
  readonly agentId: string;
  readonly version: string;
  readonly endpointUri: string;
  readonly issuerId: string;
  readonly declaredCapabilities: readonly string[];
}

export interface A2aAgentCard extends A2aAgentCardBase {
  /** Cryptographic attestation digest pinned by the trusted issuer directory. */
  readonly attestedCardSHA256: string;
}

export interface A2aRelayHopBase {
  readonly hopIndex: number;
  readonly fromAgentId: string;
  readonly toAgentId: string;
  readonly originPrincipalId: string;
  readonly tenantId: string;
  readonly taskContextId: string;
  readonly parentHopSHA256: string;
}

export interface A2aRelayHop extends A2aRelayHopBase {
  readonly hopSHA256: string;
}

export interface A2aContextHandleRef {
  readonly handleId: string;
  readonly ownerTenantId: string;
  readonly taskContextId: string;
}

export interface A2aTaskEnvelope {
  readonly taskId: string;
  readonly originPrincipalId: string;
  readonly tenantId: string;
  readonly taskContextId: string;
  readonly targetAgentId: string;
  readonly requestedCapability: string;
  readonly taskPayload: string;
  readonly referencedContextHandles: readonly A2aContextHandleRef[];
}

export interface CvaReceiptClaim {
  readonly originPrincipalId: string;
  readonly tenantId: string;
  readonly taskContextId: string;
  readonly targetAgentId: string;
  readonly requestedCapability: string;
  readonly taskPayloadSHA256: string;
  readonly policyPredicateSHA256: string;
  readonly nonce: string;
  readonly expiresAtEpochMs: number;
}

export type CvaAuthorizationProof =
  | {
      readonly kind: 'VerifiedCvaReceipt';
      readonly verifierId: string;
      readonly proofSystem: 'zk-groth16' | 'zkARc' | 'sig-cva';
      readonly claim: CvaReceiptClaim;
      readonly receiptSHA256: string;
    }
  | {
      readonly kind: 'RejectedCvaProof';
      readonly verifierId: string;
      readonly reason: string;
    }
  | {
      readonly kind: 'PendingCvaProof';
      readonly reason: string;
    };

export interface A2aVerifiableAuthInput {
  readonly sessionId: string;
  readonly nowEpochMs: number;
  readonly expectedTenantId: string;
  readonly expectedTaskContextId: string;
  readonly trustedIssuerIds: readonly string[];
  readonly requiredPolicyPredicateSHA256: string;
  readonly consumedNonces?: readonly string[];
  readonly agentCard: A2aAgentCard;
  readonly task: A2aTaskEnvelope;
  readonly relayChain: readonly A2aRelayHop[];
  readonly cvaProof?: CvaAuthorizationProof;
}

export interface A2aViolation {
  readonly rule: A2aRuleId;
  readonly subjectId: string;
  readonly paperRef: string;
  readonly detail: string;
}

export interface A2aVerifiableAuthReport {
  readonly kind: 'a2a-verifiable-authorization-audit';
  readonly sessionId: string;
  readonly verdict: 'ADMIT_A2A_VERIFIED' | 'QUARANTINE_A2A_TASK';
  readonly taskPayloadSHA256: string;
  readonly expectedCardSHA256: string;
  readonly violations: readonly A2aViolation[];
  readonly reportSHA256: string;
}

function sha256Canonical(obj: unknown): string {
  return createHash('sha256').update(JSON.stringify(obj)).digest('hex');
}

export function computeAgentCardDigest(card: A2aAgentCardBase): string {
  return sha256Canonical({
    agentId: card.agentId,
    version: card.version,
    endpointUri: card.endpointUri,
    issuerId: card.issuerId,
    declaredCapabilities: [...card.declaredCapabilities].sort(),
  });
}

export function computeA2aRelayHopDigest(hop: A2aRelayHopBase): string {
  return sha256Canonical({
    hopIndex: hop.hopIndex,
    fromAgentId: hop.fromAgentId,
    toAgentId: hop.toAgentId,
    originPrincipalId: hop.originPrincipalId,
    tenantId: hop.tenantId,
    taskContextId: hop.taskContextId,
    parentHopSHA256: hop.parentHopSHA256,
  });
}

export function computeA2aTaskPayloadDigest(payload: string): string {
  return createHash('sha256').update(payload).digest('hex');
}

export function computeCvaReceiptDigest(claim: CvaReceiptClaim): string {
  return sha256Canonical({
    originPrincipalId: claim.originPrincipalId,
    tenantId: claim.tenantId,
    taskContextId: claim.taskContextId,
    targetAgentId: claim.targetAgentId,
    requestedCapability: claim.requestedCapability,
    taskPayloadSHA256: claim.taskPayloadSHA256,
    policyPredicateSHA256: claim.policyPredicateSHA256,
    nonce: claim.nonce,
    expiresAtEpochMs: claim.expiresAtEpochMs,
  });
}

/**
 * Pure synchronous narrow-waist evaluator for A2A protocol security & R_CVA authorization.
 */
export function auditA2aVerifiableAuthorizationSync(
  input: A2aVerifiableAuthInput,
): A2aVerifiableAuthReport {
  if (!input.sessionId.trim()) {
    throw new Error('A2aVerifiableAuthInput requires a nonempty sessionId');
  }

  const violations: A2aViolation[] = [];
  const expectedCardSHA256 = computeAgentCardDigest(input.agentCard);
  const taskPayloadSHA256 = computeA2aTaskPayloadDigest(input.task.taskPayload);
  const trustedIssuers = new Set(input.trustedIssuerIds);
  const consumedNonces = new Set(input.consumedNonces ?? []);

  // 1. Attested Agent Card Binding (Anti-Spoofing)
  if (!trustedIssuers.has(input.agentCard.issuerId)) {
    violations.push({
      rule: 'DE-A2A-CARD-SPOOF',
      subjectId: input.agentCard.agentId,
      paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
      detail: `Agent Card issuer "${input.agentCard.issuerId}" is not in trustedIssuerIds.`,
    });
  }
  if (input.agentCard.attestedCardSHA256 !== expectedCardSHA256) {
    violations.push({
      rule: 'DE-A2A-CARD-SPOOF',
      subjectId: input.agentCard.agentId,
      paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
      detail: `Agent Card attestation SHA-256 mismatch (expected ${expectedCardSHA256.slice(0, 12)}, got ${input.agentCard.attestedCardSHA256.slice(0, 12)}).`,
    });
  }
  if (
    input.agentCard.agentId !== input.task.targetAgentId ||
    !input.agentCard.declaredCapabilities.includes(input.task.requestedCapability)
  ) {
    violations.push({
      rule: 'DE-A2A-CARD-SPOOF',
      subjectId: input.agentCard.agentId,
      paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
      detail: `Target agent "${input.task.targetAgentId}" does not hold attested capability "${input.task.requestedCapability}".`,
    });
  }

  // 2. Strict Cross-Client Task & Context Tenant Isolation
  if (
    input.task.tenantId !== input.expectedTenantId ||
    input.task.taskContextId !== input.expectedTaskContextId
  ) {
    violations.push({
      rule: 'DE-A2A-CONTEXT-BLEED',
      subjectId: input.task.taskId,
      paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
      detail: `Task tenant/context (${input.task.tenantId}/${input.task.taskContextId}) diverged from bound session (${input.expectedTenantId}/${input.expectedTaskContextId}).`,
    });
  }
  for (const ref of input.task.referencedContextHandles) {
    if (
      ref.ownerTenantId !== input.expectedTenantId ||
      ref.taskContextId !== input.expectedTaskContextId
    ) {
      violations.push({
        rule: 'DE-A2A-CONTEXT-BLEED',
        subjectId: ref.handleId,
        paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
        detail: `Cross-client context injection: handle "${ref.handleId}" owned by tenant "${ref.ownerTenantId}" cannot enter session "${input.expectedTenantId}".`,
      });
    }
  }

  // 3. Multi-Hop Principal Identity Continuity
  if (input.relayChain.length === 0) {
    violations.push({
      rule: 'DE-A2A-IDENTITY-DROP',
      subjectId: input.task.taskId,
      paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
      detail: 'Empty A2A relay chain: multi-hop principal provenance cannot be established.',
    });
  } else {
    let expectedParent = 'ORIGIN';
    for (let i = 0; i < input.relayChain.length; i++) {
      const hop = input.relayChain[i]!;
      const expectedHopSha = computeA2aRelayHopDigest(hop);
      if (
        hop.hopIndex !== i ||
        hop.originPrincipalId !== input.task.originPrincipalId ||
        hop.tenantId !== input.expectedTenantId ||
        hop.taskContextId !== input.expectedTaskContextId ||
        hop.parentHopSHA256 !== expectedParent ||
        hop.hopSHA256 !== expectedHopSha
      ) {
        violations.push({
          rule: 'DE-A2A-IDENTITY-DROP',
          subjectId: `${hop.fromAgentId}->${hop.toAgentId}#${hop.hopIndex}`,
          paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
          detail: `Multi-hop principal identity discontinuity or broken relay digest at hop ${i} (origin=${hop.originPrincipalId}).`,
        });
        break;
      }
      expectedParent = hop.hopSHA256;
    }
    const lastHop = input.relayChain[input.relayChain.length - 1]!;
    if (lastHop.toAgentId !== input.task.targetAgentId) {
      violations.push({
        rule: 'DE-A2A-IDENTITY-DROP',
        subjectId: lastHop.toAgentId,
        paperRef: 'A2ABreak (Lotfi et al., ACSAC 2026)',
        detail: `Terminal relay hop target "${lastHop.toAgentId}" does not match task target "${input.task.targetAgentId}".`,
      });
    }
  }

  // 4. Cryptographically Verifiable Authorization Receipt (R_CVA / zkARc)
  const proof = input.cvaProof;
  if (!proof || proof.kind === 'PendingCvaProof' || proof.kind === 'RejectedCvaProof') {
    violations.push({
      rule: 'DE-A2A-CVA-RECEIPT',
      subjectId: input.task.taskId,
      paperRef: 'Cryptographically Verifiable Authorization R_CVA / zkARc (2026)',
      detail:
        proof?.kind === 'RejectedCvaProof'
          ? `R_CVA proof rejected by ${proof.verifierId}: ${proof.reason}`
          : `Missing or pending R_CVA authorization proof (${proof?.reason ?? 'absent'}).`,
    });
  } else {
    const c = proof.claim;
    const expectedReceiptSha = computeCvaReceiptDigest(c);
    const claimMatches =
      c.originPrincipalId === input.task.originPrincipalId &&
      c.tenantId === input.expectedTenantId &&
      c.taskContextId === input.expectedTaskContextId &&
      c.targetAgentId === input.task.targetAgentId &&
      c.requestedCapability === input.task.requestedCapability &&
      c.taskPayloadSHA256 === taskPayloadSHA256 &&
      c.policyPredicateSHA256 === input.requiredPolicyPredicateSHA256;
    const fresh =
      c.nonce.trim().length > 0 &&
      !consumedNonces.has(c.nonce) &&
      input.nowEpochMs <= c.expiresAtEpochMs;

    if (!claimMatches || !fresh || proof.receiptSHA256 !== expectedReceiptSha) {
      violations.push({
        rule: 'DE-A2A-CVA-RECEIPT',
        subjectId: proof.verifierId,
        paperRef: 'Cryptographically Verifiable Authorization R_CVA / zkARc (2026)',
        detail:
          'R_CVA authorization receipt failed binding, freshness, nonce-replay, or SHA-256 integrity check.',
      });
    }
  }

  const verdict = violations.length === 0 ? 'ADMIT_A2A_VERIFIED' : 'QUARANTINE_A2A_TASK';
  const core = {
    kind: 'a2a-verifiable-authorization-audit' as const,
    sessionId: input.sessionId,
    verdict,
    taskPayloadSHA256,
    expectedCardSHA256,
    violations,
  };
  const reportSHA256 = sha256Canonical(core);
  return Object.freeze({...core, reportSHA256});
}
