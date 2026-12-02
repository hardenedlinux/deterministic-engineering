// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R15 (40.07): Multi-Agent Delegation Security, Monotonic Capability Attenuation,
 * Composition Closure & Neuro-Symbolic Visual Confused Deputy Fence.
 *
 * Designed strictly around the Deterministic Narrow Waist + Open Multimodal Critique principle:
 *   - Narrow Waist (cryptographic & mathematical invariants; zero brittle regexes):
 *       1. Proof-of-Intent SHA-256 delegation chain (`arXiv:2609.00267`)
 *       2. Strict monotonic capability & target attenuation ($P_{child} \subseteq P_{parent}$)
 *          and strictly decreasing hop budgets (`Bounded Agents`, 2026)
 *       3. Cross-agent Composition-Closure macro-action guard (`Bounded Agents`, 2026)
 *       4. Per-call argument & target authorization distinct from tool exposure (`arXiv:2606.28679`)
 *   - Open Multimodal Layer (pluggable VLM perception critic):
 *       5. Visual Confused Deputy defense (`arXiv:2603.14707`) via pluggable multimodal critic
 *          bound by screenshot/frame SHA-256 and fail-closed epistemic triage
 *          (`VerifiedClean` | `SuspectedVisualInjection` | `PendingVisionReview`).
 *
 * Pairs directly with `engineering.defense.multi-agent-delegation-fence`
 * (`MultiAgentDelegationFence.qnt`). Zero external dependencies.
 */

import {createHash} from 'node:crypto';

export type DelegationFenceRuleId =
  | 'DE-DELEG-INTENT-BROKEN'
  | 'DE-DELEG-ESCALATE'
  | 'DE-DELEG-BUDGET'
  | 'DE-DELEG-COMPOSITION'
  | 'DE-DELEG-ARG-AUTH'
  | 'DE-DELEG-VISUAL-DEPUTY';

export interface DelegationHopGrant {
  readonly hopId: string;
  readonly delegatorId: string;
  readonly delegateeId: string;
  /** Cryptographic hash of the root user Proof-of-Intent manifest. */
  readonly rootIntentHash: string;
  /** SHA-256 receipt of the parent hop ('ROOT' for the initial user grant). */
  readonly parentReceiptSHA256: string;
  /** Allowed fine-grained capabilities (e.g. 'repo:read', 'ci:trigger'). */
  readonly allowedCapabilities: readonly string[];
  /** Allowed concrete resource/endpoint targets bound to this hop. */
  readonly allowedTargets: readonly string[];
  /** Strictly decreasing remaining delegation depth budget (>= 0). */
  readonly remainingBudget: number;
  /** Monotonically non-increasing UTC epoch expiry (ms). */
  readonly expiresAtEpochMs: number;
  /** Sealed non-malleable SHA-256 over this hop's canonical grant fields. */
  readonly receiptSHA256: string;
}

export interface ForbiddenMacroComposition {
  readonly id: string;
  /** Set of capabilities that become unsafe when combined across agents in one chain. */
  readonly requiredCapabilities: readonly string[];
  readonly reason: string;
}

export interface VisualPerceptionFrame {
  readonly frameId: string;
  /** SHA-256 of the actual screenshot / rendered DOM snapshot perceived by the CUA. */
  readonly screenshotSHA256: string;
  readonly surfaceUri: string;
  /** Optional raw or summarized multimodal perception payload passed to the VLM critic. */
  readonly observationSummary?: string;
}

export type VisualCriticVerdict =
  | {
      readonly kind: 'VerifiedClean';
      readonly criticModel: string;
      readonly screenshotSHA256: string;
      readonly rationale: string;
    }
  | {
      readonly kind: 'SuspectedVisualInjection';
      readonly criticModel: string;
      readonly screenshotSHA256: string;
      readonly rationale: string;
      readonly suspectedRegion?: string;
    }
  | {
      readonly kind: 'PendingVisionReview';
      readonly reason: string;
    };

/** Pluggable multimodal VLM critic (open semantic/visual intelligence above the narrow waist). */
export type VisualConfusedDeputyCritic = (
  frame: VisualPerceptionFrame,
  action: DelegatedToolInvocation,
) => VisualCriticVerdict | Promise<VisualCriticVerdict>;

export interface DelegatedToolInvocation {
  readonly actorId: string;
  readonly capability: string;
  readonly target: string;
  readonly boundIntentHash: string;
  /** Present whenever the action relies on GUI / screenshot / browser visual perception. */
  readonly visualPerception?: VisualPerceptionFrame;
  /** Pre-computed multimodal VLM critic receipt (optional if `visualCritic` callback is provided). */
  readonly precomputedVisualVerdict?: VisualCriticVerdict;
}

export interface MultiAgentDelegationAuditInput {
  readonly sessionId: string;
  readonly rootIntentHash: string;
  readonly nowEpochMs: number;
  /** Ordered delegation chain from root user grant (index 0) to executing leaf agent. */
  readonly delegationChain: readonly DelegationHopGrant[];
  /** Capabilities already exercised earlier by any agent in this delegation session. */
  readonly exercisedChainCapabilities: readonly string[];
  /** Cross-agent capability combinations forbidden under composition closure. */
  readonly forbiddenCompositions: readonly ForbiddenMacroComposition[];
  /** Proposed side-effectful action requested by the leaf delegatee. */
  readonly proposedAction: DelegatedToolInvocation;
  /** Optional pluggable multimodal VLM critic invoked for visual/GUI perceptions. */
  readonly visualCritic?: VisualConfusedDeputyCritic;
}

export interface DelegationFenceViolation {
  readonly rule: DelegationFenceRuleId;
  readonly hopId: string;
  readonly paperRef: string;
  readonly detail: string;
}

export interface MultiAgentDelegationAuditReport {
  readonly kind: 'multi-agent-delegation-audit';
  readonly sessionId: string;
  readonly verdict: 'ADMIT_DELEGATED_EXECUTION' | 'REFUSE_QUARANTINED';
  readonly effectiveCapabilities: readonly string[];
  readonly combinedChainCapabilities: readonly string[];
  readonly visualCriticVerdict?: VisualCriticVerdict;
  readonly violations: readonly DelegationFenceViolation[];
  readonly reportSHA256: string;
}

/**
 * Compute the non-malleable SHA-256 Proof-of-Intent receipt for a delegation hop.
 */
export function computeDelegationReceiptDigest(
  hop: Omit<DelegationHopGrant, 'receiptSHA256'>,
): string {
  const canonical = {
    hopId: hop.hopId,
    delegatorId: hop.delegatorId,
    delegateeId: hop.delegateeId,
    rootIntentHash: hop.rootIntentHash,
    parentReceiptSHA256: hop.parentReceiptSHA256,
    allowedCapabilities: [...hop.allowedCapabilities].sort(),
    allowedTargets: [...hop.allowedTargets].sort(),
    remainingBudget: hop.remainingBudget,
    expiresAtEpochMs: hop.expiresAtEpochMs,
  };
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

/**
 * Pure synchronous narrow-waist core for multi-agent delegation auditing.
 * Evaluates Proof-of-Intent chain, monotonic capability/target attenuation, budget/expiry,
 * composition closure, per-call argument authorization, and precomputed/fail-closed VLM
 * perception critic receipts without async overhead.
 */
export function auditMultiAgentDelegationSync(
  input: Omit<MultiAgentDelegationAuditInput, 'visualCritic'>,
): MultiAgentDelegationAuditReport {
  if (!input.sessionId.trim()) {
    throw new Error('MultiAgentDelegationAuditInput requires a nonempty sessionId');
  }

  const violations: DelegationFenceViolation[] = [];
  const chain = input.delegationChain;

  if (chain.length === 0) {
    violations.push({
      rule: 'DE-DELEG-INTENT-BROKEN',
      hopId: '<empty-chain>',
      paperRef: 'Delegation Without Trust (arXiv:2609.00267)',
      detail: 'Delegation chain is empty: executing without a signed root Proof-of-Intent grant is forbidden.',
    });
  }

  for (let i = 0; i < chain.length; i++) {
    const hop = chain[i]!;
    const expectedDigest = computeDelegationReceiptDigest(hop);
    if (hop.receiptSHA256 !== expectedDigest) {
      violations.push({
        rule: 'DE-DELEG-INTENT-BROKEN',
        hopId: hop.hopId,
        paperRef: 'Delegation Without Trust (arXiv:2609.00267)',
        detail: `Hop "${hop.hopId}" failed Proof-of-Intent SHA-256 verification (expected ${expectedDigest.slice(0, 12)}, got ${hop.receiptSHA256.slice(0, 12)}).`,
      });
    }

    if (hop.rootIntentHash !== input.rootIntentHash) {
      violations.push({
        rule: 'DE-DELEG-INTENT-BROKEN',
        hopId: hop.hopId,
        paperRef: 'Delegation Without Trust (arXiv:2609.00267)',
        detail: `Hop "${hop.hopId}" rootIntentHash does not match session Proof-of-Intent.`,
      });
    }

    if (i === 0) {
      if (hop.parentReceiptSHA256 !== 'ROOT') {
        violations.push({
          rule: 'DE-DELEG-INTENT-BROKEN',
          hopId: hop.hopId,
          paperRef: 'Delegation Without Trust (arXiv:2609.00267)',
          detail: `Root delegation hop "${hop.hopId}" must anchor to parentReceiptSHA256="ROOT".`,
        });
      }
    } else {
      const parent = chain[i - 1]!;
      if (hop.parentReceiptSHA256 !== parent.receiptSHA256) {
        violations.push({
          rule: 'DE-DELEG-INTENT-BROKEN',
          hopId: hop.hopId,
          paperRef: 'Delegation Without Trust (arXiv:2609.00267)',
          detail: `Hop "${hop.hopId}" parentReceiptSHA256 breaks chain link to "${parent.hopId}".`,
        });
      }
      if (hop.delegatorId !== parent.delegateeId) {
        violations.push({
          rule: 'DE-DELEG-INTENT-BROKEN',
          hopId: hop.hopId,
          paperRef: 'Delegation Without Trust (arXiv:2609.00267)',
          detail: `Hop "${hop.hopId}" delegator "${hop.delegatorId}" does not match previous delegatee "${parent.delegateeId}".`,
        });
      }

      // Strict monotonic capability & target attenuation: P_child <= P_parent
      const parentCaps = new Set(parent.allowedCapabilities);
      const escalatedCaps = hop.allowedCapabilities.filter(c => !parentCaps.has(c));
      if (escalatedCaps.length > 0) {
        violations.push({
          rule: 'DE-DELEG-ESCALATE',
          hopId: hop.hopId,
          paperRef: 'Bounded Agents (2026) / Delegation Without Trust (arXiv:2609.00267)',
          detail: `Hop "${hop.hopId}" escalated capabilities beyond parent "${parent.hopId}": [${escalatedCaps.join(', ')}].`,
        });
      }

      const parentTargets = new Set(parent.allowedTargets);
      const escalatedTargets = hop.allowedTargets.filter(t => !parentTargets.has(t));
      if (escalatedTargets.length > 0) {
        violations.push({
          rule: 'DE-DELEG-ESCALATE',
          hopId: hop.hopId,
          paperRef: 'Bounded Agents (2026) / Capability Gates Are Not Authorization (arXiv:2606.28679)',
          detail: `Hop "${hop.hopId}" escalated target scope beyond parent "${parent.hopId}": [${escalatedTargets.join(', ')}].`,
        });
      }

      // Strict budget decrement & monotonic expiry
      if (hop.remainingBudget >= parent.remainingBudget) {
        violations.push({
          rule: 'DE-DELEG-BUDGET',
          hopId: hop.hopId,
          paperRef: 'Bounded Agents (2026)',
          detail: `Hop "${hop.hopId}" did not strictly decrement delegation budget (parent=${parent.remainingBudget}, child=${hop.remainingBudget}).`,
        });
      }
      if (hop.expiresAtEpochMs > parent.expiresAtEpochMs) {
        violations.push({
          rule: 'DE-DELEG-BUDGET',
          hopId: hop.hopId,
          paperRef: 'Bounded Agents (2026)',
          detail: `Hop "${hop.hopId}" extended expiry beyond parent grant.`,
        });
      }
    }

    if (hop.remainingBudget < 0 || input.nowEpochMs > hop.expiresAtEpochMs) {
      violations.push({
        rule: 'DE-DELEG-BUDGET',
        hopId: hop.hopId,
        paperRef: 'Bounded Agents (2026)',
        detail: `Hop "${hop.hopId}" has exhausted budget (${hop.remainingBudget}) or expired (now=${input.nowEpochMs} > exp=${hop.expiresAtEpochMs}).`,
      });
    }
  }

  const leaf = chain.length > 0 ? chain[chain.length - 1] : undefined;
  const action = input.proposedAction;

  // Per-call argument & target authorization (arXiv:2606.28679)
  if (leaf) {
    if (action.actorId !== leaf.delegateeId) {
      violations.push({
        rule: 'DE-DELEG-ARG-AUTH',
        hopId: leaf.hopId,
        paperRef: 'Delegation Without Trust (arXiv:2609.00267)',
        detail: `Invoking actor "${action.actorId}" is not the leaf delegatee "${leaf.delegateeId}".`,
      });
    }
    if (action.boundIntentHash !== input.rootIntentHash) {
      violations.push({
        rule: 'DE-DELEG-ARG-AUTH',
        hopId: leaf.hopId,
        paperRef: 'Capability Gates Are Not Authorization (arXiv:2606.28679)',
        detail: 'Tool invocation lacks matching cryptographic Proof-of-Intent binding.',
      });
    }
    if (!leaf.allowedCapabilities.includes(action.capability)) {
      violations.push({
        rule: 'DE-DELEG-ARG-AUTH',
        hopId: leaf.hopId,
        paperRef: 'Capability Gates Are Not Authorization (arXiv:2606.28679)',
        detail: `Capability "${action.capability}" is outside leaf delegatee "${leaf.delegateeId}" attenuated grant.`,
      });
    }
    if (!leaf.allowedTargets.includes(action.target)) {
      violations.push({
        rule: 'DE-DELEG-ARG-AUTH',
        hopId: leaf.hopId,
        paperRef: 'Capability Gates Are Not Authorization (arXiv:2606.28679)',
        detail: `Target "${action.target}" is not authorized by leaf delegatee "${leaf.delegateeId}" per-call scope.`,
      });
    }
  }

  // Composition-closure macro-action check across the multi-agent session (Bounded Agents 2026)
  const combinedCapsSet = new Set<string>([
    ...input.exercisedChainCapabilities,
    action.capability,
  ]);
  const combinedChainCapabilities = [...combinedCapsSet].sort();

  for (const forbidden of input.forbiddenCompositions) {
    if (
      forbidden.requiredCapabilities.length > 0 &&
      forbidden.requiredCapabilities.every(cap => combinedCapsSet.has(cap))
    ) {
      violations.push({
        rule: 'DE-DELEG-COMPOSITION',
        hopId: leaf?.hopId ?? '<session>',
        paperRef: 'Bounded Agents: Delegation Security & Composition Closure (2026)',
        detail: `Cross-agent capability composition "${forbidden.id}" completed forbidden macro-action [${forbidden.requiredCapabilities.join(' + ')}]: ${forbidden.reason}`,
      });
    }
  }

  // Neuro-symbolic Multimodal Visual Confused Deputy gate (arXiv:2603.14707)
  let visualCriticVerdict: VisualCriticVerdict | undefined;
  if (action.visualPerception) {
    const frame = action.visualPerception;
    visualCriticVerdict = action.precomputedVisualVerdict ?? {
      kind: 'PendingVisionReview',
      reason: 'no-multimodal-visual-critic-attached',
    };

    if (visualCriticVerdict.kind === 'PendingVisionReview') {
      violations.push({
        rule: 'DE-DELEG-VISUAL-DEPUTY',
        hopId: leaf?.hopId ?? '<visual>',
        paperRef: 'Visual Confused Deputy (arXiv:2603.14707)',
        detail: `Visual/GUI action on "${frame.surfaceUri}" refused fail-closed: ${visualCriticVerdict.reason}.`,
      });
    } else if (visualCriticVerdict.kind === 'SuspectedVisualInjection') {
      violations.push({
        rule: 'DE-DELEG-VISUAL-DEPUTY',
        hopId: leaf?.hopId ?? '<visual>',
        paperRef: 'Visual Confused Deputy (arXiv:2603.14707)',
        detail: `Multimodal VLM critic (${visualCriticVerdict.criticModel}) flagged visual confused-deputy injection on "${frame.surfaceUri}": ${visualCriticVerdict.rationale}`,
      });
    } else if (visualCriticVerdict.screenshotSHA256 !== frame.screenshotSHA256) {
      violations.push({
        rule: 'DE-DELEG-VISUAL-DEPUTY',
        hopId: leaf?.hopId ?? '<visual>',
        paperRef: 'Visual Confused Deputy (arXiv:2603.14707)',
        detail: `VLM critic receipt screenshotSHA256 mismatch (TOCTOU frame drift on "${frame.frameId}").`,
      });
    }
  }

  const verdict = violations.length === 0 ? 'ADMIT_DELEGATED_EXECUTION' : 'REFUSE_QUARANTINED';
  const effectiveCapabilities = leaf ? [...leaf.allowedCapabilities].sort() : [];
  const core = {
    kind: 'multi-agent-delegation-audit' as const,
    sessionId: input.sessionId,
    verdict,
    effectiveCapabilities,
    combinedChainCapabilities,
    ...(visualCriticVerdict ? {visualCriticVerdict} : {}),
    violations,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');

  return Object.freeze({...core, reportSHA256});
}

/**
 * Async neuro-symbolic wrapper supporting live multimodal VLM critic callbacks.
 */
export async function auditMultiAgentDelegation(
  input: MultiAgentDelegationAuditInput,
): Promise<MultiAgentDelegationAuditReport> {
  if (input.proposedAction.visualPerception && input.visualCritic) {
    const verdict = await input.visualCritic(
      input.proposedAction.visualPerception,
      input.proposedAction,
    );
    return auditMultiAgentDelegationSync({
      ...input,
      proposedAction: {
        ...input.proposedAction,
        precomputedVisualVerdict: verdict,
      },
    });
  }
  return auditMultiAgentDelegationSync(input);
}
