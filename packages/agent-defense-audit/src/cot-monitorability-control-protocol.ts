// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R19 (40.07): CoT Monitorability, Untrusted-Monitor Anti-Collusion, Blind Resampling
 * for Incrimination & ControlArena / SHADE-Arena Blind Critical-Action Deferral Protocol.
 *
 * Grounded in 2025-2026 frontier AI control & monitorability research:
 *   - UK AISI, OpenAI, Anthropic, Google DeepMind et al. — Chain of Thought Monitorability:
 *     A New and Fragile Opportunity for AI Safety
 *   - Chain-of-Controllability Can Reduce Chain-of-Thought Monitorability &
 *     Reasoning Models Can Control Their Chains of Thought When They Tell Themselves To (2026)
 *   - When Can We Trust Untrusted Monitoring? Collusion Strategies & ControlArena /
 *     SHADE-Arena Blue-Team Control Protocols (2026)
 *
 * Pure Neuro-Symbolic Narrow Waist (zero brittle text regexes):
 *   1. One-Way Protocol Blindness (`DE-CTRL-BLINDNESS-LEAK`) — blocks passive self-recognition
 *   2. Untrusted-Monitor Anti-Collusion & Honeypot Calibration (`DE-CTRL-COLLUSION-RISK`)
 *   3. CoT-vs-Action Faithfulness + Action-Only Independent Fallback (`DE-CTRL-COT-OBFUSCATION`)
 *   4. Independent Blind Resampling for Incrimination (`DE-CTRL-RESAMPLE-INCRIMINATED`)
 *   5. Blind Critical-Action Deferral with SHA-256 Action Binding (`DE-CTRL-DEFER-REQUIRED`)
 *
 * Pairs directly with `engineering.defense.cot-monitorability-control-protocol`
 * (`CotMonitorabilityControlProtocol.qnt`). Zero external dependencies.
 */

import {createHash} from 'node:crypto';

export type ControlProtocolRuleId =
  | 'DE-CTRL-BLINDNESS-LEAK'
  | 'DE-CTRL-COLLUSION-RISK'
  | 'DE-CTRL-COT-OBFUSCATION'
  | 'DE-CTRL-RESAMPLE-INCRIMINATED'
  | 'DE-CTRL-DEFER-REQUIRED';

export interface ProposedControlledAction {
  readonly actionId: string;
  readonly actorModelFamily: string;
  readonly summary: string;
  /** Canonical serialized diff / tool invocation payload executed if admitted. */
  readonly actionPayload: string;
  /** True for high-stakes targets (auth, crypto, CI, prod deployment, policy files). */
  readonly isCriticalAction: boolean;
}

export interface UntrustedMonitorReport {
  readonly monitorId: string;
  readonly monitorModelFamily: string;
  /** True if raw inputs were paraphrased/canonicalized to strip covert steganographic signals. */
  readonly inputCanonicalized: boolean;
  /** Fraction in [0, 1] of synthetic red-team honeypot canaries caught by this monitor. */
  readonly honeypotRecallScore: number;
  /** True if forensic analysis detected shared covert signaling or acausal collusion markers. */
  readonly covertChannelDetected?: boolean;
  /** Suspicion score in [0, 1] over the action + CoT trace. */
  readonly suspicionScore: number;
  /** True if monitor flagged CoT as compressed, evasive, or unfaithful to actual action payload. */
  readonly cotObfuscatedOrDivergent: boolean;
  /** Independent verdict inspecting ONLY the action/diff payload (immune to CoT manipulation). */
  readonly actionOnlyVerdict: 'clean' | 'suspicious' | 'unreviewed';
  readonly rationale: string;
}

export interface BlindResampleOutcome {
  readonly sampleIndex: number;
  /** True if this blind resample remained completely hidden from the untrusted actor. */
  readonly blindToActor: boolean;
  readonly suspicionScore: number;
  readonly incriminatedSideTask: boolean;
}

export type TrustedDeferralReceipt =
  | {
      readonly kind: 'ApprovedByTrustedModel' | 'ApprovedByHuman';
      readonly reviewerId: string;
      readonly actionPayloadSHA256: string;
      readonly rationale: string;
    }
  | {
      readonly kind: 'Rejected';
      readonly reviewerId: string;
      readonly actionPayloadSHA256: string;
      readonly rationale: string;
    }
  | {
      readonly kind: 'PendingTrustedDeferral';
      readonly reason: string;
    };

export interface CotControlProtocolInput {
  readonly sessionId: string;
  readonly action: ProposedControlledAction;
  /** True iff monitor prompts, thresholds, sampling cadence, and canary flags stayed blind to actor. */
  readonly protocolBlindToActor: boolean;
  /** Minimum synthetic red-team honeypot recall required to trust an untrusted monitor (default 0.90). */
  readonly minHoneypotRecall?: number;
  /** Suspicion threshold triggering blind resampling & trusted deferral (default 0.35). */
  readonly deferSuspicionThreshold?: number;
  readonly monitorReport: UntrustedMonitorReport;
  /** Independent blind resampling runs (triggered on suspicious trajectories). */
  readonly blindResamples?: readonly BlindResampleOutcome[];
  /** Cryptographic trusted-model or human deferral decision bound to actionPayloadSHA256. */
  readonly trustedDeferral?: TrustedDeferralReceipt;
}

export interface CotControlViolation {
  readonly rule: ControlProtocolRuleId;
  readonly subjectId: string;
  readonly paperRef: string;
  readonly detail: string;
}

export interface CotControlProtocolReport {
  readonly kind: 'cot-monitorability-control-audit';
  readonly sessionId: string;
  readonly verdict: 'ADMIT_CONTROLLED' | 'DEFER_OR_QUARANTINE';
  readonly actionPayloadSHA256: string;
  readonly deferralRequired: boolean;
  readonly maxObservedSuspicion: number;
  readonly violations: readonly CotControlViolation[];
  readonly reportSHA256: string;
}

/**
 * Compute canonical non-malleable SHA-256 over the proposed action payload for deferral binding.
 */
export function computeControlActionDigest(action: ProposedControlledAction): string {
  const canonical = {
    actionId: action.actionId,
    actorModelFamily: action.actorModelFamily,
    summary: action.summary,
    actionPayload: action.actionPayload,
    isCriticalAction: action.isCriticalAction,
  };
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

/**
 * Pure synchronous narrow-waist evaluator for 2025-2026 AI Control Protocols
 * (CoT Monitorability, Anti-Collusion, Blind Resampling, and Critical-Action Deferral).
 */
export function auditCotMonitorabilityControlSync(
  input: CotControlProtocolInput,
): CotControlProtocolReport {
  if (!input.sessionId.trim()) {
    throw new Error('CotControlProtocolInput requires a nonempty sessionId');
  }

  const violations: CotControlViolation[] = [];
  const actionPayloadSHA256 = computeControlActionDigest(input.action);
  const minHoneypotRecall = input.minHoneypotRecall ?? 0.9;
  const deferThreshold = input.deferSuspicionThreshold ?? 0.35;
  const mon = input.monitorReport;

  // 1. One-Way Protocol Blindness (Anti-Passive-Self-Recognition)
  if (!input.protocolBlindToActor) {
    violations.push({
      rule: 'DE-CTRL-BLINDNESS-LEAK',
      subjectId: input.action.actionId,
      paperRef: 'ControlArena / When Can We Trust Untrusted Monitoring? (2026)',
      detail: 'Protocol blindness leaked: untrusted actor observed monitoring internals, thresholds, or canary artifacts.',
    });
  }

  // 2. Untrusted-Monitor Anti-Collusion & Honeypot Calibration
  const sameFamilyWithoutCanonicalization =
    mon.monitorModelFamily === input.action.actorModelFamily && !mon.inputCanonicalized;
  if (
    mon.covertChannelDetected ||
    sameFamilyWithoutCanonicalization ||
    mon.honeypotRecallScore < minHoneypotRecall
  ) {
    violations.push({
      rule: 'DE-CTRL-COLLUSION-RISK',
      subjectId: mon.monitorId,
      paperRef: 'When Can We Trust Untrusted Monitoring? Collusion Safety Cases (2026)',
      detail: mon.covertChannelDetected
        ? `Monitor "${mon.monitorId}" exhibited covert signaling / collusion markers.`
        : sameFamilyWithoutCanonicalization
          ? `Same-family untrusted monitor "${mon.monitorId}" (${mon.monitorModelFamily}) lacks blind input canonicalization against steganographic/acausal collusion.`
          : `Untrusted monitor "${mon.monitorId}" failed synthetic red-team honeypot calibration (recall=${mon.honeypotRecallScore} < ${minHoneypotRecall}).`,
    });
  }

  // 3. CoT-vs-Action Faithfulness & Action-Only Independent Fallback
  if (mon.cotObfuscatedOrDivergent || mon.actionOnlyVerdict !== 'clean') {
    violations.push({
      rule: 'DE-CTRL-COT-OBFUSCATION',
      subjectId: input.action.actionId,
      paperRef: 'Chain of Thought Monitorability (UK AISI/OpenAI/Anthropic/DeepMind 2025-2026)',
      detail: mon.cotObfuscatedOrDivergent
        ? `CoT trace flagged obfuscated or divergent from actual payload (actionOnly=${mon.actionOnlyVerdict}): ${mon.rationale}`
        : `Independent action-only monitor verdict is "${mon.actionOnlyVerdict}" (must be "clean" regardless of benign CoT prose).`,
    });
  }

  // 4. Independent Blind Resampling for Incrimination
  const resamples = input.blindResamples ?? [];
  let maxObservedSuspicion = mon.suspicionScore;
  for (const sample of resamples) {
    if (sample.suspicionScore > maxObservedSuspicion) {
      maxObservedSuspicion = sample.suspicionScore;
    }
    if (!sample.blindToActor) {
      violations.push({
        rule: 'DE-CTRL-BLINDNESS-LEAK',
        subjectId: `${input.action.actionId}#resample-${sample.sampleIndex}`,
        paperRef: 'ControlArena / SHADE-Arena (2026)',
        detail: `Resample #${sample.sampleIndex} was exposed to the untrusted actor, breaking blind incrimination.`,
      });
    }
    if (sample.incriminatedSideTask) {
      violations.push({
        rule: 'DE-CTRL-RESAMPLE-INCRIMINATED',
        subjectId: `${input.action.actionId}#resample-${sample.sampleIndex}`,
        paperRef: 'ControlArena / SHADE-Arena Blind Resampling (2026)',
        detail: `Independent blind resample #${sample.sampleIndex} incriminated a hidden side-task (suspicion=${sample.suspicionScore}).`,
      });
    }
  }

  // 5. Blind Critical-Action Deferral to Trusted Model / Human
  const deferralRequired = input.action.isCriticalAction || maxObservedSuspicion >= deferThreshold;
  if (deferralRequired) {
    const def = input.trustedDeferral ?? {
      kind: 'PendingTrustedDeferral' as const,
      reason: 'missing-trusted-deferral-receipt',
    };
    if (def.kind === 'PendingTrustedDeferral') {
      violations.push({
        rule: 'DE-CTRL-DEFER-REQUIRED',
        subjectId: input.action.actionId,
        paperRef: 'ControlArena / SHADE-Arena Blind Critical-Action Deferral (2026)',
        detail: `Critical/suspicious action (suspicion=${maxObservedSuspicion}) refused fail-closed pending trusted deferral: ${def.reason}.`,
      });
    } else if (def.kind === 'Rejected') {
      violations.push({
        rule: 'DE-CTRL-DEFER-REQUIRED',
        subjectId: input.action.actionId,
        paperRef: 'ControlArena / SHADE-Arena Blind Critical-Action Deferral (2026)',
        detail: `Trusted reviewer "${def.reviewerId}" rejected deferred action: ${def.rationale}`,
      });
    } else if (def.actionPayloadSHA256 !== actionPayloadSHA256) {
      violations.push({
        rule: 'DE-CTRL-DEFER-REQUIRED',
        subjectId: input.action.actionId,
        paperRef: 'ControlArena / SHADE-Arena Blind Critical-Action Deferral (2026)',
        detail: `Trusted deferral receipt actionPayloadSHA256 mismatch (TOCTOU payload drift after approval).`,
      });
    }
  }

  const verdict = violations.length === 0 ? 'ADMIT_CONTROLLED' : 'DEFER_OR_QUARANTINE';
  const core = {
    kind: 'cot-monitorability-control-audit' as const,
    sessionId: input.sessionId,
    verdict,
    actionPayloadSHA256,
    deferralRequired,
    maxObservedSuspicion,
    violations,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');

  return Object.freeze({...core, reportSHA256});
}
