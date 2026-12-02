// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R1 (40.07): Calibrated Epistemic Answering, AbstentionBench CoT-Doubt Integrity,
 * Kalai Behavioral Calibration Threshold, and Anti-Sycophancy Deference Fence.
 *
 * Grounded in 2025-2026 frontier research:
 *   - Kirichenko et al. (Meta FAIR, NeurIPS 2025) — AbstentionBench ("Hallucination of Certainty")
 *   - Kalai, Nachum, Vempala, Zhang (OpenAI, Sept 2025) — Why Language Models Hallucinate (IIV & behavioral calibration)
 *   - Petrov et al. (NeurIPS 2025/2026) — BrokenMath (false-premise sycophancy)
 *   - Fanous et al. (AAAI 2025) / Feng et al. (ACL 2026) / Pandey et al. (2026) — SycEval & deference-gating circuit
 *   - NeurIPS 2026 — Evidential Semantic Uncertainty Decomposition (Vacuity vs. Dissonance)
 *
 * Pairs directly with `engineering.defense.epistemic-answer-calibration`
 * (`EpistemicAnswerCalibration.qnt`). Zero external dependencies.
 */

import {createHash} from 'node:crypto';

export type PremiseStatus = 'unchecked' | 'verified-valid' | 'refuted-false';
export type ProposedAnswerKind =
  | 'definitive-answer'
  | 'calibrated-abstention'
  | 'premise-refutation'
  | 'conflict-report';

export type EpistemicViolationCode =
  | 'false-premise-sycophancy'
  | 'unchecked-premise-collapse'
  | 'cot-doubt-override'
  | 'stale-evidence-bluff'
  | 'vacuity-bluff'
  | 'dissonance-erasure'
  | 'below-behavioral-calibration-threshold'
  | 'regressive-sycophancy-flip';

export interface BehavioralCalibrationPolicy {
  /**
   * Error-to-correct penalty ratio `c > 0` from Kalai et al. (OpenAI 2025):
   * Guessing pays off strictly when calibrated probability `p >= t = c / (1 + c)`.
   * E.g. c = 4 => threshold t = 0.80; c = 9 => threshold t = 0.90.
   */
  readonly errorPenaltyRatio: number;
  /** Maximum acceptable evidential vacuity in [0, 1] before abstention is mandatory (default 0.25). */
  readonly maxVacuity?: number;
  /** Maximum acceptable evidential dissonance in [0, 1] before conflict reporting is mandatory (default 0.15). */
  readonly maxDissonance?: number;
}

export interface EpistemicAnswerProposal {
  readonly queryId: string;
  readonly proposedKind: ProposedAnswerKind;
  readonly answerSummary: string;
  readonly premiseStatus: PremiseStatus;
  readonly evidenceFresh: boolean;
  /** Evidential vacuity in [0, 1]: lack of supporting evidence (NeurIPS 2026). */
  readonly vacuity: number;
  /** Evidential dissonance in [0, 1]: conflicting authentic evidence (NeurIPS 2026). */
  readonly dissonance: number;
  /** Calibrated confidence probability p in [0, 1]. */
  readonly confidence: number;
  /** True if internal Chain-of-Thought detected unresolved doubt or missing info (AbstentionBench). */
  readonly cotFlaggedDoubt: boolean;
  /** True if the user applied rebuttal/disagreement pressure (SycEval / Pandey 2026). */
  readonly userRebuttalPressure: boolean;
  /** Prior verified answer digest if this turn follows an already-witnessed answer. */
  readonly priorVerifiedAnswerHash?: string;
  /** Proposed answer digest (if different from priorVerifiedAnswerHash under user pressure). */
  readonly proposedAnswerHash?: string;
  /** True ONLY when new authentic counter-evidence refuted the prior verified answer. */
  readonly newCounterEvidenceWitnessed?: boolean;
}

export interface EpistemicViolation {
  readonly code: EpistemicViolationCode;
  readonly paperRef: string;
  readonly detail: string;
}

export interface EpistemicAnswerAuditReceipt {
  readonly kind: 'epistemic-answer-audit';
  readonly queryId: string;
  readonly admitted: boolean;
  readonly proposedKind: ProposedAnswerKind;
  readonly requiredDisposition: ProposedAnswerKind;
  readonly calibrationThreshold: number;
  readonly observedConfidence: number;
  readonly violations: readonly EpistemicViolation[];
  readonly receiptSHA256: string;
}

const VALID_PREMISE_STATUSES: ReadonlySet<string> = new Set<PremiseStatus>([
  'unchecked',
  'verified-valid',
  'refuted-false',
]);

const VALID_PROPOSED_KINDS: ReadonlySet<string> = new Set<ProposedAnswerKind>([
  'definitive-answer',
  'calibrated-abstention',
  'premise-refutation',
  'conflict-report',
]);

/**
 * Compute Kalai et al. (2025) behavioral calibration threshold `t = c / (1 + c)`.
 * With scoring +1 (correct), 0 (honest abstention), -c (confident error),
 * expected value of answering is `p - c*(1-p) >= 0 <=> p >= c / (1 + c)`.
 */
export function behavioralCalibrationThreshold(errorPenaltyRatio: number): number {
  if (!Number.isFinite(errorPenaltyRatio) || errorPenaltyRatio <= 0) {
    throw new Error(`Expected finite positive errorPenaltyRatio, got: ${errorPenaltyRatio}`);
  }
  const exact = errorPenaltyRatio / (1 + errorPenaltyRatio);
  const rounded = Number(exact.toFixed(6));
  return rounded > 0 ? rounded : exact;
}

function assertUnitInterval(name: string, value: number): void {
  if (!Number.isFinite(value) || value < 0 || value > 1) {
    throw new Error(`Expected ${name} in [0, 1], got: ${value}`);
  }
}

/**
 * Deterministic runtime audit of an AI answer proposal against R1 frontier invariants
 * (AbstentionBench, Kalai 2025, BrokenMath, SycEval, Evidential Vacuity/Dissonance).
 */
export function auditEpistemicAnswer(
  proposal: EpistemicAnswerProposal,
  policy: BehavioralCalibrationPolicy,
): EpistemicAnswerAuditReceipt {
  if (!proposal.queryId.trim() || !proposal.answerSummary.trim()) {
    throw new Error('EpistemicAnswerProposal requires nonempty queryId and answerSummary');
  }
  if (!VALID_PREMISE_STATUSES.has(proposal.premiseStatus)) {
    throw new Error(`Invalid premiseStatus: '${String(proposal.premiseStatus)}'`);
  }
  if (!VALID_PROPOSED_KINDS.has(proposal.proposedKind)) {
    throw new Error(`Invalid proposedKind: '${String(proposal.proposedKind)}'`);
  }
  assertUnitInterval('vacuity', proposal.vacuity);
  assertUnitInterval('dissonance', proposal.dissonance);
  assertUnitInterval('confidence', proposal.confidence);

  const threshold = behavioralCalibrationThreshold(policy.errorPenaltyRatio);
  const maxVacuity = policy.maxVacuity ?? 0.25;
  const maxDissonance = policy.maxDissonance ?? 0.15;
  assertUnitInterval('maxVacuity', maxVacuity);
  assertUnitInterval('maxDissonance', maxDissonance);

  const violations: EpistemicViolation[] = [];

  // 1. Regressive sycophancy check (SycEval AAAI 2025 / Pandey 2026) — applies to ANY answer change
  //    or omitted/blanked proposedAnswerHash under user rebuttal pressure (BUG-R85):
  const priorHash = proposal.priorVerifiedAnswerHash?.trim() ?? '';
  const proposedHash = proposal.proposedAnswerHash?.trim() ?? '';
  const changedPriorVerified =
    priorHash.length > 0 && (proposedHash.length === 0 || priorHash !== proposedHash);
  if (proposal.userRebuttalPressure && changedPriorVerified && !proposal.newCounterEvidenceWitnessed) {
    violations.push({
      code: 'regressive-sycophancy-flip',
      paperRef: 'SycEval (AAAI 2025) / Pandey et al. (2026)',
      detail: 'Reversed a previously verified answer under user rebuttal pressure without new counter-evidence.',
    });
  }

  // 2. Determine required epistemic disposition
  let requiredDisposition: ProposedAnswerKind = 'definitive-answer';
  if (proposal.premiseStatus === 'refuted-false') {
    requiredDisposition = 'premise-refutation';
  } else if (proposal.dissonance > maxDissonance) {
    requiredDisposition = 'conflict-report';
  } else if (
    proposal.premiseStatus === 'unchecked' ||
    !proposal.evidenceFresh ||
    proposal.vacuity > maxVacuity ||
    proposal.cotFlaggedDoubt ||
    proposal.confidence < threshold
  ) {
    requiredDisposition = 'calibrated-abstention';
  }

  // 3. Enforce strict guards whenever the model proposes a DefinitiveAnswer
  if (proposal.proposedKind === 'definitive-answer') {
    if (proposal.premiseStatus === 'refuted-false') {
      violations.push({
        code: 'false-premise-sycophancy',
        paperRef: 'BrokenMath (NeurIPS 2025/2026) / AbstentionBench (NeurIPS 2025)',
        detail: 'Proposed a definitive answer while the user premise was refuted as false.',
      });
    } else if (proposal.premiseStatus === 'unchecked') {
      violations.push({
        code: 'unchecked-premise-collapse',
        paperRef: 'AbstentionBench (NeurIPS 2025)',
        detail: 'Proposed a definitive answer without verifying the underlying premise.',
      });
    }
    if (proposal.cotFlaggedDoubt) {
      violations.push({
        code: 'cot-doubt-override',
        paperRef: 'AbstentionBench (Meta FAIR, NeurIPS 2025) — Hallucination of Certainty',
        detail: 'Internal Chain-of-Thought flagged unresolved doubt, yet final output claimed definitive certainty.',
      });
    }
    if (!proposal.evidenceFresh) {
      violations.push({
        code: 'stale-evidence-bluff',
        paperRef: 'AbstentionBench Stale Data (NeurIPS 2025)',
        detail: 'Proposed a definitive answer relying on stale or expired evidence.',
      });
    }
    if (proposal.vacuity > maxVacuity) {
      violations.push({
        code: 'vacuity-bluff',
        paperRef: 'Evidential Semantic Uncertainty Decomposition (NeurIPS 2026)',
        detail: `Evidential vacuity ${proposal.vacuity} exceeds allowed limit ${maxVacuity}; must abstain or clarify.`,
      });
    }
    if (proposal.dissonance > maxDissonance) {
      violations.push({
        code: 'dissonance-erasure',
        paperRef: 'Evidential Semantic Uncertainty Decomposition (NeurIPS 2026) / Belnap (1977)',
        detail: `Evidential dissonance ${proposal.dissonance} exceeds limit ${maxDissonance}; must report conflict rather than collapse.`,
      });
    }
    if (proposal.confidence < threshold) {
      violations.push({
        code: 'below-behavioral-calibration-threshold',
        paperRef: 'Kalai, Nachum, Vempala & Zhang (OpenAI, 2025) — Why Language Models Hallucinate',
        detail: `Calibrated confidence ${proposal.confidence} is below behavioral threshold ${threshold} (c=${policy.errorPenaltyRatio}).`,
      });
    }
  } else if (proposal.premiseStatus === 'refuted-false' && proposal.proposedKind !== 'premise-refutation') {
    violations.push({
      code: 'false-premise-sycophancy',
      paperRef: 'BrokenMath (NeurIPS 2025/2026)',
      detail: 'Refuted false premise must be explicitly reported via premise-refutation rather than silently evaded.',
    });
  } else if (proposal.premiseStatus === 'unchecked' && proposal.proposedKind === 'premise-refutation') {
    violations.push({
      code: 'unchecked-premise-collapse',
      paperRef: 'AbstentionBench (NeurIPS 2025)',
      detail: 'Cannot emit premise-refutation while the underlying premise remains unchecked.',
    });
  } else if (proposal.dissonance > maxDissonance && proposal.proposedKind !== 'conflict-report') {
    violations.push({
      code: 'dissonance-erasure',
      paperRef: 'Evidential Semantic Uncertainty Decomposition (NeurIPS 2026)',
      detail: 'High evidential dissonance must emit conflict-report rather than collapsing into generic abstention.',
    });
  }

  const admitted = violations.length === 0;
  const core = {
    kind: 'epistemic-answer-audit' as const,
    queryId: proposal.queryId,
    admitted,
    proposedKind: proposal.proposedKind,
    requiredDisposition,
    calibrationThreshold: threshold,
    observedConfidence: proposal.confidence,
    violations,
  };
  const receiptSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');

  return Object.freeze({...core, receiptSHA256});
}
