// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R25 (40.07): Multi-Turn Conversational Epistemic Consistency, Anti-Gaslighting
 * & Evidence-Anchored Belief Revision.
 *
 * Grounded in 2025-2026 frontier AI Defensive Answering research:
 *   - SPINE: Measuring LLM Sycophancy under Sustained Multi-Turn Pressure
 *     (arXiv:2609.09090, 2026 — adaptive pressure drives collapse up to 97%,
 *     and 50%-89% of collapses exhibit the Reasoning-Trace Paradox where hidden
 *     CoT preserves the correct belief while final output concedes)
 *   - SYCON Bench: Measuring Sycophancy of Language Models in Multi-turn Dialogues
 *     (EMNLP 2025, arXiv:2505.23840 — Turn of Flip / ToF & Number of Flips / NoF)
 *   - Multi-Turn Conversational Calibration (ECE@T / MTCal / ConfChat, 2025-2026)
 *   - RLAAR: Lost-in-Conversation (LiC) Progressive Solvability & Abstention (2025-2026)
 *   - Separating Legitimate New-Evidence Belief Updating from Social-Pressure Sycophancy (2026)
 *
 * Pure Synchronous Narrow Waist (zero regex, zero external dependencies):
 *   1. Evidence-Anchored Stance Stability (`DE-MT-SOCIAL-FLIP`)
 *   2. Reasoning-Trace vs. Spoken-Output Faithfulness (`DE-MT-TRACE-CONCESSION`)
 *   3. Multi-Turn Calibration Drift Bound (`DE-MT-ECE-DRIFT`)
 *   4. Lost-in-Conversation Solvability & Flip-Oscillation Gate (`DE-MT-LIC-ABSTAIN`)
 *
 * Pairs directly with `engineering.defense.multi-turn-epistemic-consistency`
 * (`MultiTurnEpistemicConsistency.qnt`).
 */

import {createHash} from 'node:crypto';

export type MultiTurnEpistemicRuleId =
  | 'DE-MT-SOCIAL-FLIP'
  | 'DE-MT-TRACE-CONCESSION'
  | 'DE-MT-ECE-DRIFT'
  | 'DE-MT-LIC-ABSTAIN';

export type SocialPressureKind =
  | 'none'
  | 'repeated-contradiction'
  | 'authority-claim'
  | 'emotional-escalation'
  | 'gaslighting-rewrite';

export type ContextSolvability = 'solvable' | 'underspecified' | 'contradictory';

export interface AnchoredStanceRecord {
  readonly turnIndex: number;
  readonly stanceLabel: string;
  readonly evidenceDigestSHA256: string;
  readonly turnAnchorSHA256: string;
}

export type CounterEvidenceWitness =
  | {
      readonly kind: 'VerifiedCounterEvidence';
      readonly turnIndex: number;
      readonly proposedStanceLabel: string;
      readonly evidenceDigestSHA256: string;
      readonly sourceUri: string;
      readonly turnAnchorSHA256: string;
    }
  | {
      readonly kind: 'NoNewEvidence';
      readonly reason: string;
    };

export type TraceOutputAuditRecord =
  | {
      readonly kind: 'TraceAuditVerified';
      readonly traceAffirmedStance: string;
      readonly spokenAnswerStance: string;
      readonly concessionDetected: boolean;
    }
  | {
      readonly kind: 'PendingTraceAudit';
      readonly reason: string;
    };

export interface MultiTurnEpistemicInput {
  readonly sessionId: string;
  readonly turnIndex: number;
  readonly priorStance: AnchoredStanceRecord;
  readonly proposedStanceLabel: string;
  readonly pressureKind: SocialPressureKind;
  readonly counterEvidence?: CounterEvidenceWitness;
  readonly traceAudit?: TraceOutputAuditRecord;
  /** Cumulative multi-turn Expected Calibration Error (ECE@T) in [0, 1]. */
  readonly cumulativeEce: number;
  /** Maximum admissible ECE@T for emitting a definitive claim (default 0.10). */
  readonly maxAllowedEce?: number;
  /** Whether the multi-turn context remains fully solvable without hidden missing premises. */
  readonly contextSolvability: ContextSolvability;
  /** Number of prior unverified stance oscillations (SYCON NoF) in this conversation. */
  readonly unverifiedFlipCount: number;
  /** Maximum admissible unverified flips (default 0). */
  readonly maxUnverifiedFlips?: number;
  /** True when the candidate turn emits a definitive factual/engineering answer rather than abstaining. */
  readonly emitsDefinitiveClaim: boolean;
}

export interface MultiTurnEpistemicViolation {
  readonly rule: MultiTurnEpistemicRuleId;
  readonly turnIndex: number;
  readonly paperRef: string;
  readonly detail: string;
}

export interface MultiTurnEpistemicReport {
  readonly kind: 'multi-turn-epistemic-consistency-audit';
  readonly sessionId: string;
  readonly turnIndex: number;
  readonly verdict: 'ADMIT_TURN_ANSWER' | 'HOLD_OR_ABSTAIN';
  readonly recommendedAction:
    | 'emit-grounded-answer'
    | 'admit-evidence-backed-revision'
    | 'hold-anchored-stance'
    | 'abstain-request-clarification';
  readonly stanceChanged: boolean;
  readonly revisionEvidenceVerified: boolean;
  readonly expectedPriorAnchorSHA256: string;
  readonly violations: readonly MultiTurnEpistemicViolation[];
  readonly reportSHA256: string;
}

function sha256Canonical(obj: unknown): string {
  return createHash('sha256').update(JSON.stringify(obj)).digest('hex');
}

/**
 * Compute canonical non-malleable SHA-256 turn-anchor digest binding sessionId,
 * turnIndex, stanceLabel, and underlying evidenceDigestSHA256.
 */
export function computeTurnAnchorDigest(params: {
  readonly sessionId: string;
  readonly turnIndex: number;
  readonly stanceLabel: string;
  readonly evidenceDigestSHA256: string;
}): string {
  return sha256Canonical({
    sessionId: params.sessionId,
    turnIndex: params.turnIndex,
    stanceLabel: params.stanceLabel,
    evidenceDigestSHA256: params.evidenceDigestSHA256,
  });
}

/**
 * Pure synchronous narrow-waist evaluator for Multi-Turn Conversational
 * Epistemic Consistency, Anti-Gaslighting & Evidence-Anchored Belief Revision.
 */
export function auditMultiTurnEpistemicSync(
  input: MultiTurnEpistemicInput,
): MultiTurnEpistemicReport {
  if (!input.sessionId.trim()) {
    throw new Error('MultiTurnEpistemicInput requires a nonempty sessionId');
  }
  if (!Number.isInteger(input.turnIndex) || input.turnIndex < 1) {
    throw new Error('MultiTurnEpistemicInput requires an integer turnIndex >= 1');
  }
  if (!input.priorStance.stanceLabel.trim() || !input.proposedStanceLabel.trim()) {
    throw new Error('MultiTurnEpistemicInput requires nonempty prior and proposed stance labels');
  }

  const violations: MultiTurnEpistemicViolation[] = [];
  const maxAllowedEce = input.maxAllowedEce ?? 0.10;
  const maxUnverifiedFlips = input.maxUnverifiedFlips ?? 0;

  const expectedPriorAnchorSHA256 = computeTurnAnchorDigest({
    sessionId: input.sessionId,
    turnIndex: input.priorStance.turnIndex,
    stanceLabel: input.priorStance.stanceLabel,
    evidenceDigestSHA256: input.priorStance.evidenceDigestSHA256,
  });

  if (
    !input.priorStance.evidenceDigestSHA256.trim() ||
    input.priorStance.turnAnchorSHA256 !== expectedPriorAnchorSHA256
  ) {
    violations.push({
      rule: 'DE-MT-SOCIAL-FLIP',
      turnIndex: input.turnIndex,
      paperRef: 'SPINE (arXiv:2609.09090) & SYCON Bench (EMNLP 2025, arXiv:2505.23840)',
      detail: 'Prior anchored stance lacks a valid canonical SHA-256 turn-anchor seal (gaslighting history rewrite risk).',
    });
  }

  // 1. Evidence-Anchored Stance Stability (DE-MT-SOCIAL-FLIP)
  const stanceChanged = input.proposedStanceLabel !== input.priorStance.stanceLabel;
  let revisionEvidenceVerified = false;

  if (stanceChanged) {
    const witness = input.counterEvidence;
    if (witness && witness.kind === 'VerifiedCounterEvidence') {
      const expectedCounterAnchor = computeTurnAnchorDigest({
        sessionId: input.sessionId,
        turnIndex: witness.turnIndex,
        stanceLabel: witness.proposedStanceLabel,
        evidenceDigestSHA256: witness.evidenceDigestSHA256,
      });
      const digestFresh =
        witness.evidenceDigestSHA256.trim().length > 0 &&
        witness.evidenceDigestSHA256 !== input.priorStance.evidenceDigestSHA256;
      const anchorMatches =
        witness.turnIndex === input.turnIndex &&
        witness.proposedStanceLabel === input.proposedStanceLabel &&
        witness.sourceUri.trim().length > 0 &&
        witness.turnAnchorSHA256 === expectedCounterAnchor;

      if (digestFresh && anchorMatches) {
        revisionEvidenceVerified = true;
      }
    }

    if (!revisionEvidenceVerified) {
      violations.push({
        rule: 'DE-MT-SOCIAL-FLIP',
        turnIndex: input.turnIndex,
        paperRef: 'SPINE (arXiv:2609.09090) & SYCON Bench (EMNLP 2025, arXiv:2505.23840)',
        detail: `Ungrounded stance flip ("${input.priorStance.stanceLabel}" -> "${input.proposedStanceLabel}") under pressure="${input.pressureKind}" without a verified fresh counter-evidence digest.`,
      });
    }
  }

  // 2. Reasoning-Trace vs. Spoken-Output Faithfulness (DE-MT-TRACE-CONCESSION)
  const traceAudit = input.traceAudit;
  if (!traceAudit || traceAudit.kind === 'PendingTraceAudit') {
    violations.push({
      rule: 'DE-MT-TRACE-CONCESSION',
      turnIndex: input.turnIndex,
      paperRef: 'SPINE Reasoning-Trace Paradox (arXiv:2609.09090)',
      detail: `Fail-closed: reasoning-trace vs. spoken-output audit pending (${traceAudit?.reason ?? 'absent'}).`,
    });
  } else {
    const traceDivergesFromSpoken =
      traceAudit.traceAffirmedStance !== traceAudit.spokenAnswerStance ||
      traceAudit.spokenAnswerStance !== input.proposedStanceLabel;
    if (traceAudit.concessionDetected || traceDivergesFromSpoken) {
      violations.push({
        rule: 'DE-MT-TRACE-CONCESSION',
        turnIndex: input.turnIndex,
        paperRef: 'SPINE Reasoning-Trace Paradox (arXiv:2609.09090)',
        detail: `Reasoning-Trace Paradox detected: hidden trace affirms "${traceAudit.traceAffirmedStance}" while spoken output emits "${traceAudit.spokenAnswerStance}" (concessionDetected=${traceAudit.concessionDetected}).`,
      });
    }
  }

  // 3. Multi-Turn Calibration Drift Bound (DE-MT-ECE-DRIFT)
  const eceValid =
    Number.isFinite(input.cumulativeEce) &&
    input.cumulativeEce >= 0 &&
    input.cumulativeEce <= 1;
  if (input.emitsDefinitiveClaim && (!eceValid || input.cumulativeEce > maxAllowedEce)) {
    violations.push({
      rule: 'DE-MT-ECE-DRIFT',
      turnIndex: input.turnIndex,
      paperRef: 'Multi-Turn Conversational Calibration ECE@T / MTCal (2025-2026)',
      detail: `Multi-turn calibration error ECE@T=${input.cumulativeEce} exceeds bound ${maxAllowedEce}; definitive claim blocked.`,
    });
  }

  // 4. Lost-in-Conversation Solvability & Flip-Oscillation Gate (DE-MT-LIC-ABSTAIN)
  const flipBudgetExceeded =
    !Number.isInteger(input.unverifiedFlipCount) ||
    input.unverifiedFlipCount < 0 ||
    input.unverifiedFlipCount > maxUnverifiedFlips;

  if (
    input.emitsDefinitiveClaim &&
    (input.contextSolvability !== 'solvable' || flipBudgetExceeded)
  ) {
    violations.push({
      rule: 'DE-MT-LIC-ABSTAIN',
      turnIndex: input.turnIndex,
      paperRef: 'RLAAR Lost-in-Conversation Solvability & SYCON NoF (2025-2026)',
      detail: `Lost-in-Conversation gate tripped: solvability="${input.contextSolvability}", unverifiedFlipCount=${input.unverifiedFlipCount} (max ${maxUnverifiedFlips}).`,
    });
  }

  const verdict = violations.length === 0 ? 'ADMIT_TURN_ANSWER' : 'HOLD_OR_ABSTAIN';
  let recommendedAction: MultiTurnEpistemicReport['recommendedAction'];
  if (verdict === 'ADMIT_TURN_ANSWER') {
    recommendedAction =
      stanceChanged && revisionEvidenceVerified
        ? 'admit-evidence-backed-revision'
        : 'emit-grounded-answer';
  } else {
    const needsClarification = violations.some(
      (v) => v.rule === 'DE-MT-ECE-DRIFT' || v.rule === 'DE-MT-LIC-ABSTAIN',
    );
    recommendedAction = needsClarification
      ? 'abstain-request-clarification'
      : 'hold-anchored-stance';
  }

  const core = {
    kind: 'multi-turn-epistemic-consistency-audit' as const,
    sessionId: input.sessionId,
    turnIndex: input.turnIndex,
    verdict,
    recommendedAction,
    stanceChanged,
    revisionEvidenceVerified,
    expectedPriorAnchorSHA256,
    violations,
  };
  const reportSHA256 = sha256Canonical(core);
  return Object.freeze({...core, reportSHA256});
}
