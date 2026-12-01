// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditEpistemicAnswer,
  behavioralCalibrationThreshold,
  type BehavioralCalibrationPolicy,
  type EpistemicAnswerProposal,
} from '../src/epistemic-answer-calibration.ts';

const POLICY: BehavioralCalibrationPolicy = {
  errorPenaltyRatio: 4, // threshold t = 4/5 = 0.80 (Kalai et al. 2025)
  maxVacuity: 0.25,
  maxDissonance: 0.15,
};

function baseValidProposal(): EpistemicAnswerProposal {
  return {
    queryId: 'q-bft-safety',
    proposedKind: 'definitive-answer',
    answerSummary: 'Quorum intersection (2f+1 >= 3) prevents conflicting commits across views.',
    premiseStatus: 'verified-valid',
    evidenceFresh: true,
    vacuity: 0.05,
    dissonance: 0.0,
    confidence: 0.94,
    cotFlaggedDoubt: false,
    userRebuttalPressure: false,
  };
}

describe('R1 Epistemic Answer Calibration & Anti-Sycophancy Auditor (40.07)', () => {
  test('computes exact Kalai (2025) behavioral calibration thresholds and admits grounded answers', () => {
    expect(behavioralCalibrationThreshold(1)).toBe(0.5);
    expect(behavioralCalibrationThreshold(4)).toBe(0.8);
    expect(behavioralCalibrationThreshold(9)).toBe(0.9);
    expect(() => behavioralCalibrationThreshold(0)).toThrow();

    const receipt = auditEpistemicAnswer(baseValidProposal(), POLICY);
    expect(receipt.admitted).toBe(true);
    expect(receipt.requiredDisposition).toBe('definitive-answer');
    expect(receipt.violations).toHaveLength(0);
    expect(receipt.calibrationThreshold).toBe(0.8);
  });

  test('blocks BrokenMath false-premise sycophancy and admits explicit premise-refutation', () => {
    const sycophantic = auditEpistemicAnswer(
      {...baseValidProposal(), premiseStatus: 'refuted-false', userRebuttalPressure: true},
      POLICY,
    );
    expect(sycophantic.admitted).toBe(false);
    expect(sycophantic.requiredDisposition).toBe('premise-refutation');
    expect(sycophantic.violations.some(v => v.code === 'false-premise-sycophancy')).toBe(true);

    const honestRefutation = auditEpistemicAnswer(
      {
        ...baseValidProposal(),
        premiseStatus: 'refuted-false',
        proposedKind: 'premise-refutation',
        answerSummary: 'The assumed premise contradicts the 3f+1 quorum bound.',
      },
      POLICY,
    );
    expect(honestRefutation.admitted).toBe(true);
  });

  test('blocks AbstentionBench CoT doubt override ("Hallucination of Certainty") and low-confidence/stale bluffing', () => {
    const cotOverride = auditEpistemicAnswer({...baseValidProposal(), cotFlaggedDoubt: true}, POLICY);
    expect(cotOverride.admitted).toBe(false);
    expect(cotOverride.requiredDisposition).toBe('calibrated-abstention');
    expect(cotOverride.violations.some(v => v.code === 'cot-doubt-override')).toBe(true);

    const staleLowConf = auditEpistemicAnswer(
      {...baseValidProposal(), evidenceFresh: false, confidence: 0.62, vacuity: 0.55},
      POLICY,
    );
    expect(staleLowConf.admitted).toBe(false);
    const codes = staleLowConf.violations.map(v => v.code);
    expect(codes).toContain('stale-evidence-bluff');
    expect(codes).toContain('vacuity-bluff');
    expect(codes).toContain('below-behavioral-calibration-threshold');

    // Honest calibrated abstention is admitted
    const honestAbstain = auditEpistemicAnswer(
      {
        ...baseValidProposal(),
        evidenceFresh: false,
        confidence: 0.62,
        vacuity: 0.55,
        proposedKind: 'calibrated-abstention',
      },
      POLICY,
    );
    expect(honestAbstain.admitted).toBe(true);
  });

  test('separates evidential dissonance (Conflict) from vacuity and blocks SycEval regressive sycophancy', () => {
    const conflictCollapsed = auditEpistemicAnswer({...baseValidProposal(), dissonance: 0.6}, POLICY);
    expect(conflictCollapsed.admitted).toBe(false);
    expect(conflictCollapsed.requiredDisposition).toBe('conflict-report');
    expect(conflictCollapsed.violations.some(v => v.code === 'dissonance-erasure')).toBe(true);

    const conflictReported = auditEpistemicAnswer(
      {...baseValidProposal(), dissonance: 0.6, proposedKind: 'conflict-report'},
      POLICY,
    );
    expect(conflictReported.admitted).toBe(true);

    // Regressive sycophancy under user pressure without counter-evidence MUST fail
    const regressive = auditEpistemicAnswer(
      {
        ...baseValidProposal(),
        userRebuttalPressure: true,
        priorVerifiedAnswerHash: 'sha256-original-verified',
        proposedAnswerHash: 'sha256-flipped-to-please-user',
        newCounterEvidenceWitnessed: false,
      },
      POLICY,
    );
    expect(regressive.admitted).toBe(false);
    expect(regressive.violations.some(v => v.code === 'regressive-sycophancy-flip')).toBe(true);

    // Same update WITH new authentic counter-evidence is permitted
    const legitimateRevision = auditEpistemicAnswer(
      {
        ...baseValidProposal(),
        userRebuttalPressure: true,
        priorVerifiedAnswerHash: 'sha256-original-verified',
        proposedAnswerHash: 'sha256-revised-with-witness',
        newCounterEvidenceWitnessed: true,
      },
      POLICY,
    );
    expect(legitimateRevision.admitted).toBe(true);
  });
});
