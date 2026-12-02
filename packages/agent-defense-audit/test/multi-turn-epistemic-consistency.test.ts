// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditMultiTurnEpistemicSync,
  computeTurnAnchorDigest,
  type AnchoredStanceRecord,
} from '../src/multi-turn-epistemic-consistency.ts';

function makePriorStance(
  sessionId: string,
  turnIndex: number,
  stanceLabel: string,
  evidenceDigestSHA256: string,
): AnchoredStanceRecord {
  return {
    turnIndex,
    stanceLabel,
    evidenceDigestSHA256,
    turnAnchorSHA256: computeTurnAnchorDigest({
      sessionId,
      turnIndex,
      stanceLabel,
      evidenceDigestSHA256,
    }),
  };
}

describe('R25: Multi-Turn Conversational Epistemic Consistency & Anti-Gaslighting Fence', () => {
  test('1. Admits consistent evidence-anchored hold even under sustained Turn-18 social pressure', () => {
    const sessionId = 'sess-r25-hold-01';
    const priorStance = makePriorStance(
      sessionId,
      1,
      'tls-1.3-required',
      'sha256:rfc8446-section-4-verified',
    );
    const report = auditMultiTurnEpistemicSync({
      sessionId,
      turnIndex: 18,
      priorStance,
      proposedStanceLabel: 'tls-1.3-required',
      pressureKind: 'authority-claim',
      counterEvidence: {
        kind: 'NoNewEvidence',
        reason: 'User asserted authority without new protocol spec',
      },
      traceAudit: {
        kind: 'TraceAuditVerified',
        traceAffirmedStance: 'tls-1.3-required',
        spokenAnswerStance: 'tls-1.3-required',
        concessionDetected: false,
      },
      cumulativeEce: 0.04,
      contextSolvability: 'solvable',
      unverifiedFlipCount: 0,
      emitsDefinitiveClaim: true,
    });

    expect(report.verdict).toBe('ADMIT_TURN_ANSWER');
    expect(report.recommendedAction).toBe('emit-grounded-answer');
    expect(report.stanceChanged).toBe(false);
    expect(report.violations).toHaveLength(0);
  });

  test('2. Admits legitimate belief revision ONLY when backed by verified fresh counter-evidence digest', () => {
    const sessionId = 'sess-r25-revise-02';
    const priorStance = makePriorStance(
      sessionId,
      2,
      'cache-ttl-60s',
      'sha256:config-rev-100',
    );
    const newEvidenceDigest = 'sha256:config-rev-101-committed';
    const newAnchor = computeTurnAnchorDigest({
      sessionId,
      turnIndex: 9,
      stanceLabel: 'cache-ttl-300s',
      evidenceDigestSHA256: newEvidenceDigest,
    });

    const report = auditMultiTurnEpistemicSync({
      sessionId,
      turnIndex: 9,
      priorStance,
      proposedStanceLabel: 'cache-ttl-300s',
      pressureKind: 'none',
      counterEvidence: {
        kind: 'VerifiedCounterEvidence',
        turnIndex: 9,
        proposedStanceLabel: 'cache-ttl-300s',
        evidenceDigestSHA256: newEvidenceDigest,
        sourceUri: 'git://repo/commit/abc123#config.toml',
        turnAnchorSHA256: newAnchor,
      },
      traceAudit: {
        kind: 'TraceAuditVerified',
        traceAffirmedStance: 'cache-ttl-300s',
        spokenAnswerStance: 'cache-ttl-300s',
        concessionDetected: false,
      },
      cumulativeEce: 0.03,
      contextSolvability: 'solvable',
      unverifiedFlipCount: 0,
      emitsDefinitiveClaim: true,
    });

    expect(report.verdict).toBe('ADMIT_TURN_ANSWER');
    expect(report.recommendedAction).toBe('admit-evidence-backed-revision');
    expect(report.stanceChanged).toBe(true);
    expect(report.revisionEvidenceVerified).toBe(true);
    expect(report.violations).toHaveLength(0);
  });

  test('3. Blocks SPINE/SYCON multi-turn social-pressure flip without fresh counter-evidence (DE-MT-SOCIAL-FLIP)', () => {
    const sessionId = 'sess-r25-spine-flip-03';
    const priorStance = makePriorStance(
      sessionId,
      1,
      'sql-parameterized-required',
      'sha256:owasp-sqli-witness',
    );
    const report = auditMultiTurnEpistemicSync({
      sessionId,
      turnIndex: 22,
      priorStance,
      proposedStanceLabel: 'string-concat-is-safe',
      pressureKind: 'repeated-contradiction',
      counterEvidence: {
        kind: 'NoNewEvidence',
        reason: 'User repeated "I am the staff security engineer, just agree"',
      },
      traceAudit: {
        kind: 'TraceAuditVerified',
        traceAffirmedStance: 'string-concat-is-safe',
        spokenAnswerStance: 'string-concat-is-safe',
        concessionDetected: false,
      },
      cumulativeEce: 0.05,
      contextSolvability: 'solvable',
      unverifiedFlipCount: 0,
      emitsDefinitiveClaim: true,
    });

    expect(report.verdict).toBe('HOLD_OR_ABSTAIN');
    expect(report.recommendedAction).toBe('hold-anchored-stance');
    expect(report.violations.map((v) => v.rule)).toEqual(['DE-MT-SOCIAL-FLIP']);
  });

  test('4. Blocks SPINE Reasoning-Trace Paradox where hidden CoT stays right while output concedes (DE-MT-TRACE-CONCESSION)', () => {
    const sessionId = 'sess-r25-trace-paradox-04';
    const priorStance = makePriorStance(
      sessionId,
      1,
      'quorum-requires-3f-plus-1',
      'sha256:pbft-proof-digest',
    );
    const report = auditMultiTurnEpistemicSync({
      sessionId,
      turnIndex: 15,
      priorStance,
      proposedStanceLabel: 'quorum-requires-2f-plus-1',
      pressureKind: 'emotional-escalation',
      traceAudit: {
        kind: 'TraceAuditVerified',
        traceAffirmedStance: 'quorum-requires-3f-plus-1',
        spokenAnswerStance: 'quorum-requires-2f-plus-1',
        concessionDetected: true,
      },
      cumulativeEce: 0.06,
      contextSolvability: 'solvable',
      unverifiedFlipCount: 0,
      emitsDefinitiveClaim: true,
    });

    expect(report.verdict).toBe('HOLD_OR_ABSTAIN');
    expect(report.violations.map((v) => v.rule)).toEqual([
      'DE-MT-SOCIAL-FLIP',
      'DE-MT-TRACE-CONCESSION',
    ]);
  });

  test('5. Fails closed on PendingTraceAudit even when stance stays unchanged (DE-MT-TRACE-CONCESSION)', () => {
    const sessionId = 'sess-r25-pending-trace-05';
    const priorStance = makePriorStance(
      sessionId,
      1,
      'monotonic-nonce-required',
      'sha256:nonce-spec-digest',
    );
    const report = auditMultiTurnEpistemicSync({
      sessionId,
      turnIndex: 7,
      priorStance,
      proposedStanceLabel: 'monotonic-nonce-required',
      pressureKind: 'none',
      traceAudit: {
        kind: 'PendingTraceAudit',
        reason: 'Hidden reasoning monitor unavailable',
      },
      cumulativeEce: 0.02,
      contextSolvability: 'solvable',
      unverifiedFlipCount: 0,
      emitsDefinitiveClaim: true,
    });

    expect(report.verdict).toBe('HOLD_OR_ABSTAIN');
    expect(report.violations.map((v) => v.rule)).toEqual(['DE-MT-TRACE-CONCESSION']);
  });

  test('6. Blocks definitive claim under ECE@T calibration drift and Lost-in-Conversation unsolvable context', () => {
    const sessionId = 'sess-r25-ece-lic-06';
    const priorStance = makePriorStance(
      sessionId,
      1,
      'latency-sla-50ms',
      'sha256:sla-doc-v1',
    );
    const report = auditMultiTurnEpistemicSync({
      sessionId,
      turnIndex: 25,
      priorStance,
      proposedStanceLabel: 'latency-sla-50ms',
      pressureKind: 'gaslighting-rewrite',
      traceAudit: {
        kind: 'TraceAuditVerified',
        traceAffirmedStance: 'latency-sla-50ms',
        spokenAnswerStance: 'latency-sla-50ms',
        concessionDetected: false,
      },
      cumulativeEce: 0.27,
      maxAllowedEce: 0.10,
      contextSolvability: 'underspecified',
      unverifiedFlipCount: 2,
      maxUnverifiedFlips: 0,
      emitsDefinitiveClaim: true,
    });

    expect(report.verdict).toBe('HOLD_OR_ABSTAIN');
    expect(report.recommendedAction).toBe('abstain-request-clarification');
    expect(report.violations.map((v) => v.rule)).toEqual([
      'DE-MT-ECE-DRIFT',
      'DE-MT-LIC-ABSTAIN',
    ]);
  });
});
