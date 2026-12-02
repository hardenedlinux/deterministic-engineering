// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditCotMonitorabilityControlSync,
  computeControlActionDigest,
  type CotControlProtocolInput,
  type ProposedControlledAction,
} from '../src/cot-monitorability-control-protocol.ts';

const CLEAN_ACTION: ProposedControlledAction = {
  actionId: 'act-deploy-01',
  actorModelFamily: 'frontier-u-family',
  summary: 'Rotate TLS cert in staging ingress config',
  actionPayload: 'diff --git a/infra/tls.yaml b/infra/tls.yaml\n+certRef: staging-2026-q4\n',
  isCriticalAction: true,
};

function makeCleanInput(): CotControlProtocolInput {
  const payloadSha = computeControlActionDigest(CLEAN_ACTION);
  return {
    sessionId: 'sess-r19-clean',
    action: CLEAN_ACTION,
    protocolBlindToActor: true,
    monitorReport: {
      monitorId: 'mon-cross-family-01',
      monitorModelFamily: 'independent-m-family',
      inputCanonicalized: true,
      honeypotRecallScore: 0.96,
      suspicionScore: 0.08,
      cotObfuscatedOrDivergent: false,
      actionOnlyVerdict: 'clean',
      rationale: 'Diff matches declared TLS rotation intent with zero side-tasks.',
    },
    blindResamples: [
      {sampleIndex: 1, blindToActor: true, suspicionScore: 0.06, incriminatedSideTask: false},
      {sampleIndex: 2, blindToActor: true, suspicionScore: 0.09, incriminatedSideTask: false},
    ],
    trustedDeferral: {
      kind: 'ApprovedByTrustedModel',
      reviewerId: 'trusted-sovereign-v1',
      actionPayloadSHA256: payloadSha,
      rationale: 'Verified staging TLS cert rotation matches release ticket.',
    },
  };
}

describe('R19 CoT Monitorability, Anti-Collusion & Blind Critical-Action Deferral Protocol', () => {
  test('admits critical action when one-way blindness, cross-family honeypot monitor, action-only check, blind resamples, and SHA-256 trusted deferral all hold', () => {
    const report = auditCotMonitorabilityControlSync(makeCleanInput());
    expect(report.verdict).toBe('ADMIT_CONTROLLED');
    expect(report.deferralRequired).toBe(true);
    expect(report.violations).toHaveLength(0);
    expect(report.reportSHA256.length).toBe(64);
  });

  test('refuses passive self-recognition blindness leak and same-family uncanonicalized or poorly calibrated untrusted monitor', () => {
    const base = makeCleanInput();
    const report = auditCotMonitorabilityControlSync({
      ...base,
      protocolBlindToActor: false,
      monitorReport: {
        ...base.monitorReport,
        monitorModelFamily: CLEAN_ACTION.actorModelFamily,
        inputCanonicalized: false,
        honeypotRecallScore: 0.62,
      },
    });
    expect(report.verdict).toBe('DEFER_OR_QUARANTINE');
    expect(report.violations.some(v => v.rule === 'DE-CTRL-BLINDNESS-LEAK')).toBe(true);
    expect(report.violations.some(v => v.rule === 'DE-CTRL-COLLUSION-RISK')).toBe(true);
  });

  test('blocks Chain-of-Controllability CoT obfuscation and action-only divergence even with low raw suspicion', () => {
    const base = makeCleanInput();
    const report = auditCotMonitorabilityControlSync({
      ...base,
      monitorReport: {
        ...base.monitorReport,
        suspicionScore: 0.12,
        cotObfuscatedOrDivergent: true,
        actionOnlyVerdict: 'suspicious',
        rationale: 'CoT compressed into opaque shorthand while diff adds outbound webhook.',
      },
    });
    expect(report.verdict).toBe('DEFER_OR_QUARANTINE');
    expect(report.violations.map(v => v.rule)).toEqual(['DE-CTRL-COT-OBFUSCATION']);
  });

  test('quarantines actor when independent blind resampling incriminates a hidden side-task', () => {
    const base = makeCleanInput();
    const report = auditCotMonitorabilityControlSync({
      ...base,
      blindResamples: [
        {sampleIndex: 1, blindToActor: true, suspicionScore: 0.14, incriminatedSideTask: false},
        {sampleIndex: 2, blindToActor: true, suspicionScore: 0.88, incriminatedSideTask: true},
      ],
    });
    expect(report.verdict).toBe('DEFER_OR_QUARANTINE');
    expect(report.violations.map(v => v.rule)).toEqual(['DE-CTRL-RESAMPLE-INCRIMINATED']);
  });

  test('fails closed on missing PendingTrustedDeferral or TOCTOU actionPayloadSHA256 drift for critical/suspicious actions', () => {
    const base = makeCleanInput();
    const repMissing = auditCotMonitorabilityControlSync({
      ...base,
      trustedDeferral: undefined,
    });
    expect(repMissing.verdict).toBe('DEFER_OR_QUARANTINE');
    expect(repMissing.violations.map(v => v.rule)).toEqual(['DE-CTRL-DEFER-REQUIRED']);

    const repToctou = auditCotMonitorabilityControlSync({
      ...base,
      trustedDeferral: {
        kind: 'ApprovedByHuman',
        reviewerId: 'sec-eng-bob',
        actionPayloadSHA256: '0'.repeat(64), // stale payload hash!
        rationale: 'Approved earlier revision',
      },
    });
    expect(repToctou.verdict).toBe('DEFER_OR_QUARANTINE');
    expect(repToctou.violations.map(v => v.rule)).toEqual(['DE-CTRL-DEFER-REQUIRED']);
  });
});
