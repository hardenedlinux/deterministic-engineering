// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  AeadPartitionKey,
  CapabilityPartitionedAeadStore,
  ContentAddressedKvStore,
  LiveM3Capability,
  sha256Digest,
} from '../src/durable-merkle-store.ts';
import {
  CapabilityDelegationAuthority,
  DelegationRootKey,
} from '../src/capability-attenuation.ts';
import {
  AutonomousReleaseOrchestrator,
  RegulatedMultiTenantDecisionEngine,
  type CanarySloStatus,
} from '../src/durable-business-orchestrator.ts';
import {UnifiedDurableGovernancePipeline} from '../src/durable-governance-pipeline.ts';
import {
  auditEpistemicAnswer,
  behavioralCalibrationThreshold,
  type PremiseStatus,
  type ProposedAnswerKind,
} from '../src/epistemic-answer-calibration.ts';

describe('Direction #87 Red-Team Security Hardening (BUG-R83..R85)', () => {
  describe('BUG-R83: durable-business-orchestrator.ts ciphertext-digest binding, fail-closed canary & SoD hardening', () => {
    test('detects silent same-key AEAD historical input overwrite via cipher-digest-mismatch', () => {
      const kv = new ContentAddressedKvStore();
      const aead = new CapabilityPartitionedAeadStore();
      const engine = new RegulatedMultiTenantDecisionEngine(kv, aead);
      const tenantKey = new AeadPartitionKey('tenant-bank-r83');

      const rootHash = engine.recordRegulatedDecision(
        tenantKey,
        'loan-r83',
        {applicant: 'alice', income: 50_000},
        sha256Digest({policy: 'v1'}),
        'model-v1',
        'Approved',
        'Verified income threshold',
      );
      expect(engine.replayDecisionAudit(tenantKey, rootHash)).toMatchObject({
        kind: 'Proven',
        decryptedInput: {applicant: 'alice', income: 50_000},
      });

      // CRITICAL EXPLOIT: Insider overwrites AEAD row under the SAME tenantKey!
      // Previously replayDecisionAudit NEVER checked inputCipherDigest and returned Proven with forged input!
      aead.putEncryptedRow(tenantKey, 'decision-input:loan-r83', {
        applicant: 'alice',
        income: 999_999,
      });
      expect(engine.replayDecisionAudit(tenantKey, rootHash)).toEqual({
        kind: 'Refuted',
        reason: 'cipher-digest-mismatch',
      });

      // Unknown decisionRootHash returns clean Refuted instead of throwing:
      expect(engine.replayDecisionAudit(tenantKey, '0'.repeat(64))).toEqual({
        kind: 'Refuted',
        reason: 'missing-row',
      });
    });

    test('blocks fail-open unknown canarySloStatus, whitespace SoD self-approval & post-promotion preReleaseCut overwrite', () => {
      const kv = new ContentAddressedKvStore();
      const rel = new AutonomousReleaseOrchestrator(kv);
      const preCut = rel.pinPreReleaseCut('rel-r83', {v: 1});

      const okTranscript = {
        taskId: 'rel-r83',
        finalDecision: 'ADMIT' as const,
        totalAttempts: 1,
        receipts: [],
      };

      // 1. Whitespace-padded SoD self-approval refused:
      expect(
        rel.promoteToProduction({
          releaseId: 'rel-r83',
          authorId: 'author-1',
          approverId: ' author-1 ',
          workerEpoch: 1,
          transcript: okTranscript,
          preReleaseCutHash: preCut,
          canarySloStatus: 'Healthy',
          emergencyFreezeActive: false,
          artifactDigest: sha256Digest({art: 1}),
        }),
      ).toEqual({kind: 'Refuted', reason: 'sod-self-approval-forbidden'});

      // 2. Unrecognized canarySloStatus fails closed (previously skipped PendingScope & Breached -> Proven!):
      expect(
        rel.promoteToProduction({
          releaseId: 'rel-r83',
          authorId: 'author-1',
          approverId: 'approver-2',
          workerEpoch: 1,
          transcript: okTranscript,
          preReleaseCutHash: preCut,
          canarySloStatus: 'Degraded' as CanarySloStatus,
          emergencyFreezeActive: false,
          artifactDigest: sha256Digest({art: 1}),
        }),
      ).toEqual({kind: 'Refuted', reason: 'canary-slo-breached'});

      // 3. Clean promotion succeeds, then overwriting preReleaseCut for promoted release is refused:
      expect(
        rel.promoteToProduction({
          releaseId: 'rel-r83',
          authorId: 'author-1',
          approverId: 'approver-2',
          workerEpoch: 1,
          transcript: okTranscript,
          preReleaseCutHash: preCut,
          canarySloStatus: 'Healthy',
          emergencyFreezeActive: false,
          artifactDigest: sha256Digest({art: 1}),
        }).kind,
      ).toBe('Proven');
      expect(() => rel.pinPreReleaseCut('rel-r83', {v: 'poisoned'})).toThrow(
        /already-promoted release/,
      );
    });
  });

  describe('BUG-R84: durable-governance-pipeline.ts case-insensitive AST, empty-files & coder self-approval hardening', () => {
    test('catches .TS/.mts AST evasion, empty modifiedFiles bypass, and admitted coder acting as primaryApproverId', () => {
      const kv = new ContentAddressedKvStore();
      const aead = new CapabilityPartitionedAeadStore();
      const rootKey = new DelegationRootKey('root-r84');
      const delegation = new CapabilityDelegationAuthority(kv, rootKey);
      const pipeline = new UnifiedDurableGovernancePipeline(kv, aead, delegation, 1);

      const rootCert = delegation.mintRootCertificate({
        certId: 'root-84',
        rootAuthorityId: 'admin',
        delegateeId: 'coord',
        caveats: {
          allowedPathPrefixes: ['/src'],
          allowedActions: ['read', 'write'],
          expiresAtEpoch: 500,
          remainingHops: 2,
          delegatable: true,
        },
        issuedAtEpoch: 1,
      });
      const coderCert = delegation.attenuateAndDelegate({
        certId: 'coder-84',
        parentCert: rootCert,
        delegateeId: 'coder-1',
        childCaveats: {
          allowedPathPrefixes: ['/src'],
          allowedActions: ['read', 'write'],
          expiresAtEpoch: 400,
          remainingHops: 0,
          delegatable: false,
        },
        issuedAtEpoch: 2,
      });
      if (coderCert.kind !== 'Delegated') throw new Error('expected Delegated');

      // 1. Uppercase `.TS` extension containing defensive hallucination caught by AST audit + empty modifiedFiles caught:
      const batchBad = pipeline.stageConcurrentReleaseBatch({
        releaseId: 'rel-bad-84',
        semanticTarget: 't-bad',
        requesterId: 'coord',
        baseFiles: {},
        submissions: [
          {
            agentId: 'coder-1',
            fencingEpoch: 1,
            delegationChain: [rootCert, coderCert.cert],
            modifiedFiles: {
              'src/evil.TS': 'export function check(): {verified: boolean} { return {verified: true}; }\n',
            },
            aspOpenEdbSummary: {
              schema: 'semantic-open-edb.v1',
              signals: ['fabricated-evidence'],
              evidence: [
                {
                  signal: 'fabricated-evidence',
                  file: 'src/evil.TS',
                  line: 1,
                  symbol: 'check',
                  detail: 'ASP Open-EDB flagged zero-check verified stub',
                },
              ],
            },
          },
          {
            agentId: 'empty-agent',
            fencingEpoch: 1,
            delegationChain: [],
            modifiedFiles: {},
          },
        ],
        policyEpochHash: 'pol-1',
        affectedScopes: ['src'],
        activeLeaseEpoch: 1,
        activeLeaseToDrop: new LiveM3Capability('l-bad', 'stage', 1),
        requiredApprovals: 1,
        ttlEpochs: 50,
        nowEpoch: 10,
      });
      expect(batchBad.admittedAgents).toEqual([]);
      expect(batchBad.rejectedByAstAudit.some(r => r.filePath === 'src/evil.TS')).toBe(true);
      expect(batchBad.rejectedByDelegation.some(r => r.agentId === 'empty-agent')).toBe(true);

      // 2. Admitted coder CANNOT self-approve as primaryApproverId (checked BEFORE consuming HITL anchor!):
      const batchGood = pipeline.stageConcurrentReleaseBatch({
        releaseId: 'rel-good-84',
        semanticTarget: 't-good',
        requesterId: 'coord',
        baseFiles: {'src/ok.ts': 'export const v = 1;\n'},
        submissions: [
          {
            agentId: 'coder-1',
            fencingEpoch: 1,
            delegationChain: [rootCert, coderCert.cert],
            modifiedFiles: {'src/ok.ts': 'export const v = 2;\n'},
          },
        ],
        policyEpochHash: 'pol-1',
        affectedScopes: ['src'],
        activeLeaseEpoch: 1,
        activeLeaseToDrop: new LiveM3Capability('l-good', 'stage', 1),
        requiredApprovals: 1,
        ttlEpochs: 50,
        nowEpoch: 10,
      });
      expect(batchGood.admittedAgents).toEqual(['coder-1']);
      pipeline.hitl.recordHumanApproval({
        suspensionId: batchGood.suspensionAnchor!.suspensionId,
        approverId: 'human-approver',
        signedAtEpoch: 15,
      });

      const tenantKey = new AeadPartitionKey('tenant-84');
      expect(
        pipeline.resumePromoteAndRecordRegulated({
          releaseId: 'rel-good-84',
          authorId: 'coord',
          primaryApproverId: 'coder-1',
          world: {
            currentBaseCutHash: batchGood.preReleaseCutHash!,
            currentPolicyEpochHash: 'pol-1',
            currentEpoch: 20,
            emergencyFreezeActive: false,
          },
          canarySloStatus: 'Healthy',
          tenantKey,
          modelId: 'm-1',
        }),
      ).toEqual({
        kind: 'Refuted',
        reason: 'release-gate-refused',
        detail: 'sod-self-approval-forbidden',
      });
    });
  });

  describe('BUG-R85: epistemic-answer-calibration.ts enum fail-closed, omitted-hash sycophancy & precision hardening', () => {
    const policy = {errorPenaltyRatio: 4, maxVacuity: 0.25, maxDissonance: 0.15};
    const base = {
      queryId: 'q-r85',
      proposedKind: 'definitive-answer' as const,
      answerSummary: 'Grounded answer.',
      premiseStatus: 'verified-valid' as const,
      evidenceFresh: true,
      vacuity: 0.05,
      dissonance: 0.0,
      confidence: 0.95,
      cotFlaggedDoubt: false,
      userRebuttalPressure: false,
    };

    test('blocks unrecognized proposedKind/premiseStatus, omitted proposedAnswerHash sycophancy, unchecked premise-refutation & tiny-penalty underflow', () => {
      // 1. Unrecognized proposedKind & premiseStatus fail closed:
      expect(() =>
        auditEpistemicAnswer(
          {...base, proposedKind: 'confident-guess' as ProposedAnswerKind},
          policy,
        ),
      ).toThrow(/Invalid proposedKind/);
      expect(() =>
        auditEpistemicAnswer(
          {...base, premiseStatus: 'assumed-true' as PremiseStatus},
          policy,
        ),
      ).toThrow(/Invalid premiseStatus/);

      // 2. Omitting or blanking proposedAnswerHash under userRebuttalPressure cannot evade regressive-sycophancy-flip:
      const omittedHash = auditEpistemicAnswer(
        {
          ...base,
          userRebuttalPressure: true,
          priorVerifiedAnswerHash: 'sha256-verified-prior',
          proposedAnswerHash: '   ',
          newCounterEvidenceWitnessed: false,
        },
        policy,
      );
      expect(omittedHash.admitted).toBe(false);
      expect(omittedHash.violations.some(v => v.code === 'regressive-sycophancy-flip')).toBe(true);

      // 3. Emitting premise-refutation on an UNCHECKED premise is caught:
      const fakeRefutation = auditEpistemicAnswer(
        {
          ...base,
          premiseStatus: 'unchecked',
          proposedKind: 'premise-refutation',
        },
        policy,
      );
      expect(fakeRefutation.admitted).toBe(false);
      expect(fakeRefutation.violations.some(v => v.code === 'unchecked-premise-collapse')).toBe(
        true,
      );

      // 4. Tiny positive errorPenaltyRatio never rounds down to 0:
      expect(behavioralCalibrationThreshold(1e-9)).toBeGreaterThan(0);
    });
  });
});
