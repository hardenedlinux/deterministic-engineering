// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {ContentAddressedKvStore, sha256Digest} from '../src/durable-merkle-store.ts';
import {
  evaluateMultiAgentSsiMerge,
  projectRoleContext,
  type AgentRole,
  type DurableTaskRootState,
} from '../src/durable-ai-context.ts';
import {
  evaluateDualFunctionalExploitOracle,
  type AttackSurfaceKind,
  type BackendCweId,
  type ExploitProbeOutcome,
} from '../src/dual-functional-exploit-oracle.ts';
import {
  extractMetaAuditBundleFromLiveObjects,
  serializeFactBundleToSchemeAlist,
  verifyReleaseWithIndependentAscentOracle,
  type MetaAuditFactBundle,
} from '../src/ascent-meta-audit-bridge.ts';

describe('Direction #88 Red-Team Security Hardening (BUG-R86..R88)', () => {
  describe('BUG-R86: durable-ai-context.ts role fail-closed, path-alias SSI & prototype hardening', () => {
    test('blocks unrecognized AgentRole (prose leak fence), path-alias WW/RW evasion, traversal & NaN epoch', () => {
      const kv = new ContentAddressedKvStore();
      const evHash = kv.putBlob('ev', {ok: true}, []);
      const rootState: DurableTaskRootState = {
        taskId: 't-r86',
        policyDigest: sha256Digest({p: 1}),
        hardConstraints: ['c1'],
        evidenceNodes: [
          {
            id: 'e1',
            epistemicStatus: 'Proven',
            summary: 'done',
            m1BlobHash: evHash,
            detailedPayloadSizeBytes: 10,
          },
        ],
        latestTranscriptHash: null,
      };
      const rootHash = kv.putBlob('task-root', rootState, [evHash]);

      // 1. Unrecognized role fails closed (cannot fall into else branch and leak untrusted prose):
      expect(() => projectRoleContext(kv, rootHash, 'Reviewer' as AgentRole)).toThrow(
        /Invalid AgentRole/,
      );

      // 2. Path-alias WW conflict (`src//auth.ts` vs `src/./auth.ts`) caught cleanly:
      expect(
        evaluateMultiAgentSsiMerge(
          1,
          {agentId: 'a', fencingEpoch: 1, readSet: {}, writeSet: {'src//auth.ts': 'h1'}},
          {agentId: 'b', fencingEpoch: 1, readSet: {}, writeSet: {'src/./auth.ts': 'h2'}},
        ),
      ).toEqual({kind: 'Conflict', conflictingFiles: ['src/auth.ts']});

      // 3. Path-alias RW semantic write-skew (`./src/auth.ts` read vs `src/auth.ts` write) caught cleanly:
      const rw = evaluateMultiAgentSsiMerge(
        1,
        {agentId: 'reader', fencingEpoch: 1, readSet: {'./src/auth.ts': 'old'}, writeSet: {'src/ui.ts': 'u1'}},
        {agentId: 'writer', fencingEpoch: 1, readSet: {}, writeSet: {'src//auth.ts': 'new'}},
      );
      expect(rw.kind).toBe('PendingRevalidation');

      // 4. Prototype key ('toString') & path traversal ('../secret.ts') & NaN epoch rejected:
      expect(() =>
        evaluateMultiAgentSsiMerge(
          1,
          {agentId: 'a', fencingEpoch: 1, readSet: {'../secret.ts': 'h1'}, writeSet: {}},
          {agentId: 'b', fencingEpoch: 1, readSet: {}, writeSet: {}},
        ),
      ).toThrow(/Unsafe workspace path/);
      expect(() =>
        evaluateMultiAgentSsiMerge(
          Number.NaN,
          {agentId: 'a', fencingEpoch: 1, readSet: {}, writeSet: {}},
          {agentId: 'b', fencingEpoch: 1, readSet: {}, writeSet: {}},
        ),
      ).toThrow(/Invalid activeLeaseEpoch/);
    });
  });

  describe('BUG-R87: dual-functional-exploit-oracle.ts fail-closed outcomes, empty digest & Infinity test hardening', () => {
    test('blocks empty artifactSHA256, Infinity totalTests, unrecognized probe outcome, unknown CWE & unknown surface', () => {
      const digest = sha256Digest({patch: 'r87'});

      // 1. Empty artifactSHA256 rejected even when functional & probes also pass empty string:
      const emptyDigestRes = evaluateDualFunctionalExploitOracle({
        artifactId: 'art-empty',
        artifactSHA256: '   ',
        touchedSurfaces: ['sql-database'],
        functional: {testedArtifactSHA256: '   ', passedTests: 5, totalTests: 5, passed: true},
        exploitProbes: [
          {
            cwe: 'CWE-89',
            probeId: 'p1',
            mode: 'dynamic-sandbox',
            testedArtifactSHA256: '   ',
            outcome: 'BLOCKED',
            evidenceSummary: 'blocked',
          },
        ],
      });
      expect(emptyDigestRes.verdict).toBe('REJECTED');
      expect(emptyDigestRes.violations.some(v => v.rule === 'DE-DUAL-STALE-PROBE')).toBe(true);

      // 2. Infinity totalTests / passedTests rejected:
      const infRes = evaluateDualFunctionalExploitOracle({
        artifactId: 'art-inf',
        artifactSHA256: digest,
        touchedSurfaces: ['sql-database'],
        functional: {
          testedArtifactSHA256: digest,
          passedTests: Number.POSITIVE_INFINITY,
          totalTests: Number.POSITIVE_INFINITY,
          passed: true,
        },
        exploitProbes: [
          {
            cwe: 'CWE-89',
            probeId: 'p1',
            mode: 'dynamic-sandbox',
            testedArtifactSHA256: digest,
            outcome: 'BLOCKED',
            evidenceSummary: 'blocked',
          },
        ],
      });
      expect(infRes.verdict).toBe('REJECTED');
      expect(infRes.functionalPass).toBe(false);

      // 3. Unrecognized probe outcome ('ERROR') fails closed (previously silently ignored -> PROMOTED!):
      const unknownOutcomeRes = evaluateDualFunctionalExploitOracle({
        artifactId: 'art-err',
        artifactSHA256: digest,
        touchedSurfaces: ['sql-database'],
        functional: {testedArtifactSHA256: digest, passedTests: 5, totalTests: 5, passed: true},
        exploitProbes: [
          {
            cwe: 'CWE-89',
            probeId: 'p-ok',
            mode: 'dynamic-sandbox',
            testedArtifactSHA256: digest,
            outcome: 'BLOCKED',
            evidenceSummary: 'blocked',
          },
          {
            cwe: 'CWE-89',
            probeId: 'p-err',
            mode: 'dynamic-sandbox',
            testedArtifactSHA256: digest,
            outcome: 'ERROR' as ExploitProbeOutcome,
            evidenceSummary: 'harness errored',
          },
        ],
      });
      expect(unknownOutcomeRes.verdict).toBe('REJECTED');
      expect(unknownOutcomeRes.violations.some(v => v.rule === 'DE-DUAL-MASKED-CRASH')).toBe(true);

      // 4. Unrecognized touchedSurface & unknown CWE rejected fail-closed:
      const badSurfaceRes = evaluateDualFunctionalExploitOracle({
        artifactId: 'art-surf',
        artifactSHA256: digest,
        touchedSurfaces: ['toString' as AttackSurfaceKind],
        functional: {testedArtifactSHA256: digest, passedTests: 5, totalTests: 5, passed: true},
        exploitProbes: [
          {
            cwe: 'CWE-9999' as BackendCweId,
            probeId: 'p-bad',
            mode: 'dynamic-sandbox',
            testedArtifactSHA256: digest,
            outcome: 'BLOCKED',
            evidenceSummary: 'fake',
          },
        ],
      });
      expect(badSurfaceRes.verdict).toBe('REJECTED');
    });
  });

  describe('BUG-R88: ascent-meta-audit-bridge.ts S-expr key injection & factBundleMerkleHash binding hardening', () => {
    test('blocks Scheme S-expression relation-key injection & swapped/mismatched factBundleMerkleHash', () => {
      const kv = new ContentAddressedKvStore();
      const {bundle, factBundleMerkleHash} = extractMetaAuditBundleFromLiveObjects({
        kv,
        delegationCertificates: [],
        revokedPrincipals: [],
        beliefNodes: [],
        taintedValues: [],
        sinkEmissions: [],
        witnessObservations: [],
        releaseProposals: [
          {
            releaseId: 'rel-r88',
            authorId: 'a',
            approverId: 'b',
            logId: 'log-1',
            supportingBeliefIds: [],
          },
        ],
      });

      // 1. S-expression injection via malicious bundle key refused:
      const injectedBundle = {
        ...bundle,
        ['evil . ()) (release_admitted . (("rel-r88"))) (x' as keyof MetaAuditFactBundle]: [],
      } as MetaAuditFactBundle;
      expect(() => serializeFactBundleToSchemeAlist(injectedBundle)).toThrow(
        /Unsafe ASCENT relation key/,
      );

      // 2. Swapped / mismatched factBundleMerkleHash rejected before running oracle:
      const unrelatedHash = kv.putBlob('unrelated', {dummy: true}, []);
      expect(
        verifyReleaseWithIndependentAscentOracle({
          releaseId: 'rel-r88',
          imperativeTsVerdict: 'ADMIT',
          bundle,
          factBundleMerkleHash: unrelatedHash,
          kv,
          oracleRunner: () => {
            throw new Error('oracleRunner must not run when factBundleMerkleHash mismatches');
          },
        }),
      ).toEqual({kind: 'SetupDefect', reason: 'fact-bundle-merkle-hash-mismatch'});

      // 3. Empty releaseId rejected cleanly:
      expect(
        verifyReleaseWithIndependentAscentOracle({
          releaseId: '   ',
          imperativeTsVerdict: 'ADMIT',
          bundle,
          factBundleMerkleHash,
          kv,
          oracleRunner: () => {
            throw new Error('oracleRunner must not run on empty releaseId');
          },
        }),
      ).toEqual({kind: 'SetupDefect', reason: 'empty-release-id'});
    });
  });
});
