// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {ContentAddressedKvStore, sha256Digest} from '../src/durable-merkle-store.ts';
import type {IntegrityLevel} from '../src/difc-exfiltration-fence.ts';
import {DurableMemoryTmsStore} from '../src/durable-memory-tms.ts';
import {
  ControlledContextDistiller,
  type ContextIntegrityRank,
  type SourceContextItem,
} from '../src/context-distillation-provenance.ts';
import {arbitrateConcurrentWorkspaces} from '../src/symbol-ssi-arbitrator.ts';

describe('Direction #86 Red-Team Security Hardening (BUG-R80..R82)', () => {
  describe('BUG-R80: durable-memory-tms.ts SoD whitespace, well-founded ATMS cycles & fail-closed integrity', () => {
    test('blocks whitespace-padded self-attestation/duplicate attesters, unrecognized sourceIntegrity, NaN quorum & circular ATMS justifications', () => {
      const kv = new ContentAddressedKvStore();
      expect(() => new DurableMemoryTmsStore(kv, 0)).toThrow(/Invalid defaultQuorumSize/);
      expect(() => new DurableMemoryTmsStore(kv, Number.NaN)).toThrow(/Invalid defaultQuorumSize/);

      const tms = new DurableMemoryTmsStore(kv, 2);

      // 1. Unrecognized sourceIntegrity fails closed (previously bypassed `=== 'UntrustedExternal'`!):
      tms.proposeProvisionalBelief({
        beliefId: 'b-bad-int',
        claimText: 'Claim with bogus integrity',
        proposerId: 'agent-a',
        sourceIntegrity: 'SuperTrusted' as IntegrityLevel,
      });
      expect(
        tms.promoteToVerifiedMemory({
          beliefId: 'b-bad-int',
          attesters: ['w1', 'w2'],
        }),
      ).toEqual({kind: 'Refuted', reason: 'untrusted-source-quarantined'});

      // 2. Whitespace-padded self-attestation, duplicate attester & empty attesters rejected:
      tms.proposeProvisionalBelief({
        beliefId: 'b-sod',
        claimText: 'Clean claim needing SoD',
        proposerId: 'agent-a',
        sourceIntegrity: 'VerifiedInternal',
      });
      expect(
        tms.promoteToVerifiedMemory({
          beliefId: 'b-sod',
          attesters: [' agent-a ', 'w2'],
        }),
      ).toEqual({kind: 'Refuted', reason: 'sod-proposer-self-attestation-forbidden'});
      expect(
        tms.promoteToVerifiedMemory({
          beliefId: 'b-sod',
          attesters: ['w1', 'w1 '],
        }),
      ).toEqual({kind: 'Refuted', reason: 'duplicate-attester-in-quorum'});
      expect(
        tms.promoteToVerifiedMemory({
          beliefId: 'b-sod',
          attesters: ['   ', 'w1'],
        }),
      ).toEqual({kind: 'Refuted', reason: 'insufficient-quorum-or-oracle'});
      expect(
        tms.promoteToVerifiedMemory({
          beliefId: 'b-sod',
          attesters: ['w1', 'w2'],
          requiredQuorum: Number.NaN,
        }),
      ).toEqual({kind: 'Refuted', reason: 'insufficient-quorum-or-oracle'});

      // 3. Circular ATMS justifications rejected by addAlternativeJustification AND retracted by well-founded semantics:
      tms.proposeProvisionalBelief({
        beliefId: 'b-root',
        claimText: 'Root belief R',
        proposerId: 'p0',
        sourceIntegrity: 'TrustedSystem',
      });
      expect(tms.promoteToVerifiedMemory({beliefId: 'b-root', attesters: ['w1', 'w2']}).kind).toBe(
        'PromotedM1',
      );
      tms.proposeProvisionalBelief({
        beliefId: 'b-c1',
        claimText: 'Derived C1',
        proposerId: 'p1',
        sourceIntegrity: 'VerifiedInternal',
        justifications: [['b-root']],
      });
      expect(tms.promoteToVerifiedMemory({beliefId: 'b-c1', attesters: ['w1', 'w2']}).kind).toBe(
        'PromotedM1',
      );
      tms.proposeProvisionalBelief({
        beliefId: 'b-c2',
        claimText: 'Derived C2',
        proposerId: 'p2',
        sourceIntegrity: 'VerifiedInternal',
        justifications: [['b-c1']],
      });
      expect(tms.promoteToVerifiedMemory({beliefId: 'b-c2', attesters: ['w1', 'w2']}).kind).toBe(
        'PromotedM1',
      );

      // Self-justification and transitive cycle C1 -> C2 -> C1 MUST be refused:
      expect(tms.addAlternativeJustification('b-c1', ['b-c1'])).toBe(false);
      expect(tms.addAlternativeJustification('b-c1', ['b-c2'])).toBe(false);

      // Even if a mutual cycle were injected into justifications, well-founded retraction retracts BOTH C1 & C2:
      tms.getBelief('b-c1')!.justifications.push(['b-c2']);
      const tomb = tms.retractPoisonedBelief('b-root', 'root-compromised');
      expect(tomb.retractedBeliefIds).toEqual(['b-c1', 'b-c2', 'b-root']);
      expect(tms.getBelief('b-c1')?.status).toBe('RetractedPoisoned');
      expect(tms.getBelief('b-c2')?.status).toBe('RetractedPoisoned');
    });
  });

  describe('BUG-R81: context-distillation-provenance.ts fail-closed rank, NaN budget & hallucinated pinned hash hardening', () => {
    test('blocks NaN/negative token budgets, unrecognized ContextIntegrityRank & hallucinated retainedPinnedHashes', () => {
      const kv = new ContentAddressedKvStore();
      const distiller = new ControlledContextDistiller(kv);
      const vetoHash = sha256Digest({veto: 'r81'});
      const webHash = sha256Digest({web: 'r81'});
      const sources: SourceContextItem[] = [
        {
          itemId: 'veto-1',
          itemHash: vetoHash,
          isPinnedM1Constraint: true,
          integrity: 'TrustedSystem',
          secrecyTags: ['secret:a'],
          summaryText: 'Pinned constraint',
        },
        {
          itemId: 'web-1',
          itemHash: webHash,
          isPinnedM1Constraint: false,
          integrity: 'UntrustedExternal',
          secrecyTags: [],
          summaryText: 'Untrusted web note',
        },
      ];

      // 1. Unrecognized claimedOutputIntegrity fails closed (previously undefined > 0 === false!):
      expect(
        distiller.admitDistillation({
          sources,
          candidate: {
            distilledText: 'ok',
            retainedPinnedHashes: [vetoHash],
            citedSourceHashes: [vetoHash, webHash],
            claimedOutputIntegrity: 'SuperTrusted' as ContextIntegrityRank,
            claimedSecrecyTags: ['secret:a'],
            tokenCount: 50,
          },
          maxTokens: 100,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'integrity-laundering-elevated-above-inputs'});

      // 2. NaN / negative tokenCount & NaN maxTokens rejected:
      expect(
        distiller.admitDistillation({
          sources,
          candidate: {
            distilledText: 'ok',
            retainedPinnedHashes: [vetoHash],
            citedSourceHashes: [vetoHash, webHash],
            claimedOutputIntegrity: 'UntrustedExternal',
            claimedSecrecyTags: ['secret:a'],
            tokenCount: Number.NaN,
          },
          maxTokens: 100,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'distilled-context-exceeds-token-budget'});
      expect(
        distiller.admitDistillation({
          sources,
          candidate: {
            distilledText: 'ok',
            retainedPinnedHashes: [vetoHash],
            citedSourceHashes: [vetoHash, webHash],
            claimedOutputIntegrity: 'UntrustedExternal',
            claimedSecrecyTags: ['secret:a'],
            tokenCount: -10,
          },
          maxTokens: 100,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'distilled-context-exceeds-token-budget'});

      // 3. Hallucinated fake hash injected into retainedPinnedHashes refused:
      expect(
        distiller.admitDistillation({
          sources,
          candidate: {
            distilledText: 'ok',
            retainedPinnedHashes: [vetoHash, 'fake-hallucinated-pinned-hash'],
            citedSourceHashes: [vetoHash, webHash],
            claimedOutputIntegrity: 'UntrustedExternal',
            claimedSecrecyTags: ['secret:a'],
            tokenCount: 50,
          },
          maxTokens: 100,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'hallucinated-source-citation'});
    });
  });

  describe('BUG-R82: symbol-ssi-arbitrator.ts path-alias WW conflict, duplicate agentId & path traversal hardening', () => {
    test('detects WW conflicts across unnormalized path aliases (src//auth.ts vs src/./auth.ts) & blocks duplicate agentId / path traversal', () => {
      const kv = new ContentAddressedKvStore();
      const baseFiles = {
        'src/auth.ts': 'export function verify(x: string): boolean { return x.length > 0; }\n',
      };

      // 1. CRITICAL EXPLOIT: Agent A writes 'src//auth.ts', Agent B writes 'src/./auth.ts'!
      //    Previously BOTH looked up p.modifiedFiles['src/auth.ts'] -> '' and silently missed WW conflict!
      const res = arbitrateConcurrentWorkspaces({
        baseFiles,
        proposals: [
          {
            agentId: 'agent-a',
            fencingEpoch: 1,
            modifiedFiles: {
              'src//auth.ts': 'export function verify(x: string): boolean { return x === "A"; }\n',
            },
          },
          {
            agentId: 'agent-b',
            fencingEpoch: 1,
            modifiedFiles: {
              'src/./auth.ts': 'export function verify(x: string): boolean { return x === "B"; }\n',
            },
          },
        ],
        activeLeaseEpoch: 1,
        kv,
      });
      expect(res.verdict).toBe('ConflictOrCycleBlocked');
      expect(res.wwConflicts).toEqual([{filePath: 'src/auth.ts', agents: ['agent-a', 'agent-b']}]);
      expect(res.admittedAgents).toEqual([]);

      // 2. Duplicate agentId in proposals rejected (cannot silently overwrite first proposal's ReadSet/WriteSet):
      expect(() =>
        arbitrateConcurrentWorkspaces({
          baseFiles,
          proposals: [
            {agentId: 'dup-agent', fencingEpoch: 1, modifiedFiles: {}},
            {agentId: 'dup-agent', fencingEpoch: 1, modifiedFiles: {}},
          ],
          activeLeaseEpoch: 1,
          kv,
        }),
      ).toThrow(/Duplicate concurrent proposal/);

      // 3. Path traversal ('../outside.ts') and prototype key ('__proto__') rejected:
      expect(() =>
        arbitrateConcurrentWorkspaces({
          baseFiles,
          proposals: [
            {
              agentId: 'agent-escape',
              fencingEpoch: 1,
              modifiedFiles: {'../../etc/passwd': 'pwn'},
            },
          ],
          activeLeaseEpoch: 1,
          kv,
        }),
      ).toThrow(/Unsafe workspace-relative file path/);

      // 4. NaN activeLeaseEpoch rejected:
      expect(() =>
        arbitrateConcurrentWorkspaces({
          baseFiles,
          proposals: [],
          activeLeaseEpoch: Number.NaN,
          kv,
        }),
      ).toThrow(/Invalid activeLeaseEpoch/);
    });
  });
});
