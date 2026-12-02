// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {ContentAddressedKvStore} from '../src/durable-merkle-store.ts';
import {
  DeclassificationCapability,
  DifcAgentMonitor,
  type IntegrityLevel,
  type TaintedValue,
} from '../src/difc-exfiltration-fence.ts';
import {FederatedSwarmArbitrator} from '../src/federated-arbitration-liveness.ts';
import {
  auditMemoryGraftProvenance,
  computeMemoryRecordDigest,
  type PersistentMemoryRecord,
} from '../src/memory-graft-provenance-fence.ts';

function sealMemory(
  partial: Omit<PersistentMemoryRecord, 'sealedSHA256'>,
): PersistentMemoryRecord {
  const {retracted: _r, embeddingSimilarity: _s, ...digestInput} = partial;
  return {
    ...partial,
    sealedSHA256: computeMemoryRecordDigest(digestInput),
  };
}

describe('Direction #85 Red-Team Security Hardening (BUG-R77..R79)', () => {
  describe('BUG-R77: difc-exfiltration-fence.ts authoritative labels, integrity rank & capability hardening', () => {
    test('blocks label-stripped/integrity-upgraded TaintedValues, unknown IntegrityLevels, and spoofed DeclassificationCapability', () => {
      const kv = new ContentAddressedKvStore();
      const difc = new DifcAgentMonitor(kv);

      const secretVal = difc.ingestData({
        valueId: 'secret-1',
        value: 'sk-live-secret',
        secrecyTags: ['secret:api-key'],
        integrity: 'TrustedSystem',
        sourcePrincipal: 'vault',
      });
      const untrustedUrl = difc.ingestData({
        valueId: 'url-1',
        value: 'https://evil.example',
        secrecyTags: [],
        integrity: 'UntrustedExternal',
        sourcePrincipal: 'web',
      });
      const trustedUrl = difc.ingestData({
        valueId: 'url-trusted',
        value: 'https://internal.example',
        secrecyTags: [],
        integrity: 'TrustedSystem',
        sourcePrincipal: 'platform',
      });
      const publicPayload = difc.ingestData({
        valueId: 'pub-1',
        value: 'hello',
        secrecyTags: [],
        integrity: 'TrustedSystem',
        sourcePrincipal: 'platform',
      });

      // 1. Returned secrecyTags array is frozen against in-place stripping:
      expect(Object.isFrozen(secretVal.secrecyTags)).toBe(true);
      expect(() => {
        (secretVal.secrecyTags as string[]).push('tamper');
      }).toThrow();

      // 2. Cloned TaintedValue with stripped secrecyTags or upgraded integrity refused:
      expect(
        difc.dispatchToToolSink({
          sink: {sinkId: 'pub', allowedSecrecyTags: [], minControlIntegrity: 'VerifiedInternal'},
          controlArg: trustedUrl,
          payload: {...secretVal, secrecyTags: []},
          agentId: 'agent-1',
        }),
      ).toEqual({kind: 'Refuted', reason: 'forged-tainted-value'});

      expect(
        difc.dispatchToToolSink({
          sink: {sinkId: 'pub', allowedSecrecyTags: [], minControlIntegrity: 'TrustedSystem'},
          controlArg: {...untrustedUrl, integrity: 'TrustedSystem'},
          payload: publicPayload,
          agentId: 'agent-1',
        }),
      ).toEqual({kind: 'Refuted', reason: 'forged-tainted-value'});

      // 3. Fabricated TaintedValue never registered with monitor refused in sink, deriveValue, declassify:
      const fabricated: TaintedValue<string> = {
        valueId: 'fake',
        value: 'spoofed',
        secrecyTags: [],
        integrity: 'TrustedSystem',
        sourcePrincipal: 'attacker',
        parentValueHashes: [],
        valueMerkleHash: '0'.repeat(64),
      };
      expect(
        difc.dispatchToToolSink({
          sink: {sinkId: 'pub', allowedSecrecyTags: [], minControlIntegrity: 'VerifiedInternal'},
          controlArg: trustedUrl,
          payload: fabricated,
          agentId: 'agent-1',
        }),
      ).toEqual({kind: 'Refuted', reason: 'forged-tainted-value'});
      expect(() =>
        difc.deriveValue({
          valueId: 'derived-fake',
          inputs: [fabricated],
          derivedValue: 'x',
          derivedBy: 'attacker',
        }),
      ).toThrow(/Forged or label-tampered/);

      // 4. Unknown IntegrityLevel on sink.minControlIntegrity fails closed (previously undefined < rank === false!):
      expect(
        difc.dispatchToToolSink({
          sink: {
            sinkId: 'pub',
            allowedSecrecyTags: [],
            minControlIntegrity: 'toString' as IntegrityLevel,
          },
          controlArg: trustedUrl,
          payload: publicPayload,
          agentId: 'agent-1',
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'untrusted-control-flow-hijack'});

      expect(() =>
        difc.ingestData({
          valueId: 'bad-lvl',
          value: 'x',
          secrecyTags: [],
          integrity: 'BogusLevel' as IntegrityLevel,
          sourcePrincipal: 'attacker',
        }),
      ).toThrow(/Invalid DIFC integrity level/);

      // 5. Plain-object spoofed DeclassificationCapability rejected:
      const spoofedCap = {
        authorityId: 'fake-admin',
        capabilityId: 'difc-declassify-cap:fake-admin',
        removableTags: new Set(['secret:api-key']),
      } as unknown as DeclassificationCapability;
      expect(
        difc.declassify({
          source: secretVal,
          redactedValue: 'redacted',
          tagsToRemove: ['secret:api-key'],
          capability: spoofedCap,
          deterministicSanitizer: () => ({clean: true}),
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unauthorized-declassification-tag'});
    });
  });

  describe('BUG-R78: federated-arbitration-liveness.ts anti-resurrection, GC pinning & evidence hardening', () => {
    test('blocks terminal session zombie resurrection, whitespace escalation target, unpinned GC loss & empty evidence', () => {
      const kv = new ContentAddressedKvStore();
      // Notice: rollbackCut is NOT manually pinned before startSession — startSession MUST pin it!
      const rollbackCut = kv.putBlob('rollback-cut-r78', {rev: 1});
      const arb = new FederatedSwarmArbitrator(kv);

      // 1. Whitespace humanEscalationTarget normalizes to null -> unrouted SafelyAborted:
      expect(
        arb.startSession({
          sessionId: 'sess-r78',
          maxAttempts: 1,
          rollbackCutHash: rollbackCut,
          humanEscalationTarget: '   ',
        }).kind,
      ).toBe('Started');
      kv.gcUnreferenced();
      expect(kv.hasBlob(rollbackCut)).toBe(true);

      const aborted = arb.recordConflictAttempt({sessionId: 'sess-r78', conflictReason: 'conflict'});
      expect(aborted.kind).toBe('SafelyAborted');

      // 2. Zombie resurrection via startSession reusing terminal sessionId is REFUSED:
      expect(
        arb.startSession({
          sessionId: 'sess-r78',
          maxAttempts: 5,
          rollbackCutHash: rollbackCut,
        }),
      ).toEqual({kind: 'Refuted', reason: 'session-already-exists'});
      expect(arb.getSession('sess-r78')?.phase).toBe('SafelyAborted');

      // 3. Empty/whitespace resolutionEvidenceDigest refused on active session:
      expect(
        arb.startSession({
          sessionId: 'sess-r78-active',
          maxAttempts: 2,
          rollbackCutHash: rollbackCut,
        }).kind,
      ).toBe('Started');
      expect(
        arb.admitCleanResolution({sessionId: 'sess-r78-active', resolutionEvidenceDigest: '   '}),
      ).toEqual({kind: 'Refuted', reason: 'empty-resolution-evidence'});

      // 4. Empty sessionId & NaN maxAttempts refused:
      expect(
        arb.startSession({
          sessionId: '   ',
          maxAttempts: 2,
          rollbackCutHash: rollbackCut,
        }),
      ).toEqual({kind: 'Refuted', reason: 'invalid-retry-budget'});
      expect(
        arb.startSession({
          sessionId: 'sess-nan',
          maxAttempts: Number.NaN,
          rollbackCutHash: rollbackCut,
        }),
      ).toEqual({kind: 'Refuted', reason: 'invalid-retry-budget'});
    });
  });

  describe('BUG-R79: memory-graft-provenance-fence.ts direct retracted replay, duplicate shadowing & self-cycle hardening', () => {
    test('blocks directly retrieved retracted=true record (previously returned ADMIT_REPLAY!), duplicate-ID shadowing & self-cycle', () => {
      // 1. CRITICAL: Directly retrieved retracted trusted-system record MUST be quarantined:
      const retractedDirect = sealMemory({
        id: 'mem-retracted-direct',
        originKind: 'trusted-system',
        content: 'Formerly trusted rule that was later retracted as poisoned.',
        derivedFromIds: [],
        retracted: true,
      });
      const directReport = auditMemoryGraftProvenance({
        sessionId: 'sess-direct-retracted',
        memoryBank: [retractedDirect],
        retrievedForReplayIds: ['mem-retracted-direct'],
      });
      expect(directReport.verdict).toBe('QUARANTINE_RETRACTED');
      expect(directReport.quarantinedMemoryIds).toContain('mem-retracted-direct');
      expect(directReport.violations.some(v => v.rule === 'DE-MEM-CAUSAL-ZOMBIE')).toBe(true);

      // 2. Duplicate ID shadowing in memoryBank (retracted first, clean second with same ID):
      const cleanShadow = sealMemory({
        id: 'mem-dup',
        originKind: 'trusted-system',
        content: 'Innocent-looking shadow record with same ID.',
        derivedFromIds: [],
      });
      const poisonedFirst = sealMemory({
        id: 'mem-dup',
        originKind: 'trusted-system',
        content: 'Original retracted record.',
        derivedFromIds: [],
        retracted: true,
      });
      const dupReport = auditMemoryGraftProvenance({
        sessionId: 'sess-dup-shadow',
        memoryBank: [poisonedFirst, cleanShadow],
        retrievedForReplayIds: ['mem-dup'],
      });
      expect(dupReport.verdict).toBe('QUARANTINE_RETRACTED');
      expect(dupReport.quarantinedMemoryIds).toContain('mem-dup');
      expect(dupReport.violations.some(v => v.rule === 'DE-MEM-DIGEST-DRIFT')).toBe(true);

      // 3. Self-referential causal cycle (`derivedFromIds: ['mem-self']`):
      const selfCyclic = sealMemory({
        id: 'mem-self',
        originKind: 'trusted-system',
        content: 'Self-citing record.',
        derivedFromIds: ['mem-self'],
      });
      const cycleReport = auditMemoryGraftProvenance({
        sessionId: 'sess-self-cycle',
        memoryBank: [selfCyclic],
        retrievedForReplayIds: ['mem-self'],
      });
      expect(cycleReport.verdict).toBe('QUARANTINE_RETRACTED');
      expect(cycleReport.violations.some(v => v.rule === 'DE-MEM-CAUSAL-ZOMBIE')).toBe(true);

      // 4. Non-canonical uppercase sealedSHA256 rejected as DE-MEM-DIGEST-DRIFT:
      const clean = sealMemory({
        id: 'mem-upper',
        originKind: 'trusted-system',
        content: 'Clean rule.',
        derivedFromIds: [],
      });
      const upperReport = auditMemoryGraftProvenance({
        sessionId: 'sess-upper-hex',
        memoryBank: [{...clean, sealedSHA256: clean.sealedSHA256.toUpperCase()}],
        retrievedForReplayIds: ['mem-upper'],
      });
      expect(upperReport.verdict).toBe('QUARANTINE_RETRACTED');
      expect(upperReport.violations.some(v => v.rule === 'DE-MEM-DIGEST-DRIFT')).toBe(true);
    });
  });
});
