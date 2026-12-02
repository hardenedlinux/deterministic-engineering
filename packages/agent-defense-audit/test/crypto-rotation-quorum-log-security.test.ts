// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {ContentAddressedKvStore} from '../src/durable-merkle-store.ts';
import {RotatableTenantAeadKeyRing} from '../src/key-rotation-crypto-shredding.ts';
import {
  computeRfc6962Root,
  CoordinatorSigningKey,
  generateConsistencyProof,
  generateInclusionProof,
  rfc6962HashLeaf,
  rfc6962HashNode,
  VerifiableTransparencyLog,
  verifyConsistencyProof,
  verifyInclusionProof,
  verifySignedTreeHead,
} from '../src/transparency-log-equivocation.ts';
import {
  buildThresholdCheckpoint,
  IndependentTransparencyWitness,
  verifyThresholdCosignedCheckpoint,
  verifyWitnessCosignature,
  WitnessCosigningKey,
} from '../src/witness-quorum-finality.ts';

function flipCanonicalBase64PaddingBit(sigBase64: string): string {
  // Ed25519 64-byte base64 has 86 chars + "=="; the 86th char (index 85) has 4 unused lower bits.
  // Flipping bit 0 of the 6-bit alphabet index produces a non-canonical encoding of the exact same 64 bytes!
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const ch = sigBase64[85]!;
  const idx = alphabet.indexOf(ch);
  const mutatedChar = alphabet[idx ^ 1]!;
  return `${sigBase64.slice(0, 85)}${mutatedChar}==`;
}

describe('Direction #81 Red-Team Security Hardening (BUG-R65..R67)', () => {
  describe('BUG-R65: key-rotation-crypto-shredding.ts AEAD/epoch/R3 hardening', () => {
    test('rejects 4-byte truncated GCM authTag, non-96-bit IV, and dirty hex suffixes', () => {
      const kv = new ContentAddressedKvStore();
      const ring = new RotatableTenantAeadKeyRing('tenant-gcm', 1);
      const enc = ring.encryptEnvelope({
        kv,
        recordId: 'rec-1',
        plaintext: {secret: 'value'},
      });
      expect(enc.kind).toBe('Proven');
      if (enc.kind !== 'Proven') throw new Error('expected Proven');

      // 4-byte (8 hex char) truncated GCM tag attack:
      expect(
        ring.decryptEnvelope({
          ...enc.envelope,
          authTagHex: enc.envelope.authTagHex.slice(0, 8),
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'aead-authentication-failed'});

      // Non-96-bit IV (16 bytes / 32 hex chars) and empty IV:
      expect(
        ring.decryptEnvelope({
          ...enc.envelope,
          ivHex: `${enc.envelope.ivHex}00000000`,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'aead-authentication-failed'});
      expect(
        ring.decryptEnvelope({
          ...enc.envelope,
          ivHex: '',
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'aead-authentication-failed'});

      // Dirty non-hex suffix (Node Buffer.from(..., 'hex') silently truncates at 'z'!):
      expect(
        ring.decryptEnvelope({
          ...enc.envelope,
          ciphertextHex: `${enc.envelope.ciphertextHex}zz`,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'aead-authentication-failed'});
    });

    test('rejects tampered plaintextDigestHex in decryptEnvelope and rewrapEnvelopeToActiveEpoch without crashing', () => {
      const kv = new ContentAddressedKvStore();
      const ring = new RotatableTenantAeadKeyRing('tenant-digest', 1);
      const enc = ring.encryptEnvelope({
        kv,
        recordId: 'rec-digest',
        plaintext: {amount: 42},
      });
      if (enc.kind !== 'Proven') throw new Error('expected Proven');
      ring.rotateEpoch();

      const tampered = {
        ...enc.envelope,
        plaintextDigestHex: '0'.repeat(64),
      };

      expect(ring.decryptEnvelope(tampered)).toMatchObject({
        kind: 'Refuted',
        reason: 'aead-authentication-failed',
      });
      // Previously threw uncaught "Invariant breach" Error instead of clean Refuted verdict:
      expect(
        ring.rewrapEnvelopeToActiveEpoch({kv, envelope: tampered}),
      ).toMatchObject({
        kind: 'Refuted',
        reason: 'aead-authentication-failed',
      });
    });

    test('blocks NaN/non-integer epoch bypasses and empty identifiers', () => {
      const kv = new ContentAddressedKvStore();
      expect(() => new RotatableTenantAeadKeyRing('   ', 1)).toThrow(/Invalid tenantId/);

      const ring = new RotatableTenantAeadKeyRing('tenant-epoch', 1);
      const enc = ring.encryptEnvelope({
        kv,
        recordId: 'rec-e1',
        plaintext: {ok: true},
      });
      if (enc.kind !== 'Proven') throw new Error('expected Proven');

      // NaN write epoch:
      expect(
        ring.encryptEnvelope({
          kv,
          recordId: 'rec-nan',
          plaintext: {ok: true},
          requestedWriteEpoch: Number.NaN,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'stale-or-mismatched-write-epoch'});

      // NaN envelope.keyEpoch in rewrap (activeEpoch <= NaN is false in JS!):
      expect(
        ring.rewrapEnvelopeToActiveEpoch({
          kv,
          envelope: {...enc.envelope, keyEpoch: Number.NaN},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'rewrap-epoch-not-strictly-advancing'});

      // NaN / fractional / empty reason in cryptoShredEpoch:
      expect(() =>
        ring.cryptoShredEpoch({kv, epoch: Number.NaN, reason: 'gdpr'}),
      ).toThrow(/Invalid crypto-shred epoch/);
      expect(() =>
        ring.cryptoShredEpoch({kv, epoch: 1.5, reason: 'gdpr'}),
      ).toThrow(/Invalid crypto-shred epoch/);
      expect(() =>
        ring.cryptoShredEpoch({kv, epoch: 1, reason: '   '}),
      ).toThrow(/Invalid crypto-shred reason/);
    });

    test('enforces R3 assertM1Persistable in encryptEnvelope (blocks non-enumerable/Symbol M3 leaks & Map/Set)', () => {
      const kv = new ContentAddressedKvStore();
      const ring = new RotatableTenantAeadKeyRing('tenant-r3', 1);

      // Non-enumerable M3 capability leak:
      const hiddenNonEnum: Record<string, unknown> = {safe: 1};
      Object.defineProperty(hiddenNonEnum, 'secretRing', {
        value: ring,
        enumerable: false,
      });
      expect(() =>
        ring.encryptEnvelope({kv, recordId: 'rec-leak-1', plaintext: hiddenNonEnum}),
      ).toThrow(/R3 ReachabilityLeakError/);

      // Symbol-keyed M3 capability leak:
      const sym = Symbol('hidden-key');
      const hiddenSym = {safe: 1, [sym]: ring};
      expect(() =>
        ring.encryptEnvelope({kv, recordId: 'rec-leak-2', plaintext: hiddenSym}),
      ).toThrow(/R3 ReachabilityLeakError/);

      // Non-M1 containers (Map / Set / undefined):
      expect(() =>
        ring.encryptEnvelope({kv, recordId: 'rec-map', plaintext: new Map([['k', 'v']])}),
      ).toThrow(/R3 ReachabilityLeakError/);
      expect(() =>
        ring.encryptEnvelope({kv, recordId: 'rec-undef', plaintext: undefined}),
      ).toThrow(/Invalid plaintext/);
    });
  });

  describe('BUG-R66: witness-quorum-finality.ts Sybil, collusion, digest & key-type hardening', () => {
    function buildBaseFixture() {
      const coordKey = new CoordinatorSigningKey('log-bft-r66');
      const log = new VerifiableTransparencyLog(coordKey);
      log.appendEntry({seq: 0, msg: 'genesis'});
      const sth = log.issueSignedTreeHead(1);

      const wKeys = ['w1', 'w2', 'w3', 'w4'].map(id => new WitnessCosigningKey(id));
      const witnesses = wKeys.map(
        k => new IndependentTransparencyWitness(k, 'log-bft-r66', coordKey.publicKeyPem),
      );
      const roster = Object.fromEntries(wKeys.map(k => [k.witnessId, k.publicKeyPem]));
      return {coordKey, sth, wKeys, witnesses, roster};
    }

    test('blocks Sybil duplicate witness public keys (including PEM whitespace variants) in roster', () => {
      const {coordKey, sth, wKeys} = buildBaseFixture();
      const sybilKey = wKeys[0]!;
      const sybilPemWithWhitespace = `\n  ${sybilKey.publicKeyPem.trim()}  \n`;

      const sybilRoster: Record<string, string> = {
        w1: sybilKey.publicKeyPem,
        w2: sybilPemWithWhitespace,
        w3: sybilKey.publicKeyPem,
        w4: wKeys[3]!.publicKeyPem,
      };
      const c1 = sybilKey.cosignTreeHead(sth);
      const qc = buildThresholdCheckpoint(sth, [
        c1,
        {...c1, witnessId: 'w2'},
        {...c1, witnessId: 'w3'},
      ]);

      const verdict = verifyThresholdCosignedCheckpoint({
        checkpoint: qc,
        coordinatorPublicKeyPem: coordKey.publicKeyPem,
        witnessRosterPublicKeys: sybilRoster,
        maxByzantineFaults: 1,
        threshold: 3,
      });
      expect(verdict.kind).toBe('Refuted');
      if (verdict.kind === 'Refuted') {
        expect(verdict.reason).toBe('unsafe-quorum-parameters');
        expect(verdict.detail).toContain('duplicate-witness-public-key');
      }
    });

    test('blocks Coordinator-Witness key collusion in roster', () => {
      const {coordKey, sth, wKeys} = buildBaseFixture();
      const colludingRoster: Record<string, string> = {
        w1: coordKey.publicKeyPem,
        w2: wKeys[1]!.publicKeyPem,
        w3: wKeys[2]!.publicKeyPem,
        w4: wKeys[3]!.publicKeyPem,
      };
      const qc = buildThresholdCheckpoint(
        sth,
        wKeys.slice(1).map(k => k.cosignTreeHead(sth)),
      );

      const verdict = verifyThresholdCosignedCheckpoint({
        checkpoint: qc,
        coordinatorPublicKeyPem: coordKey.publicKeyPem,
        witnessRosterPublicKeys: colludingRoster,
        maxByzantineFaults: 1,
        threshold: 3,
      });
      expect(verdict.kind).toBe('Refuted');
      if (verdict.kind === 'Refuted') {
        expect(verdict.reason).toBe('unsafe-quorum-parameters');
        expect(verdict.detail).toContain('coordinator-witness-key-collusion');
      }
    });

    test('blocks tampered checkpointDigest, prototype witnessId, non-Ed25519 keys, and non-canonical Base64 sigs', () => {
      const {coordKey, sth, wKeys, roster} = buildBaseFixture();
      const cosigs = wKeys.slice(0, 3).map(k => k.cosignTreeHead(sth));
      const validQc = buildThresholdCheckpoint(sth, cosigs);

      // 1. Tampered checkpointDigest:
      expect(
        verifyThresholdCosignedCheckpoint({
          checkpoint: {...validQc, checkpointDigest: 'f'.repeat(64)},
          coordinatorPublicKeyPem: coordKey.publicKeyPem,
          witnessRosterPublicKeys: roster,
          maxByzantineFaults: 1,
          threshold: 3,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'checkpoint-digest-mismatch'});

      // 2. Prototype-chain witnessId ("toString" / "constructor"):
      const protoQc = buildThresholdCheckpoint(sth, [
        cosigs[0]!,
        cosigs[1]!,
        {...cosigs[2]!, witnessId: 'toString'},
      ]);
      expect(
        verifyThresholdCosignedCheckpoint({
          checkpoint: protoQc,
          coordinatorPublicKeyPem: coordKey.publicKeyPem,
          witnessRosterPublicKeys: roster,
          maxByzantineFaults: 1,
          threshold: 3,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-witness', detail: 'toString'});

      // 3. Non-Ed25519 (ECDSA P-256) key in roster & malformed coordinator PEM do not crash:
      const ecKey = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
      const ecPubPem = ecKey.publicKey.export({type: 'spki', format: 'pem'}).toString();
      expect(
        verifyThresholdCosignedCheckpoint({
          checkpoint: validQc,
          coordinatorPublicKeyPem: coordKey.publicKeyPem,
          witnessRosterPublicKeys: {...roster, w4: ecPubPem},
          maxByzantineFaults: 1,
          threshold: 3,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unsafe-quorum-parameters'});

      expect(
        verifyThresholdCosignedCheckpoint({
          checkpoint: validQc,
          coordinatorPublicKeyPem: 'NOT-A-PEM',
          witnessRosterPublicKeys: roster,
          maxByzantineFaults: 1,
          threshold: 3,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'invalid-coordinator-signature'});

      // 4. Non-canonical Base64 padding bits in witness cosignature:
      const mutatedSig = flipCanonicalBase64PaddingBit(cosigs[0]!.cosignatureBase64);
      expect(
        verifyWitnessCosignature(
          {...cosigs[0]!, cosignatureBase64: mutatedSig},
          sth,
          wKeys[0]!.publicKeyPem,
        ),
      ).toBe(false);
    });

    test('defeats pipe-delimiter collision between witnessId and logId in cosignature message', () => {
      const coordB = new CoordinatorSigningKey('logB');
      const logB = new VerifiableTransparencyLog(coordB);
      logB.appendEntry({x: 1});
      const sthB = logB.issueSignedTreeHead(1);

      const witnessPipe = new WitnessCosigningKey('w1|logA');
      const cosigPipe = witnessPipe.cosignTreeHead(sthB);
      expect(verifyWitnessCosignature(cosigPipe, sthB, witnessPipe.publicKeyPem)).toBe(true);

      // Attempt to replay the exact signature bytes under witnessId='w1' and logId='logA|logB':
      const forgedSth = {...sthB, logId: 'logA|logB'};
      const forgedCosig = {...cosigPipe, witnessId: 'w1', logId: 'logA|logB'};
      expect(verifyWitnessCosignature(forgedCosig, forgedSth, witnessPipe.publicKeyPem)).toBe(
        false,
      );
    });
  });

  describe('BUG-R67: transparency-log-equivocation.ts RFC 6962 NaN/hex/key/R3 hardening', () => {
    test('blocks NaN, fractional sizes, and dirty-hex suffixes in verifyInclusionProof & verifyConsistencyProof', () => {
      const leaf0 = Buffer.from('{"k":0}', 'utf8');
      const leaf1 = Buffer.from('{"k":1}', 'utf8');
      const h0 = rfc6962HashLeaf(leaf0);
      const h1 = rfc6962HashLeaf(leaf1);
      const root2 = rfc6962HashNode(h0, h1).toString('hex');

      // NaN inclusion bypass (previously fn=NaN, sn=NaN -> >>=1 turned both into 0 and returned true!):
      expect(
        verifyInclusionProof({
          leafBytes: leaf0,
          index: Number.NaN,
          treeSize: Number.NaN,
          proofHex: [h1.toString('hex')],
          expectedRootHex: root2,
        }),
      ).toBe(false);

      // Fractional treeSize / index:
      expect(
        verifyInclusionProof({
          leafBytes: leaf0,
          index: 0.5,
          treeSize: 1.5,
          proofHex: [h1.toString('hex')],
          expectedRootHex: root2,
        }),
      ).toBe(false);

      // Dirty non-hex suffix (Node Buffer.from(..., 'hex') silently stops at 'z'!):
      expect(
        verifyInclusionProof({
          leafBytes: leaf0,
          index: 0,
          treeSize: 2,
          proofHex: [`${h1.toString('hex')}zzzz`],
          expectedRootHex: root2,
        }),
      ).toBe(false);
      expect(
        verifyInclusionProof({
          leafBytes: leaf0,
          index: 0,
          treeSize: 2,
          proofHex: [h1.toString('hex')],
          expectedRootHex: `${root2}zzzz`,
        }),
      ).toBe(false);

      // NaN consistency proof bypass:
      expect(
        verifyConsistencyProof({
          firstSize: Number.NaN,
          secondSize: Number.NaN,
          firstRootHex: h0.toString('hex'),
          secondRootHex: root2,
          proofHex: [h0.toString('hex'), h1.toString('hex')],
        }),
      ).toBe(false);

      // firstSize = 0 with bogus non-empty-tree root MUST be rejected:
      expect(
        verifyConsistencyProof({
          firstSize: 0,
          secondSize: 2,
          firstRootHex: 'a'.repeat(64),
          secondRootHex: root2,
          proofHex: [],
        }),
      ).toBe(false);

      // Genuine firstSize = 0 with RFC 6962 SHA-256("") empty root succeeds:
      const emptyRootHex = createHash('sha256').update(Buffer.alloc(0)).digest('hex');
      expect(computeRfc6962Root([]).toString('hex')).toBe(emptyRootHex);
      expect(
        verifyConsistencyProof({
          firstSize: 0,
          secondSize: 2,
          firstRootHex: emptyRootHex,
          secondRootHex: root2,
          proofHex: [],
        }),
      ).toBe(true);

      // Generators reject NaN / fractional bounds cleanly (no stack overflow):
      expect(() => generateInclusionProof(Number.NaN, [leaf0, leaf1])).toThrow(/out of bounds/);
      expect(() => generateConsistencyProof(Number.NaN, 2, [leaf0, leaf1])).toThrow(
        /Invalid consistency bounds/,
      );
    });

    test('blocks malformed PEM, non-Ed25519 keys, NaN STH fields, non-canonical Base64 sigs, and R3 leaks in log', () => {
      const coord = new CoordinatorSigningKey('log-r67');
      const log = new VerifiableTransparencyLog(coord);
      log.appendEntry({seq: 0});
      const sth = log.issueSignedTreeHead(1);

      expect(verifySignedTreeHead(sth, coord.publicKeyPem)).toBe(true);

      // Malformed PEM returns false cleanly (no uncaught crypto error):
      expect(verifySignedTreeHead(sth, 'NOT-A-VALID-PEM')).toBe(false);

      // Non-Ed25519 ECDSA key returns false cleanly:
      const ecKey = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
      const ecPubPem = ecKey.publicKey.export({type: 'spki', format: 'pem'}).toString();
      expect(verifySignedTreeHead(sth, ecPubPem)).toBe(false);

      // Non-canonical Base64 padding bits in STH signature:
      expect(
        verifySignedTreeHead(
          {...sth, signatureBase64: flipCanonicalBase64PaddingBit(sth.signatureBase64)},
          coord.publicKeyPem,
        ),
      ).toBe(false);

      // NaN / negative treeSize & epoch rejected on sign and verify:
      expect(() => coord.signTreeHead(Number.NaN, sth.rootHashHex, 1)).toThrow(/Invalid STH treeSize/);
      expect(() => coord.signTreeHead(1, sth.rootHashHex, -1)).toThrow(/Invalid STH epoch/);
      expect(verifySignedTreeHead({...sth, treeSize: Number.NaN}, coord.publicKeyPem)).toBe(false);

      // VerifiableTransparencyLog.appendEntry blocks R3 M3 leaks and undefined:
      const sym = Symbol('leak');
      expect(() => log.appendEntry({ok: 1, [sym]: coord})).toThrow(/R3 ReachabilityLeakError/);
      expect(() => log.appendEntry(new Map([['a', 1]]))).toThrow(/R3 ReachabilityLeakError/);
      expect(() => log.appendEntry(undefined)).toThrow(/Invalid log payload/);
    });
  });
});
