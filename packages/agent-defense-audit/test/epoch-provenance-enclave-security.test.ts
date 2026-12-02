// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {generateKeyPairSync} from 'node:crypto';
import {ContentAddressedKvStore, sha256Digest} from '../src/durable-merkle-store.ts';
import {
  CoordinatorSigningKey,
  VerifiableTransparencyLog,
} from '../src/transparency-log-equivocation.ts';
import {
  buildJointHandoverCertificate,
  buildWitnessSlashProof,
  computeRosterDigest,
  createEpochRoster,
  ForwardSealedEpochVerifier,
  ForwardSecureWitnessKey,
  verifyJointHandoverCertificate,
  verifyWitnessSlashProof,
} from '../src/witness-epoch-reconfiguration.ts';
import {
  BuilderAttestationSigningKey,
  issueBuildProvenanceAttestation,
  verifyHermeticBuildProvenance,
  type HermeticSupplyChainPolicy,
} from '../src/supply-chain-provenance.ts';
import {
  computeEnclaveQuoteDigest,
  EnclaveRootAttestationKey,
  issueHardwareEnclaveQuote,
  verifyEnclaveQuoteForKeyRelease,
  type EnclaveKeyReleasePolicySpec,
} from '../src/confidential-enclave-attestation.ts';

describe('Direction #82 Red-Team Security Hardening (BUG-R68..R70)', () => {
  describe('BUG-R68: witness-epoch-reconfiguration.ts handover, slashing & Sybil hardening', () => {
    function setupEpoch1() {
      const kv = new ContentAddressedKvStore();
      const coordKey = new CoordinatorSigningKey('log-r68');
      const log = new VerifiableTransparencyLog(coordKey);
      log.appendEntry({seq: 0});
      const sth1 = log.issueSignedTreeHead(1);

      const w1 = new ForwardSecureWitnessKey('w1', 1);
      const w2 = new ForwardSecureWitnessKey('w2', 1);
      const w3 = new ForwardSecureWitnessKey('w3', 1);
      const w4 = new ForwardSecureWitnessKey('w4-byz', 1);

      const roster1 = createEpochRoster({
        logId: 'log-r68',
        epoch: 1,
        witnessPublicKeys: {
          w1: w1.getPublicKeyPem(1),
          w2: w2.getPublicKeyPem(1),
          w3: w3.getPublicKeyPem(1),
          'w4-byz': w4.getPublicKeyPem(1),
        },
        maxByzantineFaults: 1,
        threshold: 3,
      });

      const verifier = new ForwardSealedEpochVerifier(kv, coordKey.publicKeyPem, roster1);
      return {kv, coordKey, log, sth1, w1, w2, w3, w4, roster1, verifier};
    }

    test('blocks slashed witness from voting in oldQuorumCosignatures and blocks PEM-whitespace Sybil re-entry', () => {
      const {sth1, w1, w2, w4, roster1, verifier} = setupEpoch1();

      // Slash w4-byz for equivocating on epoch 1:
      const cosigA = w4.cosignCheckpoint(sth1);
      const cosigB = w4.cosignCheckpoint({
        ...sth1,
        rootHashHex: sha256Digest({evil: 'fork'}),
      });
      const slashRes = buildWitnessSlashProof({
        cosigA,
        cosigB,
        witnessPublicKeyPem: w4.getPublicKeyPem(1),
      });
      expect(slashRes.kind).toBe('SlashProofCreated');
      if (slashRes.kind !== 'SlashProofCreated') throw new Error('expected SlashProofCreated');
      expect(verifier.recordVerifiedSlashProof(slashRes.proof).kind).toBe('Slashed');

      // 1. Slashed w4-byz attempts Sybil re-entry in Epoch 2 using PEM whitespace variant:
      const w5 = new ForwardSecureWitnessKey('w5', 2);
      const w6 = new ForwardSecureWitnessKey('w6', 2);
      const w7 = new ForwardSecureWitnessKey('w7', 2);
      const pemWhitespaceVariant = `\n  ${w4.getPublicKeyPem(1).trim()}  \n`;
      const sybilNewRoster = createEpochRoster({
        logId: 'log-r68',
        epoch: 2,
        witnessPublicKeys: {
          w5: w5.getPublicKeyPem(2),
          w6: w6.getPublicKeyPem(2),
          w7: w7.getPublicKeyPem(2),
          'w4-sybil-alias': pemWhitespaceVariant,
        },
        maxByzantineFaults: 1,
        threshold: 3,
      });
      const handoverParams = {
        logId: 'log-r68',
        fromEpoch: 1,
        toEpoch: 2,
        anchorTreeSize: sth1.treeSize,
        anchorRootHashHex: sth1.rootHashHex,
        oldRosterDigest: roster1.rosterDigest,
        newRosterDigest: sybilNewRoster.rosterDigest,
      };
      const sybilCert = buildJointHandoverCertificate({
        ...handoverParams,
        oldRoster: roster1,
        newRoster: sybilNewRoster,
        oldQuorumCosignatures: [w1, w2, w4].map(w => w.signHandover({...handoverParams, signingEpoch: 1})),
        newQuorumCosignatures: [w5, w6, w7].map(w => w.signHandover({...handoverParams, signingEpoch: 2})),
      });
      expect(verifier.applyJointHandover({cert: sybilCert})).toEqual({
        kind: 'Refuted',
        reason: 'slashed-pubkey-sybil-reentry-refused',
      });

      // 2. Clean newRoster (no slashed witness), BUT oldQuorumCosignatures relies on slashed w4-byz (2 honest + 1 slashed):
      const w8 = new ForwardSecureWitnessKey('w8', 2);
      const cleanNewRoster = createEpochRoster({
        logId: 'log-r68',
        epoch: 2,
        witnessPublicKeys: {
          w5: w5.getPublicKeyPem(2),
          w6: w6.getPublicKeyPem(2),
          w7: w7.getPublicKeyPem(2),
          w8: w8.getPublicKeyPem(2),
        },
        maxByzantineFaults: 1,
        threshold: 3,
      });
      const cleanParams = {
        ...handoverParams,
        newRosterDigest: cleanNewRoster.rosterDigest,
      };
      const taintedOldQuorumCert = buildJointHandoverCertificate({
        ...cleanParams,
        oldRoster: roster1,
        newRoster: cleanNewRoster,
        oldQuorumCosignatures: [w1, w2, w4].map(w => w.signHandover({...cleanParams, signingEpoch: 1})),
        newQuorumCosignatures: [w5, w6, w7].map(w => w.signHandover({...cleanParams, signingEpoch: 2})),
      });
      expect(verifier.applyJointHandover({cert: taintedOldQuorumCert})).toEqual({
        kind: 'Refuted',
        reason: 'insufficient-unslashed-old-quorum',
      });
    });

    test('blocks Sybil duplicate roster keys, coordinator collusion, tampered digests, case-only false slash, and prototype IDs', () => {
      const {kv, coordKey, sth1, w1, w2, w3, roster1} = setupEpoch1();

      // 1. Sybil duplicate keys refused at createEpochRoster:
      expect(() =>
        createEpochRoster({
          logId: 'log-r68',
          epoch: 1,
          witnessPublicKeys: {
            a: w1.getPublicKeyPem(1),
            b: `\n${w1.getPublicKeyPem(1).trim()}\n`,
            c: w2.getPublicKeyPem(1),
            d: w3.getPublicKeyPem(1),
          },
          maxByzantineFaults: 1,
          threshold: 3,
        }),
      ).toThrow(/duplicate-roster-public-key/);

      // 2. Coordinator-Witness key collusion refused by ForwardSealedEpochVerifier:
      const colludingRoster = createEpochRoster({
        logId: 'log-r68',
        epoch: 1,
        witnessPublicKeys: {
          w1: coordKey.publicKeyPem,
          w2: w2.getPublicKeyPem(1),
          w3: w3.getPublicKeyPem(1),
          w4: w1.getPublicKeyPem(1),
        },
        maxByzantineFaults: 1,
        threshold: 3,
      });
      expect(
        () => new ForwardSealedEpochVerifier(kv, coordKey.publicKeyPem, colludingRoster),
      ).toThrow(/coordinator-witness-key-collusion/);

      // 3. Handover certificate tampered digest & prototype witnessId ("toString"):
      const w5 = new ForwardSecureWitnessKey('w5', 2);
      const w6 = new ForwardSecureWitnessKey('w6', 2);
      const w7 = new ForwardSecureWitnessKey('w7', 2);
      const w8 = new ForwardSecureWitnessKey('w8', 2);
      const roster2 = createEpochRoster({
        logId: 'log-r68',
        epoch: 2,
        witnessPublicKeys: {
          w5: w5.getPublicKeyPem(2),
          w6: w6.getPublicKeyPem(2),
          w7: w7.getPublicKeyPem(2),
          w8: w8.getPublicKeyPem(2),
        },
        maxByzantineFaults: 1,
        threshold: 3,
      });
      const hp = {
        logId: 'log-r68',
        fromEpoch: 1,
        toEpoch: 2,
        anchorTreeSize: sth1.treeSize,
        anchorRootHashHex: sth1.rootHashHex,
        oldRosterDigest: roster1.rosterDigest,
        newRosterDigest: roster2.rosterDigest,
      };
      const validCert = buildJointHandoverCertificate({
        ...hp,
        oldRoster: roster1,
        newRoster: roster2,
        oldQuorumCosignatures: [w1, w2, w3].map(w => w.signHandover({...hp, signingEpoch: 1})),
        newQuorumCosignatures: [w5, w6, w7].map(w => w.signHandover({...hp, signingEpoch: 2})),
      });

      expect(
        verifyJointHandoverCertificate({
          cert: {...validCert, handoverDigest: '0'.repeat(64)},
          oldRoster: roster1,
        }),
      ).toEqual({kind: 'Refuted', reason: 'handover-digest-mismatch'});

      const protoOldSigs = [
        validCert.oldQuorumCosignatures[0]!,
        validCert.oldQuorumCosignatures[1]!,
        {...validCert.oldQuorumCosignatures[2]!, witnessId: 'toString'},
      ];
      const protoCert = buildJointHandoverCertificate({
        ...hp,
        oldRoster: roster1,
        newRoster: roster2,
        oldQuorumCosignatures: protoOldSigs,
        newQuorumCosignatures: validCert.newQuorumCosignatures,
      });
      expect(verifyJointHandoverCertificate({cert: protoCert, oldRoster: roster1})).toEqual({
        kind: 'Refuted',
        reason: 'old-quorum-failed:unregistered-handover-witness',
      });

      // 4. Case-only hex root difference cannot falsely slash an honest witness:
      const lowerCosig = w1.cosignCheckpoint({...sth1, rootHashHex: sth1.rootHashHex.toLowerCase()});
      const upperCosig = w1.cosignCheckpoint({...sth1, rootHashHex: sth1.rootHashHex.toUpperCase()});
      expect(
        buildWitnessSlashProof({
          cosigA: lowerCosig,
          cosigB: upperCosig,
          witnessPublicKeyPem: w1.getPublicKeyPem(1),
        }),
      ).toEqual({kind: 'Refuted', reason: 'identical-roots-not-equivocation'});

      // 5. Tampered slashProofDigest & malformed PEM return Refuted cleanly (no crash):
      const realSlash = buildWitnessSlashProof({
        cosigA: lowerCosig,
        cosigB: w1.cosignCheckpoint({...sth1, rootHashHex: sha256Digest({alt: 1})}),
        witnessPublicKeyPem: w1.getPublicKeyPem(1),
      });
      if (realSlash.kind !== 'SlashProofCreated') throw new Error('expected SlashProofCreated');
      expect(
        verifyWitnessSlashProof({...realSlash.proof, slashProofDigest: 'a'.repeat(64)}),
      ).toEqual({kind: 'Refuted', reason: 'slash-proof-digest-mismatch'});
      expect(
        verifyWitnessSlashProof({
          ...realSlash.proof,
          witnessPublicKeyPem: 'BAD-PEM',
          witnessPublicKeyDigest: sha256Digest('BAD-PEM'),
          slashProofDigest: sha256Digest({
            witnessId: realSlash.proof.witnessId,
            witnessPublicKeyDigest: sha256Digest('BAD-PEM'),
            logId: realSlash.proof.logId,
            epoch: realSlash.proof.epoch,
            treeSize: realSlash.proof.treeSize,
            roots: [realSlash.proof.cosigA.rootHashHex, realSlash.proof.cosigB.rootHashHex].sort(),
          }),
        }),
      ).toEqual({kind: 'Refuted', reason: 'invalid-slash-ed25519-signature'});

      // 6. Craft Sybil newRoster manually bypassing createEpochRoster -> caught by verifyJointHandoverCertificate:
      const sybilManualRoster = {
        logId: 'log-r68',
        epoch: 2,
        witnessPublicKeys: {
          s1: w5.getPublicKeyPem(2),
          s2: w5.getPublicKeyPem(2),
          s3: w5.getPublicKeyPem(2),
          s4: w6.getPublicKeyPem(2),
        },
        maxByzantineFaults: 1,
        threshold: 3,
        rosterDigest: '',
      };
      sybilManualRoster.rosterDigest = computeRosterDigest(sybilManualRoster);
      const hpSybil = {...hp, newRosterDigest: sybilManualRoster.rosterDigest};
      const sybilCert = buildJointHandoverCertificate({
        ...hpSybil,
        oldRoster: roster1,
        newRoster: sybilManualRoster,
        oldQuorumCosignatures: [w1, w2, w3].map(w => w.signHandover({...hpSybil, signingEpoch: 1})),
        newQuorumCosignatures: [],
      });
      const sybilCheck = verifyJointHandoverCertificate({cert: sybilCert, oldRoster: roster1});
      expect(sybilCheck.kind).toBe('Refuted');
      if (sybilCheck.kind === 'Refuted') {
        expect(sybilCheck.reason).toContain('duplicate-roster-public-key');
      }
    });
  });

  describe('BUG-R69: supply-chain-provenance.ts reproducer SBOM, Sybil key & Ed25519 hardening', () => {
    test('blocks reproducer SBOM slopsquatting/CVE smuggling, Sybil duplicate builder key, dirty hex sig & prototype builderId', () => {
      const b1 = new BuilderAttestationSigningKey('builder-1');
      const b2 = new BuilderAttestationSigningKey('builder-2');
      const srcHash = sha256Digest({src: 'r69'});
      const tcHash = sha256Digest({tc: 'r69'});
      const artHash = sha256Digest({art: 'r69'});
      const depGood = sha256Digest({dep: 'good'});
      const depSlop = sha256Digest({dep: 'slopsquat'});
      const depCve = sha256Digest({dep: 'cve-9999'});

      const policy: HermeticSupplyChainPolicy = {
        expectedSourceDigestHex: srcHash,
        expectedToolchainDigestHex: tcHash,
        pinnedLockfileDigests: [depGood, depCve],
        revokedCveDigests: [depCve],
        trustedBuilderPublicKeys: {
          [b1.builderId]: b1.publicKeyPem,
          [b2.builderId]: b2.publicKeyPem,
          // Sybil alias sharing b1's exact Ed25519 public key (with whitespace variant)!
          'builder-1-sybil': `\n${b1.publicKeyPem.trim()}\n`,
        },
        revokedBuilderIds: [],
        requireTwoBuilderReproducibility: true,
      };

      const primary = issueBuildProvenanceAttestation({
        builderKey: b1,
        payload: {
          buildId: 'b-r69',
          builderId: b1.builderId,
          sourceDigestHex: srcHash,
          toolchainDigestHex: tcHash,
          artifactDigestHex: artHash,
          hermeticNoNetwork: true,
          sbomDeps: [{packageName: 'core', version: '1.0', contentDigestHex: depGood}],
        },
      });

      // 1. Reproducer smuggling unpinned slopsquatting dependency:
      const repSlop = issueBuildProvenanceAttestation({
        builderKey: b2,
        payload: {
          buildId: 'b-r69-rep1',
          builderId: b2.builderId,
          sourceDigestHex: srcHash,
          toolchainDigestHex: tcHash,
          artifactDigestHex: artHash,
          hermeticNoNetwork: true,
          sbomDeps: [
            {packageName: 'core', version: '1.0', contentDigestHex: depGood},
            {packageName: 'evil-slop', version: '0.1', contentDigestHex: depSlop},
          ],
        },
      });
      expect(
        verifyHermeticBuildProvenance({primary, reproducers: [repSlop], policy}),
      ).toMatchObject({kind: 'Refuted', reason: 'unpinned-slopsquatting-dependency'});

      // 2. Reproducer smuggling CVE-tombstoned dependency:
      const repCve = issueBuildProvenanceAttestation({
        builderKey: b2,
        payload: {
          buildId: 'b-r69-rep2',
          builderId: b2.builderId,
          sourceDigestHex: srcHash,
          toolchainDigestHex: tcHash,
          artifactDigestHex: artHash,
          hermeticNoNetwork: true,
          sbomDeps: [{packageName: 'xz-backdoor', version: '5.6.1', contentDigestHex: depCve}],
        },
      });
      expect(
        verifyHermeticBuildProvenance({primary, reproducers: [repCve], policy}),
      ).toMatchObject({kind: 'Refuted', reason: 'tombstoned-cve-dependency'});

      // 3. Sybil alias sharing b1's private/public key does NOT satisfy 2-builder reproducibility:
      const sybilPayload = {
        ...primary.payload,
        buildId: 'b-r69-sybil',
        builderId: 'builder-1-sybil',
      };
      const sybilDigest = sha256Digest({
        domain: 'deterministic-engineering-qnt::b14-slsa-build-provenance-v1',
        buildId: sybilPayload.buildId,
        builderId: sybilPayload.builderId,
        sourceDigestHex: sybilPayload.sourceDigestHex,
        toolchainDigestHex: sybilPayload.toolchainDigestHex,
        artifactDigestHex: sybilPayload.artifactDigestHex,
        hermeticNoNetwork: sybilPayload.hermeticNoNetwork,
        sbomDeps: sybilPayload.sbomDeps,
      });
      const sybilRep = {
        payload: sybilPayload,
        payloadDigestHex: sybilDigest,
        builderSignatureHex: b1.signProvenanceDigest(sybilDigest),
      };
      expect(
        verifyHermeticBuildProvenance({primary, reproducers: [sybilRep], policy}),
      ).toMatchObject({kind: 'Refuted', reason: 'missing-independent-reproducer'});

      // 4. Dirty non-hex suffix on builderSignatureHex rejected:
      expect(
        verifyHermeticBuildProvenance({
          primary: {...primary, builderSignatureHex: `${primary.builderSignatureHex}zzzz`},
          policy: {...policy, requireTwoBuilderReproducibility: false},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'forged-builder-signature'});

      // 5. Prototype-chain builderId ("toString") rejected as unregistered-builder:
      const protoPayload = {...primary.payload, builderId: 'toString'};
      const protoDigest = sha256Digest({
        domain: 'deterministic-engineering-qnt::b14-slsa-build-provenance-v1',
        buildId: protoPayload.buildId,
        builderId: protoPayload.builderId,
        sourceDigestHex: protoPayload.sourceDigestHex,
        toolchainDigestHex: protoPayload.toolchainDigestHex,
        artifactDigestHex: protoPayload.artifactDigestHex,
        hermeticNoNetwork: protoPayload.hermeticNoNetwork,
        sbomDeps: protoPayload.sbomDeps,
      });
      expect(
        verifyHermeticBuildProvenance({
          primary: {
            payload: protoPayload,
            payloadDigestHex: protoDigest,
            builderSignatureHex: primary.builderSignatureHex,
          },
          policy: {...policy, requireTwoBuilderReproducibility: false},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-builder'});
    });
  });

  describe('BUG-R70: confidential-enclave-attestation.ts NaN TCB SVN, nonce, prototype & Ed25519 hardening', () => {
    test('blocks NaN/fractional TCB SVN rollback bypass, empty nonce/measurement, prototype platformId & dirty hex sig', () => {
      const plat = new EnclaveRootAttestationKey('tdx-r70');
      const expectedArt = sha256Digest({enclave: 'v70'});
      const policy: EnclaveKeyReleasePolicySpec = {
        expectedArtifactDigestHex: expectedArt,
        minRequiredTcbSvn: 12,
        expectedChallengeNonce: 'nonce-r70',
        trustedPlatformPublicKeys: {[plat.platformId]: plat.publicKeyPem},
        revokedPlatformIds: [],
        consumedNonces: [],
      };

      // 1. issueHardwareEnclaveQuote refuses NaN / fractional / negative tcbSvn:
      expect(() =>
        issueHardwareEnclaveQuote({
          platformKey: plat,
          payload: {
            quoteId: 'q-nan',
            platformId: plat.platformId,
            measuredEnclaveDigestHex: expectedArt,
            tcbSvn: Number.NaN,
            challengeNonce: 'nonce-r70',
            debugModeDisabled: true,
          },
        }),
      ).toThrow(/Invalid hardware TCB SVN/);

      // 2. Crafted signed quote with NaN tcbSvn MUST NOT bypass `tcbSvn < minRequiredTcbSvn`:
      const nanPayload = {
        quoteId: 'q-nan-bypass',
        platformId: plat.platformId,
        measuredEnclaveDigestHex: expectedArt,
        tcbSvn: Number.NaN,
        challengeNonce: 'nonce-r70',
        debugModeDisabled: true,
      };
      const nanDigest = computeEnclaveQuoteDigest(nanPayload);
      const nanQuote = {
        payload: nanPayload,
        quoteDigestHex: nanDigest,
        hardwareSignatureHex: plat.signQuoteDigest(nanDigest),
      };
      expect(verifyEnclaveQuoteForKeyRelease({quote: nanQuote, policy})).toMatchObject({
        kind: 'Refuted',
        reason: 'tcb-svn-rollback-detected',
      });

      // 3. Policy with NaN minRequiredTcbSvn fails closed:
      const goodQuote = issueHardwareEnclaveQuote({
        platformKey: plat,
        payload: {
          quoteId: 'q-good',
          platformId: plat.platformId,
          measuredEnclaveDigestHex: expectedArt,
          tcbSvn: 15,
          challengeNonce: 'nonce-r70',
          debugModeDisabled: true,
        },
      });
      expect(
        verifyEnclaveQuoteForKeyRelease({
          quote: goodQuote,
          policy: {...policy, minRequiredTcbSvn: Number.NaN},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'tcb-svn-rollback-detected'});

      // 4. Empty/whitespace challenge nonce refused even if policy also has whitespace:
      const emptyNonceQuote = issueHardwareEnclaveQuote({
        platformKey: plat,
        payload: {
          quoteId: 'q-empty-nonce',
          platformId: plat.platformId,
          measuredEnclaveDigestHex: expectedArt,
          tcbSvn: 15,
          challengeNonce: '   ',
          debugModeDisabled: true,
        },
      });
      expect(
        verifyEnclaveQuoteForKeyRelease({
          quote: emptyNonceQuote,
          policy: {...policy, expectedChallengeNonce: '   '},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'challenge-nonce-mismatch'});

      // 5. Dirty hex suffix on hardwareSignatureHex and non-Ed25519 ECDSA key rejected:
      expect(
        verifyEnclaveQuoteForKeyRelease({
          quote: {...goodQuote, hardwareSignatureHex: `${goodQuote.hardwareSignatureHex}zzzz`},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'forged-hardware-signature'});

      const ecKey = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
      const ecPubPem = ecKey.publicKey.export({type: 'spki', format: 'pem'}).toString();
      expect(
        verifyEnclaveQuoteForKeyRelease({
          quote: goodQuote,
          policy: {...policy, trustedPlatformPublicKeys: {[plat.platformId]: ecPubPem}},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'forged-hardware-signature'});

      // 6. Prototype-chain platformId ("constructor") rejected as unregistered-platform:
      const protoPayload = {...goodQuote.payload, platformId: 'constructor'};
      const protoDigest = computeEnclaveQuoteDigest(protoPayload);
      expect(
        verifyEnclaveQuoteForKeyRelease({
          quote: {
            payload: protoPayload,
            quoteDigestHex: protoDigest,
            hardwareSignatureHex: goodQuote.hardwareSignatureHex,
          },
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-platform'});
    });
  });
});
