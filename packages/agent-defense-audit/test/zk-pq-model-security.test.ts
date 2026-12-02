// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {generateKeyPairSync} from 'node:crypto';
import {sha256Digest} from '../src/durable-merkle-store.ts';
import {
  verifyZkComplianceDisclosureOffline,
  ZkProverWitnessKey,
  type ZkComplianceVerificationPolicy,
} from '../src/zk-selective-disclosure.ts';
import {
  HybridPqSigningKey,
  verifyHybridPqSignatureOffline,
  type CryptoSuiteId,
  type HybridPqVerificationPolicy,
} from '../src/post-quantum-crypto-agility.ts';
import {
  computeModelWeightMerkleRoot,
  ModelWeightAttestationKey,
  verifyModelInferenceAttestationOffline,
  type ModelGovernanceVerificationPolicy,
} from '../src/model-weight-inference-attestation.ts';

const RFC3526_MODP_2048_P = BigInt(
  '0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1' +
    '29024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
    'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245' +
    'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
    'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D' +
    'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
    '83655D23DCA3AD961C62F356208552BB9ED529077096966D' +
    '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
    'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9' +
    'DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
    '15728E5A8AACAA68FFFFFFFFFFFFFFFF',
);

describe('Direction #83 Red-Team Security Hardening (BUG-R71..R73)', () => {
  describe('BUG-R71: zk-selective-disclosure.ts MODP-2048 subgroup, hex & Merkle index hardening', () => {
    test('blocks order-2 small-subgroup (p-1), non-QR (2), non-canonical hex, duplicate fieldId, leafIndex forgery & prototype proverId', () => {
      // Non-power-of-two attribute tree (3 leaves) verifies cleanly for all indices:
      const prover = new ZkProverWitnessKey('prover-r71', [
        {fieldId: 'soc2', value: true, confidential: false},
        {fieldId: 'tier', value: 'gold', confidential: false},
        {fieldId: 'ssn', value: '999-99-9999', confidential: true},
      ]);
      const pub = prover.exportPublicBundle();
      const policyDigestHex = sha256Digest({policy: 'r71'});
      const proof = prover.generateSelectiveDisclosureProof({
        domainTag: 'b18-r71',
        verifierNonce: 'nonce-r71',
        policyDigestHex,
        discloseFieldIds: ['soc2', 'tier'],
      });
      const policy: ZkComplianceVerificationPolicy = {
        expectedDomainTag: 'b18-r71',
        expectedVerifierNonce: 'nonce-r71',
        expectedPolicyDigestHex: policyDigestHex,
        trustedProvers: {[pub.proverId]: pub},
        forbiddenSecretFieldIds: ['ssn'],
        requiredPublicFieldIds: ['soc2', 'tier'],
        spentNullifiers: [],
      };
      expect(verifyZkComplianceDisclosureOffline({proof, policy}).kind).toBe('Proven');

      // 1. Order-2 small-subgroup element R = p - 1 (R^q == p - 1 != 1 mod p):
      const pMinus1Hex = (RFC3526_MODP_2048_P - 1n).toString(16);
      expect(
        verifyZkComplianceDisclosureOffline({
          proof: {...proof, sigmaCommitmentRHex: pMinus1Hex},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'zk-sigma-proof-invalid'});

      // 2. Non-quadratic-residue Y = 2 in trustedProvers (2^q == p - 1 != 1 mod p):
      expect(
        verifyZkComplianceDisclosureOffline({
          proof,
          policy: {
            ...policy,
            trustedProvers: {[pub.proverId]: {...pub, publicKeyYHex: '2'}},
          },
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'zk-sigma-proof-invalid'});

      // 3. Non-canonical leading-zero / whitespace hex in sigmaResponseSHex:
      expect(
        verifyZkComplianceDisclosureOffline({
          proof: {...proof, sigmaResponseSHex: `00${proof.sigmaResponseSHex}`},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'zk-sigma-proof-invalid'});
      expect(
        verifyZkComplianceDisclosureOffline({
          proof: {...proof, sigmaResponseSHex: `${proof.sigmaResponseSHex} `},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'zk-sigma-proof-invalid'});

      // 4. Duplicate fieldId shadowing in disclosedOpenings:
      expect(
        verifyZkComplianceDisclosureOffline({
          proof: {
            ...proof,
            disclosedOpenings: [...proof.disclosedOpenings, proof.disclosedOpenings[0]!],
          },
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'merkle-opening-invalid'});

      // 5. Tampered leafIndex mismatching Merkle authPath direction bits:
      const wrongIdxOpenings = proof.disclosedOpenings.map(o =>
        o.fieldId === 'soc2' ? {...o, leafIndex: 1} : o,
      );
      expect(
        verifyZkComplianceDisclosureOffline({
          proof: {...proof, disclosedOpenings: wrongIdxOpenings},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'merkle-opening-invalid'});

      // 6. Prototype-chain proverId ("toString") & empty verifierNonce:
      expect(
        verifyZkComplianceDisclosureOffline({
          proof: {...proof, proverId: 'toString'},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-prover'});
      expect(
        verifyZkComplianceDisclosureOffline({
          proof: {...proof, verifierNonce: '   '},
          policy: {...policy, expectedVerifierNonce: '   '},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'domain-or-nonce-or-policy-mismatch'});
    });
  });

  describe('BUG-R72: post-quantum-crypto-agility.ts OTS leafIndex binding, downgrade & hex hardening', () => {
    test('blocks OTS leaf-reuse bypass via otsLeafIndex mutation, prototype suiteId, NaN floor & dirty hex', () => {
      // Non-power-of-two OTS pool (3 leaves) verifies cleanly for all 3 leaves:
      const key = new HybridPqSigningKey('pq-r72', 3);
      const pub = key.exportPublicBundle();
      const env0 = key.signHybridDigest({
        domainTag: 'b17-r72',
        payloadDigestHex: sha256Digest({m: 0}),
      });
      const env1 = key.signHybridDigest({
        domainTag: 'b17-r72',
        payloadDigestHex: sha256Digest({m: 1}),
      });
      const env2 = key.signHybridDigest({
        domainTag: 'b17-r72',
        payloadDigestHex: sha256Digest({m: 2}),
      });
      const basePolicy: HybridPqVerificationPolicy = {
        minRequiredSuiteLevel: 2,
        expectedDomainTag: 'b17-r72',
        deprecatedSuites: ['legacy-sha1'],
        trustedSigners: {[pub.signerId]: pub},
        usedOtsLeafIndicesBySigner: {[pub.signerId]: [0]},
      };
      expect(verifyHybridPqSignatureOffline({envelope: env1, policy: basePolicy}).kind).toBe(
        'Proven',
      );
      expect(verifyHybridPqSignatureOffline({envelope: env2, policy: basePolicy}).kind).toBe(
        'Proven',
      );

      // 1. CRITICAL EXPLOIT: Replay spent leaf 0 by mutating otsLeafIndex to 1, 2, 999, or NaN!
      //    Previously bypassed ots-leaf-reuse-detected AND returned Proven!
      expect(verifyHybridPqSignatureOffline({envelope: env0, policy: basePolicy})).toMatchObject({
        kind: 'Refuted',
        reason: 'ots-leaf-reuse-detected',
      });
      for (const forgedIdx of [1, 2, 999, -1, Number.NaN]) {
        expect(
          verifyHybridPqSignatureOffline({
            envelope: {...env0, otsLeafIndex: forgedIdx},
            policy: basePolicy,
          }),
        ).toMatchObject({kind: 'Refuted', reason: 'pq-merkle-auth-path-invalid'});
      }

      // 2. Prototype suiteId ("toString") & NaN minRequiredSuiteLevel bypass:
      expect(
        verifyHybridPqSignatureOffline({
          envelope: {...env1, suiteId: 'toString' as CryptoSuiteId},
          policy: basePolicy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'algorithm-downgrade-refused'});
      expect(
        verifyHybridPqSignatureOffline({
          envelope: env1,
          policy: {...basePolicy, minRequiredSuiteLevel: Number.NaN},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'algorithm-downgrade-refused'});

      // 3. Dirty hex suffix on Ed25519 signature & Lamport preimage:
      expect(
        verifyHybridPqSignatureOffline({
          envelope: {...env1, classicalSignatureHex: `${env1.classicalSignatureHex}zzzz`},
          policy: basePolicy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'classical-ed25519-signature-invalid'});
      const dirtyPreimages = [...env1.pqRevealedPreimagesHex];
      dirtyPreimages[0] = `${dirtyPreimages[0]!}zzzz`;
      expect(
        verifyHybridPqSignatureOffline({
          envelope: {...env1, pqRevealedPreimagesHex: dirtyPreimages},
          policy: basePolicy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'pq-lamport-signature-invalid'});

      // 4. Prototype signerId ("constructor") & non-Ed25519 ECDSA key:
      expect(
        verifyHybridPqSignatureOffline({
          envelope: {...env1, signerId: 'constructor'},
          policy: basePolicy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-signer'});

      const ecKey = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
      const ecPubPem = ecKey.publicKey.export({type: 'spki', format: 'pem'}).toString();
      expect(
        verifyHybridPqSignatureOffline({
          envelope: env1,
          policy: {
            ...basePolicy,
            trustedSigners: {[pub.signerId]: {...pub, classicalPublicKeyPem: ecPubPem}},
          },
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'classical-ed25519-signature-invalid'});
    });
  });

  describe('BUG-R73: model-weight-inference-attestation.ts NaN temp, prototype & Ed25519 hardening', () => {
    test('blocks NaN/fractional temperature cap bypass, prototype modelId/servingKeyId, dirty hex sig & non-Ed25519 keys', () => {
      expect(() => computeModelWeightMerkleRoot(['   '])).toThrow(/must be non-empty/);

      const root = computeModelWeightMerkleRoot([sha256Digest({w: 'r73'})]);
      const kernel = sha256Digest({k: 'cuda-det'});
      const key = new ModelWeightAttestationKey('serve-r73');
      const policy: ModelGovernanceVerificationPolicy = {
        trustedServingPublicKeys: {[key.servingKeyId]: key.publicKeyPem},
        pinnedWeightRootsByModel: {'model-r73': root},
        approvedAdapterDigests: [],
        pinnedKernelDigestHex: kernel,
        maxAllowedTempBps: 0,
        revokedModelIds: [],
      };

      // 1. NaN & fractional temperatureBps MUST NOT bypass `temperatureBps > maxAllowedTempBps`:
      const nanTempAtt = key.attestInferenceTrace({
        modelId: 'model-r73',
        weightMerkleRootHex: root,
        attachedAdapterDigests: [],
        runtimeKernelDigestHex: kernel,
        temperatureBps: Number.NaN,
        rngSeed: 7,
        promptDigestHex: sha256Digest({p: 1}),
        outputDigestHex: sha256Digest({o: 1}),
      });
      expect(
        verifyModelInferenceAttestationOffline({attestation: nanTempAtt, policy}),
      ).toMatchObject({kind: 'Refuted', reason: 'non-deterministic-sampling-config'});

      const goodAtt = key.attestInferenceTrace({
        modelId: 'model-r73',
        weightMerkleRootHex: root,
        attachedAdapterDigests: [],
        runtimeKernelDigestHex: kernel,
        temperatureBps: 0,
        rngSeed: 7,
        promptDigestHex: sha256Digest({p: 1}),
        outputDigestHex: sha256Digest({o: 1}),
      });
      expect(
        verifyModelInferenceAttestationOffline({
          attestation: goodAtt,
          policy: {...policy, maxAllowedTempBps: Number.NaN},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'non-deterministic-sampling-config'});

      // 2. Prototype modelId ("toString") & servingKeyId ("constructor"):
      expect(
        verifyModelInferenceAttestationOffline({
          attestation: {...goodAtt, modelId: 'toString'},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'revoked-or-unpinned-model'});
      expect(
        verifyModelInferenceAttestationOffline({
          attestation: {...goodAtt, servingKeyId: 'constructor'},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-serving-key'});

      // 3. Dirty hex suffix on signatureHex & non-Ed25519 ECDSA key:
      expect(
        verifyModelInferenceAttestationOffline({
          attestation: {...goodAtt, signatureHex: `${goodAtt.signatureHex}zzzz`},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'inference-attestation-signature-invalid'});

      const ecKey = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
      const ecPubPem = ecKey.publicKey.export({type: 'spki', format: 'pem'}).toString();
      expect(
        verifyModelInferenceAttestationOffline({
          attestation: goodAtt,
          policy: {
            ...policy,
            trustedServingPublicKeys: {[key.servingKeyId]: ecPubPem},
          },
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'inference-attestation-signature-invalid'});
    });
  });
});
