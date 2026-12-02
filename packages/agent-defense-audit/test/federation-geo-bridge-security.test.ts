// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {generateKeyPairSync} from 'node:crypto';
import {
  ContentAddressedKvStore,
  LiveM3Capability,
  sha256Digest,
} from '../src/durable-merkle-store.ts';
import {
  FederatedOrgSigningKey,
  verifyFederatedReciprocityOffline,
  type FederatedOperationProposal,
  type FederationVerificationPolicy,
} from '../src/federated-org-reciprocity.ts';
import {
  GeoResidencySigningKey,
  verifyGeoResidencyPlacementOffline,
  type CrossBorderTransferPermit,
  type GeoResidencyVerificationPolicy,
} from '../src/geo-residency-sovereignty.ts';
import {
  evaluateDualSovereignGate,
  type HostAuthorizationReceipt,
  type HostPolicyDecision,
} from '../src/host-authorization-bridge.ts';

describe('Direction #84 Red-Team Security Hardening (BUG-R74..R76)', () => {
  describe('BUG-R74: federated-org-reciprocity.ts Sybil self-reciprocity, NaN treaty & Ed25519 hardening', () => {
    test('blocks Sybil alias org sharing same Ed25519 key, NaN treaty expiration, prototype org/treaty IDs & dirty hex sig', () => {
      const orgA = new FederatedOrgSigningKey('org-a');
      const orgB = new FederatedOrgSigningKey('org-b');

      // 1. Sybil alias org-a-alias sharing orgA's exact Ed25519 key (PEM whitespace variant):
      const sybilProposal: FederatedOperationProposal = {
        treatyId: 'treaty-sybil',
        originOrgId: orgA.orgId,
        targetOrgId: 'org-a-alias',
        scope: 'audit:joint',
        payloadDigestHex: sha256Digest({op: 'sybil'}),
        epoch: 10,
      };
      const sybilSigA = orgA.countersignProposal(sybilProposal);
      const sybilSigAlias = {...sybilSigA, signerOrgId: 'org-a-alias'};
      const sybilPolicy: FederationVerificationPolicy = {
        trustedOrgPublicKeys: {
          [orgA.orgId]: orgA.publicKeyPem,
          'org-a-alias': `\n  ${orgA.publicKeyPem.trim()}  \n`,
          [orgB.orgId]: orgB.publicKeyPem,
        },
        revokedOrgIds: [],
        ratifiedTreaties: {
          'treaty-sybil': {
            treatyId: 'treaty-sybil',
            memberOrgIds: [orgA.orgId, 'org-a-alias'],
            allowedScopes: ['audit:joint'],
            expiresAtEpoch: 20,
          },
        },
        activeDisputeFrozenTreatyIds: [],
        currentEpoch: 10,
      };
      expect(
        verifyFederatedReciprocityOffline({
          proposal: sybilProposal,
          originCountersig: sybilSigA,
          targetCountersig: sybilSigAlias,
          policy: sybilPolicy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'self-reciprocity-same-org-spoof'});

      // 2. NaN currentEpoch / expiresAtEpoch / proposal.epoch MUST NOT bypass treaty expiration:
      const proposal: FederatedOperationProposal = {
        treatyId: 'treaty-ab',
        originOrgId: orgA.orgId,
        targetOrgId: orgB.orgId,
        scope: 'audit:joint',
        payloadDigestHex: sha256Digest({op: 'clean'}),
        epoch: 10,
      };
      const sigA = orgA.countersignProposal(proposal);
      const sigB = orgB.countersignProposal(proposal);
      const policy: FederationVerificationPolicy = {
        trustedOrgPublicKeys: {
          [orgA.orgId]: orgA.publicKeyPem,
          [orgB.orgId]: orgB.publicKeyPem,
        },
        revokedOrgIds: [],
        ratifiedTreaties: {
          'treaty-ab': {
            treatyId: 'treaty-ab',
            memberOrgIds: [orgA.orgId, orgB.orgId],
            allowedScopes: ['audit:joint'],
            expiresAtEpoch: 20,
          },
        },
        activeDisputeFrozenTreatyIds: [],
        currentEpoch: 10,
      };
      expect(
        verifyFederatedReciprocityOffline({
          proposal,
          originCountersig: sigA,
          targetCountersig: sigB,
          policy: {...policy, currentEpoch: Number.NaN},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unratified-or-expired-or-out-of-scope-treaty'});
      expect(
        verifyFederatedReciprocityOffline({
          proposal: {...proposal, epoch: 25},
          originCountersig: orgA.countersignProposal({...proposal, epoch: 25}),
          targetCountersig: orgB.countersignProposal({...proposal, epoch: 25}),
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unratified-or-expired-or-out-of-scope-treaty'});

      // 3. Prototype orgId ("toString") & treatyId ("constructor"):
      expect(
        verifyFederatedReciprocityOffline({
          proposal: {...proposal, originOrgId: 'toString'},
          originCountersig: sigA,
          targetCountersig: sigB,
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-or-revoked-org'});
      expect(
        verifyFederatedReciprocityOffline({
          proposal: {...proposal, treatyId: 'constructor'},
          originCountersig: sigA,
          targetCountersig: sigB,
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unratified-or-expired-or-out-of-scope-treaty'});

      // 4. Dirty hex suffix on Ed25519 countersignature & non-Ed25519 ECDSA key:
      expect(
        verifyFederatedReciprocityOffline({
          proposal,
          originCountersig: {...sigA, signatureHex: `${sigA.signatureHex}zzzz`},
          targetCountersig: sigB,
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'missing-or-invalid-bilateral-countersignature'});

      const ecKey = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
      const ecPubPem = ecKey.publicKey.export({type: 'spki', format: 'pem'}).toString();
      expect(
        verifyFederatedReciprocityOffline({
          proposal,
          originCountersig: sigA,
          targetCountersig: sigB,
          policy: {
            ...policy,
            trustedOrgPublicKeys: {[orgA.orgId]: ecPubPem, [orgB.orgId]: orgB.publicKeyPem},
          },
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'missing-or-invalid-bilateral-countersignature'});
    });
  });

  describe('BUG-R75: geo-residency-sovereignty.ts NaN permit expiry, prototype authority & Ed25519 hardening', () => {
    test('blocks NaN permit expiration, invalid legalBasis, prototype authorityId, NaN issuedAtEpoch & dirty hex sig', () => {
      const euAuth = new GeoResidencySigningKey('eu-dpa-r75', 'eu-central-1');
      const payloadDigestHex = sha256Digest({doc: 'r75'});
      const policy: GeoResidencyVerificationPolicy = {
        allowedRegions: ['eu-central-1', 'ch-zurich-1'],
        sanctionedRegions: [],
        trustedAuthorityPublicKeys: {[euAuth.authorityId]: euAuth.publicKeyPem},
        revokedAuthorityIds: [],
        revokedPermitIds: [],
        currentEpoch: 50,
      };
      const crossAtt = euAuth.attestRegionPlacement({
        tenantId: 't-r75',
        sourceRegion: 'eu-central-1',
        targetRegion: 'ch-zurich-1',
        inferenceEndpointRegion: 'ch-zurich-1',
        payloadDigestHex,
        issuedAtEpoch: 50,
      });

      // 1. NaN permit expiresAtEpoch MUST NOT bypass `expiresAtEpoch < currentEpoch`:
      const nanPermit = euAuth.issueCrossBorderTransferPermit({
        permitId: 'p-nan',
        legalBasis: 'adequacy-decision',
        sourceRegion: 'eu-central-1',
        targetRegion: 'ch-zurich-1',
        payloadDigestHex,
        expiresAtEpoch: Number.NaN,
      });
      expect(
        verifyGeoResidencyPlacementOffline({
          attestation: crossAtt,
          transferPermit: nanPermit,
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'cross-border-permit-invalid-or-revoked'});

      // 2. Policy with NaN currentEpoch fails closed on cross-border transfer:
      const validPermit = euAuth.issueCrossBorderTransferPermit({
        permitId: 'p-valid',
        legalBasis: 'adequacy-decision',
        sourceRegion: 'eu-central-1',
        targetRegion: 'ch-zurich-1',
        payloadDigestHex,
        expiresAtEpoch: 60,
      });
      expect(
        verifyGeoResidencyPlacementOffline({
          attestation: crossAtt,
          transferPermit: validPermit,
          policy: {...policy, currentEpoch: Number.NaN},
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'cross-border-permit-invalid-or-revoked'});

      // 3. Forged invalid legalBasis rejected:
      const badBasisPermit = {
        ...validPermit,
        legalBasis: 'self-declared' as CrossBorderTransferPermit['legalBasis'],
      };
      expect(
        verifyGeoResidencyPlacementOffline({
          attestation: crossAtt,
          transferPermit: badBasisPermit,
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'cross-border-permit-invalid-or-revoked'});

      // 4. Prototype authorityId ("toString") & dirty hex signature rejected:
      expect(
        verifyGeoResidencyPlacementOffline({
          attestation: {...crossAtt, authorityId: 'toString'},
          transferPermit: validPermit,
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'unregistered-or-revoked-authority'});
      expect(
        verifyGeoResidencyPlacementOffline({
          attestation: {...crossAtt, signatureHex: `${crossAtt.signatureHex}zzzz`},
          transferPermit: validPermit,
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'region-attestation-signature-invalid'});
      expect(
        verifyGeoResidencyPlacementOffline({
          attestation: crossAtt,
          transferPermit: {...validPermit, signatureHex: `${validPermit.signatureHex}zzzz`},
          policy,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'cross-border-permit-invalid-or-revoked'});
    });
  });

  describe('BUG-R76: host-authorization-bridge.ts fail-closed decision, R1 empty-scope & NaN lease hardening', () => {
    test('rejects unrecognized host decision strings, empty policyAffectedScopes on drift, and NaN lease epochs', () => {
      const kv = new ContentAddressedKvStore();
      const opDigest = sha256Digest({op: 'r76'});
      const polV1 = sha256Digest({policy: 'v1'});
      const polV2 = sha256Digest({policy: 'v2'});
      const libVerdict = {
        kind: 'FinalizedInEpoch' as const,
        epoch: 10,
        treeSize: 5,
        rootHashHex: sha256Digest({root: 5}),
        checkpointDigest: sha256Digest({ckpt: 5}),
        verifiedWitnessIds: ['w1', 'w2', 'w3'],
      };
      const baseReceipt: HostAuthorizationReceipt = {
        hostSystem: 'cedar-poo-spec',
        decision: 'Permit',
        boundOperationDigest: opDigest,
        policySnapshotDigest: polV1,
        policyAffectedScopes: ['prod:deploy'],
        authorityLiveAtUse: true,
      };

      // 1. Fail-CLOSED on unrecognized decision string (previously fell through to Proven!):
      expect(
        evaluateDualSovereignGate({
          kv,
          libraryVerdict: libVerdict,
          hostReceipt: {...baseReceipt, decision: 'Unknown' as HostPolicyDecision},
          expectedOperationDigest: opDigest,
          activePolicySnapshotDigest: polV1,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'host-policy-forbid'});

      // 2. Empty policyAffectedScopes CANNOT claim disjointness on drifted policy snapshot:
      expect(
        evaluateDualSovereignGate({
          kv,
          libraryVerdict: libVerdict,
          hostReceipt: {...baseReceipt, policyAffectedScopes: []},
          expectedOperationDigest: opDigest,
          activePolicySnapshotDigest: polV2,
          policyChangedScopes: ['billing:read'],
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'stale-policy-snapshot-digest'});

      // 3. NaN lease revocationEpoch or activeLeaseEpoch MUST NOT bypass TOCTOU fence:
      const nanLease = new LiveM3Capability('lease-nan', 'prod:deploy', Number.NaN);
      expect(
        evaluateDualSovereignGate({
          kv,
          libraryVerdict: libVerdict,
          hostReceipt: {...baseReceipt, liveAuthorityLease: nanLease},
          expectedOperationDigest: opDigest,
          activePolicySnapshotDigest: polV1,
          activeLeaseEpoch: 10,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'authority-revoked-at-consumption'});

      const goodLease = new LiveM3Capability('lease-ok', 'prod:deploy', 10);
      expect(
        evaluateDualSovereignGate({
          kv,
          libraryVerdict: libVerdict,
          hostReceipt: {...baseReceipt, liveAuthorityLease: goodLease},
          expectedOperationDigest: opDigest,
          activePolicySnapshotDigest: polV1,
          activeLeaseEpoch: Number.NaN,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'authority-revoked-at-consumption'});

      // 4. Empty verifiedWitnessIds on FinalizedInEpoch verdict refused:
      expect(
        evaluateDualSovereignGate({
          kv,
          libraryVerdict: {...libVerdict, verifiedWitnessIds: []},
          hostReceipt: baseReceipt,
          expectedOperationDigest: opDigest,
          activePolicySnapshotDigest: polV1,
        }),
      ).toMatchObject({kind: 'Refuted', reason: 'library-verdict-refused'});
    });
  });
});
