// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Phase 21 (Business Extension B10, 10.169):
 * Proactive Threshold Witness Cosigning (t = 2f + 1 of N = 3f + 1),
 * Byzantine Quorum Intersection Finality, and Eclipse-Resistant Offline Verification.
 *
 * Closes the residual network-eclipse limitation of reactive gossip (10.166 / B9):
 *   1. Non-Serializable M3 `WitnessCosigningKey` (real `node:crypto` Ed25519 keypair,
 *      branded with R3 `M3_NON_SERIALIZABLE_CAPABILITY`).
 *   2. `IndependentTransparencyWitness`: maintains monotonic per-log state and verifies
 *      BOTH Coordinator Ed25519 signature AND exact RFC 6962 append-only consistency
 *      before cosigning. Refuses split-view & emits `EquivocationFraudProof`.
 *   3. `validateBftQuorumParameters(n, f, threshold)`: mathematically enforces Byzantine
 *      Quorum Intersection (`2 * threshold > n + f`, i.e., any two quorums intersect in
 *      at least `f + 1` witnesses, guaranteeing >= 1 honest witness in the intersection!).
 *   4. `verifyThresholdCosignedCheckpoint`: completely offline, air-gap-safe verifier
 *      requiring >= `threshold` distinct registered witness Ed25519 cosignatures —
 *      preventing a compromised Coordinator + `f` Byzantine witnesses from finalizing
 *      conflicting checkpoints even under total network eclipse!
 */

import {
  generateKeyPairSync,
  KeyObject,
  sign as cryptoSign,
  timingSafeEqual,
} from 'node:crypto';
import {M3_NON_SERIALIZABLE_CAPABILITY, sha256Digest} from './durable-merkle-store.ts';
import {
  EquivocationFraudProof,
  parseEd25519PublicKey,
  SignedTreeHead,
  verifyEd25519Base64Strict,
  verifySignedTreeHead,
  WitnessEquivocationMonitor,
} from './transparency-log-equivocation.ts';

const STRICT_SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const STRICT_LOWER_SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export interface WitnessCosignature {
  witnessId: string;
  logId: string;
  treeSize: number;
  rootHashHex: string;
  epoch: number;
  cosignatureBase64: string;
}

export interface ThresholdCosignedCheckpoint {
  sth: SignedTreeHead;
  cosignatures: WitnessCosignature[];
  checkpointDigest: string;
}

/**
 * Unambiguous length-prefixed cosignature payload (BUG-R66): prevents `|` delimiter
 * collisions between `witnessId`, `logId`, and `rootHashHex`.
 */
export function canonicalCosignMessage(params: {
  witnessId: string;
  logId: string;
  treeSize: number;
  rootHashHex: string;
  epoch: number;
}): Buffer {
  return Buffer.from(
    `COSIGN-STH|${params.witnessId.length}:${params.witnessId}|${params.logId.length}:${params.logId}|${params.treeSize}|${params.rootHashHex.length}:${params.rootHashHex}|${params.epoch}`,
    'utf8',
  );
}

/**
 * R3 Non-Serializable M3 Ed25519 Cosigning Key owned by an independent external Witness.
 */
export class WitnessCosigningKey {
  readonly [M3_NON_SERIALIZABLE_CAPABILITY] = true;
  readonly mutability = 'M3-mutable-root' as const;
  readonly capabilityId: string;
  readonly publicKeyPem: string;
  private readonly privateKey: KeyObject;

  constructor(readonly witnessId: string) {
    if (witnessId.trim().length === 0) {
      throw new Error('Invalid witnessId: must be non-empty');
    }
    this.capabilityId = `ed25519-witness-key:${witnessId}`;
    const {publicKey, privateKey} = generateKeyPairSync('ed25519');
    this.privateKey = privateKey;
    this.publicKeyPem = publicKey.export({type: 'spki', format: 'pem'}).toString();
  }

  cosignTreeHead(sth: SignedTreeHead): WitnessCosignature {
    if (
      sth.logId.trim().length === 0 ||
      !Number.isSafeInteger(sth.treeSize) ||
      sth.treeSize < 0 ||
      !Number.isSafeInteger(sth.epoch) ||
      sth.epoch < 0 ||
      !STRICT_SHA256_HEX_RE.test(sth.rootHashHex)
    ) {
      throw new Error('Invalid SignedTreeHead fields for witness cosigning');
    }
    const msg = canonicalCosignMessage({
      witnessId: this.witnessId,
      logId: sth.logId,
      treeSize: sth.treeSize,
      rootHashHex: sth.rootHashHex,
      epoch: sth.epoch,
    });
    const sig = cryptoSign(null, msg, this.privateKey);
    return {
      witnessId: this.witnessId,
      logId: sth.logId,
      treeSize: sth.treeSize,
      rootHashHex: sth.rootHashHex,
      epoch: sth.epoch,
      cosignatureBase64: sig.toString('base64'),
    };
  }

  toJSON(): never {
    throw new Error(
      `R3 ReachabilityLeakError: WitnessCosigningKey '${this.capabilityId}' is non-serializable and cannot enter M1 persistence`,
    );
  }
}

export function verifyWitnessCosignature(
  cosig: WitnessCosignature,
  sth: SignedTreeHead,
  witnessPublicKeyPem: string,
): boolean {
  if (
    cosig.witnessId.trim().length === 0 ||
    sth.logId.trim().length === 0 ||
    !Number.isSafeInteger(sth.treeSize) ||
    sth.treeSize < 0 ||
    !Number.isSafeInteger(sth.epoch) ||
    sth.epoch < 0 ||
    !STRICT_SHA256_HEX_RE.test(sth.rootHashHex)
  ) {
    return false;
  }
  if (
    cosig.logId !== sth.logId ||
    cosig.treeSize !== sth.treeSize ||
    cosig.rootHashHex !== sth.rootHashHex ||
    cosig.epoch !== sth.epoch
  ) {
    return false;
  }
  const msg = canonicalCosignMessage({
    witnessId: cosig.witnessId,
    logId: sth.logId,
    treeSize: sth.treeSize,
    rootHashHex: sth.rootHashHex,
    epoch: sth.epoch,
  });
  return verifyEd25519Base64Strict(witnessPublicKeyPem, msg, cosig.cosignatureBase64).kind === 'Proven';
}

export type WitnessCosignVerdict =
  | {kind: 'Cosigned'; cosignature: WitnessCosignature}
  | {kind: 'Refuted'; reason: 'invalid-ed25519-signature' | 'log-id-mismatch'}
  | {kind: 'RefusedEquivocation'; fraudProof: EquivocationFraudProof};

/**
 * Honest Independent Transparency Witness:
 * Never cosigns without verifying Coordinator Ed25519 signature + RFC 6962 append-only
 * consistency against its own monotonic state; emits `EquivocationFraudProof` on any
 * split-view, rollback, or retroactive rewrite.
 */
export class IndependentTransparencyWitness {
  private readonly monitor: WitnessEquivocationMonitor;

  constructor(
    private readonly witnessKey: WitnessCosigningKey,
    logId: string,
    coordinatorPublicKeyPem: string,
  ) {
    this.monitor = new WitnessEquivocationMonitor(logId, coordinatorPublicKeyPem);
  }

  get witnessId(): string {
    return this.witnessKey.witnessId;
  }

  get publicKeyPem(): string {
    return this.witnessKey.publicKeyPem;
  }

  verifyAndCosign(
    sth: SignedTreeHead,
    consistencyProofFromLast: readonly string[] = [],
  ): WitnessCosignVerdict {
    const obs = this.monitor.observeSignedTreeHead(sth, consistencyProofFromLast);
    if (obs.kind === 'Refuted') return obs;
    if (obs.kind === 'EquivocationDetected') {
      return {kind: 'RefusedEquivocation', fraudProof: obs.fraudProof};
    }
    return {kind: 'Cosigned', cosignature: this.witnessKey.cosignTreeHead(sth)};
  }
}

export function validateBftQuorumParameters(params: {
  totalWitnesses: number;
  maxByzantineFaults: number;
  threshold: number;
}):
  | {kind: 'Valid'; minHonestIntersection: number}
  | {kind: 'Refuted'; reason: 'invalid-parameters' | 'unsafe-non-intersecting-quorum'} {
  const {totalWitnesses: n, maxByzantineFaults: f, threshold: t} = params;
  if (!Number.isInteger(n) || !Number.isInteger(f) || !Number.isInteger(t) || n <= 0 || f < 0 || t <= 0 || t > n) {
    return {kind: 'Refuted', reason: 'invalid-parameters'};
  }
  // Quorum Intersection Theorem: two quorums of size t in N witnesses intersect in at least (2t - n).
  // For Byzantine safety against f equivocating witnesses, we need (2t - n) >= f + 1!
  const overlap = 2 * t - n;
  const minHonestIntersection = overlap - f;
  if (minHonestIntersection < 1) {
    return {kind: 'Refuted', reason: 'unsafe-non-intersecting-quorum'};
  }
  return {kind: 'Valid', minHonestIntersection};
}

export function buildThresholdCheckpoint(
  sth: SignedTreeHead,
  cosignatures: readonly WitnessCosignature[],
): ThresholdCosignedCheckpoint {
  const sorted = [...cosignatures].sort((a, b) => a.witnessId.localeCompare(b.witnessId));
  return {
    sth,
    cosignatures: sorted,
    checkpointDigest: sha256Digest({sth, cosignatures: sorted}),
  };
}

export type CheckpointFinalityVerdict =
  | {
      kind: 'Finalized';
      checkpointDigest: string;
      verifiedWitnessIds: string[];
      quorumThreshold: number;
    }
  | {
      kind: 'Refuted';
      reason:
        | 'unsafe-quorum-parameters'
        | 'invalid-coordinator-signature'
        | 'checkpoint-digest-mismatch'
        | 'duplicate-witness-cosignature'
        | 'unregistered-witness'
        | 'invalid-witness-signature'
        | 'insufficient-witness-quorum';
      detail?: string;
    };

/**
 * Offline, Air-Gap-Safe Checkpoint Finality Verifier:
 * Requires zero network connectivity to other witnesses — verifies Coordinator Ed25519 STH
 * plus >= `threshold` distinct, registered Witness Ed25519 cosignatures under a proven
 * BFT quorum-intersection policy (`2t - N >= f + 1`).
 */
export function verifyThresholdCosignedCheckpoint(params: {
  checkpoint: ThresholdCosignedCheckpoint;
  coordinatorPublicKeyPem: string;
  witnessRosterPublicKeys: Record<string, string>;
  maxByzantineFaults: number;
  threshold: number;
}): CheckpointFinalityVerdict {
  const rosterEntries = Object.entries(params.witnessRosterPublicKeys);
  const paramCheck = validateBftQuorumParameters({
    totalWitnesses: rosterEntries.length,
    maxByzantineFaults: params.maxByzantineFaults,
    threshold: params.threshold,
  });
  if (paramCheck.kind !== 'Valid') {
    return {kind: 'Refuted', reason: 'unsafe-quorum-parameters'};
  }

  const coordKeyParsed = parseEd25519PublicKey(params.coordinatorPublicKeyPem);
  if (coordKeyParsed.kind !== 'Proven') {
    return {
      kind: 'Refuted',
      reason: 'invalid-coordinator-signature',
      detail: coordKeyParsed.reason,
    };
  }

  // Enforce witness independence across the entire roster using canonical SPKI DER bytes
  // (BUG-R66): defeats Sybil duplicate public keys (including PEM whitespace variants),
  // non-Ed25519 keys, and Coordinator-Witness key collusion!
  const seenRosterKeyDers = new Set<string>();
  for (const [witnessId, pubPem] of rosterEntries) {
    if (witnessId.trim().length === 0) {
      return {
        kind: 'Refuted',
        reason: 'unsafe-quorum-parameters',
        detail: 'empty-witness-id',
      };
    }
    const parsedWitnessKey = parseEd25519PublicKey(pubPem);
    if (parsedWitnessKey.kind !== 'Proven') {
      return {
        kind: 'Refuted',
        reason: 'unsafe-quorum-parameters',
        detail: `invalid-witness-public-key:${witnessId}:${parsedWitnessKey.reason}`,
      };
    }
    if (parsedWitnessKey.derHex === coordKeyParsed.derHex) {
      return {
        kind: 'Refuted',
        reason: 'unsafe-quorum-parameters',
        detail: `coordinator-witness-key-collusion:${witnessId}`,
      };
    }
    if (seenRosterKeyDers.has(parsedWitnessKey.derHex)) {
      return {
        kind: 'Refuted',
        reason: 'unsafe-quorum-parameters',
        detail: `duplicate-witness-public-key:${witnessId}`,
      };
    }
    seenRosterKeyDers.add(parsedWitnessKey.derHex);
  }

  if (!verifySignedTreeHead(params.checkpoint.sth, params.coordinatorPublicKeyPem)) {
    return {kind: 'Refuted', reason: 'invalid-coordinator-signature'};
  }

  // Verify checkpointDigest cryptographically binds (sth, cosignatures) (BUG-R66):
  const expectedDigest = buildThresholdCheckpoint(
    params.checkpoint.sth,
    params.checkpoint.cosignatures,
  ).checkpointDigest;
  if (
    !STRICT_LOWER_SHA256_HEX_RE.test(params.checkpoint.checkpointDigest) ||
    !timingSafeEqual(
      Buffer.from(params.checkpoint.checkpointDigest, 'hex'),
      Buffer.from(expectedDigest, 'hex'),
    )
  ) {
    return {
      kind: 'Refuted',
      reason: 'checkpoint-digest-mismatch',
      detail: `expected=${expectedDigest}`,
    };
  }

  const seenWitnesses = new Set<string>();
  const verifiedWitnessIds: string[] = [];

  for (const cosig of params.checkpoint.cosignatures) {
    if (seenWitnesses.has(cosig.witnessId)) {
      return {
        kind: 'Refuted',
        reason: 'duplicate-witness-cosignature',
        detail: cosig.witnessId,
      };
    }
    seenWitnesses.add(cosig.witnessId);

    if (!Object.prototype.hasOwnProperty.call(params.witnessRosterPublicKeys, cosig.witnessId)) {
      return {
        kind: 'Refuted',
        reason: 'unregistered-witness',
        detail: cosig.witnessId,
      };
    }
    const pubPem = params.witnessRosterPublicKeys[cosig.witnessId]!;
    if (!verifyWitnessCosignature(cosig, params.checkpoint.sth, pubPem)) {
      return {
        kind: 'Refuted',
        reason: 'invalid-witness-signature',
        detail: cosig.witnessId,
      };
    }
    verifiedWitnessIds.push(cosig.witnessId);
  }

  if (verifiedWitnessIds.length < params.threshold) {
    return {
      kind: 'Refuted',
      reason: 'insufficient-witness-quorum',
      detail: `collected=${verifiedWitnessIds.length} required=${params.threshold}`,
    };
  }

  return {
    kind: 'Finalized',
    checkpointDigest: expectedDigest,
    verifiedWitnessIds: verifiedWitnessIds.sort(),
    quorumThreshold: params.threshold,
  };
}
