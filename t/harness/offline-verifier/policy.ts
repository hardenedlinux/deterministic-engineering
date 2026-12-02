// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Offline Attestation Verifier — Declarative & DSSE v1 Signed Audit Policies (10.154).
 * Enforces allowlisted `de.attestation.policy.v1` schema, anti-rollback `policyVersion`,
 * `notAfterEpoch` expiry, monotonic policy tightening, and strict AI/Human/Policy Role-SoD.
 */

import {createPrivateKey, sign as cryptoSign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {
  canAssignDistinctKeysToRoles,
  codePointCompare,
  dsseV1Pae,
  hasForbiddenSodRoleCollision,
  trustStoreKeyAdmitted,
} from './canonical.ts';
import {
  assertSafeStatementOutputPath,
  decodeStrictBase64Utf8,
  ed25519VerifyBytes,
  isInlinePemString,
  isPlainObject,
  lstatKind,
  readJsonObject,
  resolveTrustedPemPath,
  sha256Str,
  writeJsonFileAtomicOffline,
  type TrustPair,
} from './crypto.ts';

const AUDIT_POLICY_SCHEMA = 'de.attestation.policy.v1';
const AUDIT_POLICY_DSSE_PAYLOAD_TYPE = 'application/vnd.de.attestation-policy+json';
const AUDIT_POLICY_ALLOWED_KEYS = new Set([
  'schema',
  'expectedSysmlSha256',
  'expectedSubjectCount',
  'requiredSubjects',
  'minSignatures',
  'requiredSigners',
  'requiredRoles',
  'policyVersion',
  'notAfterEpoch',
]);

export interface FleetVerifyOptions {
  expectedSysmlSha256?: string;
  expectedSubjectCount?: number;
  requiredSubjects?: ReadonlyArray<string>;
  minSignatures?: number;
  requiredSigners?: ReadonlyArray<string>;
  requiredRoles?: ReadonlyArray<string>;
}

export interface AuditPolicyManifest {
  expectedSysmlSha256?: string;
  expectedSubjectCount?: number;
  requiredSubjects: string[];
  minSignatures?: number;
  requiredSigners: string[];
  requiredRoles: string[];
  policyVersion?: number;
  notAfterEpoch?: number;
}

export interface VerifiedSignedAuditPolicy {
  policy: AuditPolicyManifest;
  verifiedKeyIds: string[];
  verifiedRoles: string[];
}

export interface SignAuditPolicyResult {
  signerKeyId: string;
  verifiedKeyIds: string[];
  verifiedRoles: string[];
}

function validatePolicyStringArray(fieldName: string, raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    throw new Error(`Policy field ${fieldName} must be an array of non-empty strings`);
  }
  const set = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string' || item.length === 0) {
      throw new Error(`Invalid empty/non-string entry in policy ${fieldName}`);
    }
    set.add(item);
  }
  return [...set].sort(codePointCompare);
}

function parseAuditPolicyDoc(
  doc: Record<string, unknown> | null,
  sourceLabel: string,
): AuditPolicyManifest {
  if (!doc || doc.schema !== AUDIT_POLICY_SCHEMA) {
    throw new Error(`Invalid audit policy schema (expected ${AUDIT_POLICY_SCHEMA}): ${sourceLabel}`);
  }
  for (const k of Object.keys(doc)) {
    if (!AUDIT_POLICY_ALLOWED_KEYS.has(k)) {
      throw new Error(`Unknown key in audit policy manifest (fail-closed typo guard): ${k}`);
    }
  }
  let expectedSysmlSha256: string | undefined;
  if (doc.expectedSysmlSha256 !== undefined) {
    if (typeof doc.expectedSysmlSha256 !== 'string' || doc.expectedSysmlSha256.length === 0) {
      throw new Error('Policy expectedSysmlSha256 must be a non-empty string');
    }
    expectedSysmlSha256 = doc.expectedSysmlSha256;
  }
  let expectedSubjectCount: number | undefined;
  if (doc.expectedSubjectCount !== undefined) {
    if (
      typeof doc.expectedSubjectCount !== 'number' ||
      !Number.isInteger(doc.expectedSubjectCount) ||
      doc.expectedSubjectCount < 1
    ) {
      throw new Error('Policy expectedSubjectCount must be a positive integer');
    }
    expectedSubjectCount = doc.expectedSubjectCount;
  }
  let minSignatures: number | undefined;
  if (doc.minSignatures !== undefined) {
    if (
      typeof doc.minSignatures !== 'number' ||
      !Number.isInteger(doc.minSignatures) ||
      doc.minSignatures < 1
    ) {
      throw new Error('Policy minSignatures must be a positive integer');
    }
    minSignatures = doc.minSignatures;
  }
  const requiredSubjects =
    doc.requiredSubjects !== undefined
      ? validatePolicyStringArray('requiredSubjects', doc.requiredSubjects)
      : [];
  const requiredSigners =
    doc.requiredSigners !== undefined
      ? validatePolicyStringArray('requiredSigners', doc.requiredSigners)
      : [];
  const requiredRoles =
    doc.requiredRoles !== undefined
      ? validatePolicyStringArray('requiredRoles', doc.requiredRoles)
      : [];
  let policyVersion: number | undefined;
  if (doc.policyVersion !== undefined) {
    if (
      typeof doc.policyVersion !== 'number' ||
      !Number.isInteger(doc.policyVersion) ||
      doc.policyVersion < 1
    ) {
      throw new Error('Policy policyVersion must be a positive integer');
    }
    policyVersion = doc.policyVersion;
  }
  let notAfterEpoch: number | undefined;
  if (doc.notAfterEpoch !== undefined) {
    if (
      typeof doc.notAfterEpoch !== 'number' ||
      !Number.isInteger(doc.notAfterEpoch) ||
      doc.notAfterEpoch < 0
    ) {
      throw new Error('Policy notAfterEpoch must be a non-negative integer');
    }
    notAfterEpoch = doc.notAfterEpoch;
  }
  return {
    expectedSysmlSha256,
    expectedSubjectCount,
    requiredSubjects,
    minSignatures,
    requiredSigners,
    requiredRoles,
    policyVersion,
    notAfterEpoch,
  };
}

export function assertPolicyFreshnessAndVersion(
  policy: AuditPolicyManifest | null,
  minPolicyVersion?: number,
  nowEpoch?: number,
): void {
  if (!policy) return;
  if (nowEpoch !== undefined && (!Number.isInteger(nowEpoch) || nowEpoch < 0)) {
    throw new Error(`--now-epoch must be a non-negative integer: ${String(nowEpoch)}`);
  }
  const effNow = nowEpoch ?? Math.floor(Date.now() / 1000);
  if (minPolicyVersion !== undefined) {
    if (!Number.isInteger(minPolicyVersion) || minPolicyVersion < 1) {
      throw new Error(`--min-policy-version must be a positive integer: ${String(minPolicyVersion)}`);
    }
    if (policy.policyVersion === undefined || policy.policyVersion < minPolicyVersion) {
      throw new Error(
        `Audit policy rejected by anti-rollback --min-policy-version floor: policyVersion=${String(policy.policyVersion)} < minPolicyVersion=${minPolicyVersion}`,
      );
    }
  }
  if (policy.notAfterEpoch !== undefined) {
    if (!Number.isInteger(effNow) || effNow < 0 || effNow > policy.notAfterEpoch) {
      throw new Error(
        `Audit policy expired: nowEpoch=${effNow} > notAfterEpoch=${policy.notAfterEpoch}`,
      );
    }
  }
}

export function loadAuditPolicyJson(policyPath: string): AuditPolicyManifest {
  if (typeof policyPath !== 'string' || policyPath.length === 0) {
    throw new Error(`Invalid audit policy path: ${String(policyPath)}`);
  }
  if (lstatKind(policyPath) !== 'regular') {
    throw new Error(`Audit policy must be an existing regular non-symlink file: ${policyPath}`);
  }
  return parseAuditPolicyDoc(readJsonObject(policyPath), policyPath);
}

export function loadSignedAuditPolicyJson(
  signedPolicyPath: string,
  trustPair: TrustPair,
  requiredPolicyRoles: ReadonlyArray<string> = [],
): VerifiedSignedAuditPolicy {
  if (typeof signedPolicyPath !== 'string' || signedPolicyPath.length === 0) {
    throw new Error(`Invalid signed audit policy path: ${String(signedPolicyPath)}`);
  }
  if (lstatKind(signedPolicyPath) !== 'regular') {
    throw new Error(
      `Signed audit policy must be an existing regular non-symlink file: ${signedPolicyPath}`,
    );
  }
  const env = readJsonObject(signedPolicyPath);
  if (!env || env.payloadType !== AUDIT_POLICY_DSSE_PAYLOAD_TYPE) {
    throw new Error(`Invalid signed audit policy DSSE payloadType: ${signedPolicyPath}`);
  }
  const payloadB64 = env.payload;
  const sigs = env.signatures;
  if (typeof payloadB64 !== 'string' || payloadB64.length === 0 || !Array.isArray(sigs) || sigs.length === 0) {
    throw new Error(`Malformed signed audit policy DSSE envelope: ${signedPolicyPath}`);
  }
  const decodedPayload = decodeStrictBase64Utf8(payloadB64);
  if (!decodedPayload) {
    throw new Error(`Non-canonical base64 or invalid UTF-8 payload in signed audit policy envelope: ${signedPolicyPath}`);
  }
  const {bytes: payloadBuf, text: payloadStr} = decodedPayload;
  const paeBuf = dsseV1Pae(AUDIT_POLICY_DSSE_PAYLOAD_TYPE, payloadBuf);
  const verifiedKeyIds: string[] = [];
  for (const sigEntry of sigs) {
    if (!isPlainObject(sigEntry)) continue;
    const kid = sigEntry.keyid;
    const sig = sigEntry.sig;
    const pub = trustStoreKeyAdmitted(trustPair.trusted, trustPair.revoked, kid);
    if (pub && typeof kid === 'string' && ed25519VerifyBytes(pub, paeBuf, sig)) {
      if (!verifiedKeyIds.includes(kid)) verifiedKeyIds.push(kid);
    }
  }
  if (verifiedKeyIds.length === 0) {
    throw new Error(`Signed audit policy has zero valid admitted signatures: ${signedPolicyPath}`);
  }
  const roleSet = new Set<string>();
  const keyRoles = trustPair.keyRoles ?? {};
  for (const kid of verifiedKeyIds) {
    const roles = keyRoles[kid];
    if (Array.isArray(roles)) {
      if (hasForbiddenSodRoleCollision(roles)) {
        throw new Error(
          `Signed audit policy signer keyId=${kid} violates AI/Human/Policy Role-SoD (dual-role collusion): ${JSON.stringify(roles)}`,
        );
      }
      for (const r of roles) {
        if (typeof r === 'string' && r.length > 0) roleSet.add(r);
      }
    }
  }
  const verifiedRoles = [...roleSet].sort(codePointCompare);
  for (const reqRole of requiredPolicyRoles) {
    if (!roleSet.has(reqRole)) {
      throw new Error(
        `Signed audit policy missing required policy-authority role: ${reqRole} (have: ${JSON.stringify(verifiedRoles)})`,
      );
    }
  }
  if (
    requiredPolicyRoles.length > 1 &&
    !canAssignDistinctKeysToRoles(verifiedKeyIds, keyRoles, requiredPolicyRoles)
  ) {
    throw new Error(
      `Signed audit policy fails injective distinct-key Role-SoD assignment for requiredPolicyRoles=${JSON.stringify(requiredPolicyRoles)}`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(payloadStr);
  } catch {
    throw new Error(`Invalid JSON payload inside signed audit policy: ${signedPolicyPath}`);
  }
  const policy = parseAuditPolicyDoc(isPlainObject(parsed) ? parsed : null, signedPolicyPath);
  verifiedKeyIds.sort(codePointCompare);
  return {policy, verifiedKeyIds, verifiedRoles};
}

export function signAuditPolicyOffline(
  inPolicyPath: string,
  privPath: string,
  pubPath: string,
  trustPair: TrustPair,
  outPath: string,
): SignAuditPolicyResult {
  loadAuditPolicyJson(inPolicyPath);
  assertSafeStatementOutputPath(outPath);
  const cwd = process.cwd();
  const resolvedPriv = resolveTrustedPemPath(cwd, privPath);
  const resolvedPub = resolveTrustedPemPath(cwd, pubPath);
  const pubPem = readFileSync(resolvedPub, 'utf8');
  if (!isInlinePemString(pubPem)) {
    throw new Error(`Policy signer public key must be a valid PUBLIC KEY PEM: ${pubPath}`);
  }
  const signerKid = sha256Str(pubPem).slice(0, 16);
  const admittedPub = trustStoreKeyAdmitted(trustPair.trusted, trustPair.revoked, signerKid);
  if (!admittedPub) {
    throw new Error(`Refusing to sign audit policy with untrusted or revoked keyId: ${signerKid}`);
  }
  const signerRoles = trustPair.keyRoles?.[signerKid] ?? [];
  if (hasForbiddenSodRoleCollision(signerRoles)) {
    throw new Error(
      `Refusing to sign audit policy with Role-SoD colluding keyId=${signerKid}: ${JSON.stringify(signerRoles)}`,
    );
  }
  const policyRaw = readFileSync(inPolicyPath, 'utf8');
  const payloadBuf = Buffer.from(policyRaw, 'utf8');
  const paeBuf = dsseV1Pae(AUDIT_POLICY_DSSE_PAYLOAD_TYPE, payloadBuf);
  const privPem = readFileSync(resolvedPriv, 'utf8');
  const privKey = createPrivateKey(privPem);
  if (privKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Ed25519 signing failed: non-Ed25519 private key PEM: ${privPath}`);
  }
  const sigB64 = cryptoSign(null, paeBuf, privKey).toString('base64');
  if (!ed25519VerifyBytes(pubPem, paeBuf, sigB64)) {
    throw new Error(`Policy signer private/public keypair mismatch: ${signerKid}`);
  }
  const env = {
    payloadType: AUDIT_POLICY_DSSE_PAYLOAD_TYPE,
    payload: payloadBuf.toString('base64'),
    signatures: [{keyid: signerKid, sig: sigB64}],
  };
  writeJsonFileAtomicOffline(outPath, env);
  const verified = loadSignedAuditPolicyJson(outPath, trustPair);
  return {
    signerKeyId: signerKid,
    verifiedKeyIds: verified.verifiedKeyIds,
    verifiedRoles: verified.verifiedRoles,
  };
}

function unionSortedStrings(a: ReadonlyArray<string>, b: ReadonlyArray<string>): string[] {
  return [...new Set([...a, ...b])].sort(codePointCompare);
}

export function mergeAuditPolicyStrict(
  policy: AuditPolicyManifest | null,
  cli: FleetVerifyOptions,
): FleetVerifyOptions {
  if (
    cli.expectedSubjectCount !== undefined &&
    (!Number.isInteger(cli.expectedSubjectCount) || cli.expectedSubjectCount < 1)
  ) {
    throw new Error(`CLI --expected-subject-count must be a positive integer: ${String(cli.expectedSubjectCount)}`);
  }
  if (
    cli.minSignatures !== undefined &&
    (!Number.isInteger(cli.minSignatures) || cli.minSignatures < 1)
  ) {
    throw new Error(`CLI --min-signatures must be a positive integer: ${String(cli.minSignatures)}`);
  }
  if (!policy) return cli;
  if (
    policy.expectedSysmlSha256 !== undefined &&
    cli.expectedSysmlSha256 !== undefined &&
    policy.expectedSysmlSha256 !== cli.expectedSysmlSha256
  ) {
    throw new Error(
      `CLI --expected-sysml-sha256 conflicts with policy expectedSysmlSha256: cli=${cli.expectedSysmlSha256} policy=${policy.expectedSysmlSha256}`,
    );
  }
  if (
    policy.expectedSubjectCount !== undefined &&
    cli.expectedSubjectCount !== undefined &&
    policy.expectedSubjectCount !== cli.expectedSubjectCount
  ) {
    throw new Error(
      `CLI --expected-subject-count conflicts with policy expectedSubjectCount: cli=${cli.expectedSubjectCount} policy=${policy.expectedSubjectCount}`,
    );
  }
  if (
    policy.minSignatures !== undefined &&
    cli.minSignatures !== undefined &&
    cli.minSignatures < policy.minSignatures
  ) {
    throw new Error(
      `Refusing to weaken policy minSignatures via CLI --min-signatures: cli=${cli.minSignatures} policy=${policy.minSignatures}`,
    );
  }
  const mergedSubs = unionSortedStrings(policy.requiredSubjects, cli.requiredSubjects ?? []);
  const mergedSigners = unionSortedStrings(policy.requiredSigners, cli.requiredSigners ?? []);
  const mergedRoles = unionSortedStrings(policy.requiredRoles, cli.requiredRoles ?? []);
  const effMin =
    policy.minSignatures !== undefined && cli.minSignatures !== undefined
      ? Math.max(policy.minSignatures, cli.minSignatures)
      : (cli.minSignatures ?? policy.minSignatures);
  return {
    expectedSysmlSha256: cli.expectedSysmlSha256 ?? policy.expectedSysmlSha256,
    expectedSubjectCount: cli.expectedSubjectCount ?? policy.expectedSubjectCount,
    requiredSubjects: mergedSubs.length > 0 ? mergedSubs : undefined,
    minSignatures: effMin,
    requiredSigners: mergedSigners.length > 0 ? mergedSigners : undefined,
    requiredRoles: mergedRoles.length > 0 ? mergedRoles : undefined,
  };
}
