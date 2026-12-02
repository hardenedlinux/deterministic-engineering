// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Offline Attestation Verifier — Report, Fleet, Cache, Bundle & DSSE v1 Verification (10.154).
 */

import {createPrivateKey, sign as cryptoSign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {
  canAssignDistinctKeysToRoles,
  canonicalFleetSigningPayload,
  canonicalReportSigningPayload,
  canonicalWitnessSigningPayload,
  codePointCompare,
  dsseV1Pae,
  hasForbiddenSodRoleCollision,
  safeRelativeChildPath,
  trustStoreKeyAdmitted,
  witnessEpochFresh,
} from './canonical.ts';
import {
  assertSafeStatementOutputPath,
  decodeStrictBase64Utf8,
  ed25519VerifyBytes,
  ed25519VerifyRaw,
  isInlinePemString,
  isPlainObject,
  lstatKind,
  objectToStringPairs,
  readJsonObject,
  resolveContainedChildReportPath,
  resolveTrustedPemPath,
  sha256Str,
  writeJsonFileAtomicOffline,
  type TrustPair,
} from './crypto.ts';
import type {FleetVerifyOptions} from './policy.ts';

const FLEET_REPORT_SCHEMA = 'deterministic-engineering.multi-method-fleet-report.v1';
const FLEET_BUNDLE_SCHEMA = 'de.attestation.fleet-evidence-bundle.v1';
const INTOTO_DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
const INTOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const INTOTO_PREDICATE_TYPE =
  'https://deterministic-engineering.hardenedlinux.org/attestation/fleet-verification-summary/v1';
const INTOTO_SYSML_SUBJECT_NAME = 'sysml:10.154-multi-method-funflow-runnable-architecture';

export interface CacheFreshnessOptions {
  maxAgeSeconds?: number;
  nowEpoch?: number;
  maxFutureSkewSeconds?: number;
}

export interface VerifiedSubjectSummary {
  subjectKey: string;
  subjectId: string;
  keyId: string;
  evidenceCount: number;
}

export interface VerifiedFleetBundleSummary {
  fleetId: string;
  sysmlSha256: string;
  fleetPayloadSha256: string;
  rootKeyId: string;
  subjectCount: number;
  verifiedSubjects: VerifiedSubjectSummary[];
}

export interface IntotoVerificationStatement {
  _type: 'https://in-toto.io/Statement/v1';
  subject: Array<{name: string; digest: {sha256: string}}>;
  predicateType: 'https://deterministic-engineering.hardenedlinux.org/attestation/fleet-verification-summary/v1';
  predicate: {
    verifier: 'de.offline-attestation-verifier.v1';
    fleetId: string;
    sysmlSha256: string;
    fleetPayloadSha256: string;
    rootKeyId: string;
    subjectCount: number;
    verifiedSubjects: VerifiedSubjectSummary[];
  };
}

export interface VerifiedDsseStatementSummary extends VerifiedFleetBundleSummary {
  verifiedKeyIds: string[];
  verifiedRoles: string[];
}

export interface CosignDsseResult {
  cosignerKeyId: string;
  verifiedKeyIds: string[];
  signatureCount: number;
}

function normalizeFleetOpts(optsOrSha?: string | FleetVerifyOptions): FleetVerifyOptions {
  if (typeof optsOrSha === 'string') return {expectedSysmlSha256: optsOrSha};
  return optsOrSha ?? {};
}

function checkFleetSubjectCoverage(
  subjects: ReadonlyArray<unknown>,
  opts: FleetVerifyOptions,
): boolean {
  const seenKeys = new Set<string>();
  for (const s of subjects) {
    if (!isPlainObject(s) || typeof s.subjectKey !== 'string' || s.subjectKey.length === 0) {
      return false;
    }
    if (seenKeys.has(s.subjectKey)) return false;
    seenKeys.add(s.subjectKey);
  }
  if (opts.expectedSubjectCount !== undefined) {
    if (!Number.isInteger(opts.expectedSubjectCount) || opts.expectedSubjectCount < 1) {
      return false;
    }
    if (seenKeys.size !== opts.expectedSubjectCount) return false;
  }
  if (opts.requiredSubjects !== undefined) {
    for (const req of opts.requiredSubjects) {
      if (!seenKeys.has(req)) return false;
    }
  }
  return true;
}

export function verifyReportDocOffline(doc: Record<string, unknown>, trustPair: TrustPair): boolean {
  const att = doc.attestation;
  if (!isPlainObject(att)) return false;
  const pub = trustStoreKeyAdmitted(trustPair.trusted, trustPair.revoked, att.keyId);
  if (!pub) return false;
  if (att.algorithm !== 'Ed25519') return false;
  if (doc.replayValid !== true) return false;
  if (!Array.isArray(doc.mrFindings) || doc.mrFindings.length !== 0) return false;
  if (!Array.isArray(doc.mrOpenPremises) || doc.mrOpenPremises.length !== 0) return false;
  if (!Array.isArray(doc.erFindings) || doc.erFindings.length !== 0) return false;
  if (!Array.isArray(doc.verificationAdmitted) || doc.verificationAdmitted.length === 0) return false;

  const admittedFlat = doc.verificationAdmitted.map((r) =>
    Array.isArray(r) ? String(r[0] ?? '') : String(r ?? ''),
  );
  const evRaw = Array.isArray(doc.evidence) ? doc.evidence : [];
  const evRows: Array<[string, string, string, string, string, string]> = evRaw.map((e) => {
    const rec = isPlainObject(e) ? e : {};
    return [
      typeof rec.step === 'string' ? rec.step : '',
      typeof rec.obligation === 'string' ? rec.obligation : '',
      typeof rec.method === 'string' ? rec.method : '',
      typeof rec.claimKind === 'string' ? rec.claimKind : '',
      typeof rec.outcome === 'string' ? rec.outcome : '',
      typeof rec.detail === 'string' ? rec.detail : '',
    ];
  });
  const tcPairs = objectToStringPairs(doc.toolchainFingerprints);
  const canonical = canonicalReportSigningPayload(
    typeof doc.subject === 'string' ? doc.subject : '',
    typeof doc.requestId === 'string' ? doc.requestId : '',
    typeof doc.replayStatus === 'string' ? doc.replayStatus : '',
    true,
    admittedFlat,
    evRows,
    tcPairs,
  );
  if (sha256Str(canonical) !== att.payloadSha256) return false;
  return ed25519VerifyRaw(pub, canonical, att.signature);
}

export function verifyReportOffline(reportPath: string, trustPair: TrustPair): boolean {
  if (lstatKind(reportPath) !== 'regular') return false;
  const doc = readJsonObject(reportPath);
  if (!doc) return false;
  return verifyReportDocOffline(doc, trustPair);
}

export function verifyFleetOffline(
  fleetReportPath: string,
  trustPair: TrustPair,
  optsOrSha?: string | FleetVerifyOptions,
): boolean {
  const opts = normalizeFleetOpts(optsOrSha);
  if (lstatKind(fleetReportPath) !== 'regular') return false;
  const doc = readJsonObject(fleetReportPath);
  if (!doc) return false;
  if (doc.schema !== FLEET_REPORT_SCHEMA) return false;
  if (doc.allAdmitted !== undefined && doc.allAdmitted !== true) return false;
  if (opts.expectedSysmlSha256 !== undefined && doc.sysmlSha256 !== opts.expectedSysmlSha256) {
    return false;
  }
  const att = doc.attestation;
  const subjects = doc.subjects;
  if (!isPlainObject(att) || !Array.isArray(subjects) || subjects.length === 0) return false;
  if (!checkFleetSubjectCoverage(subjects, opts)) return false;
  const fleetPub = trustStoreKeyAdmitted(trustPair.trusted, trustPair.revoked, att.keyId);
  if (!fleetPub) return false;
  if (att.algorithm !== 'Ed25519') return false;

  const fleetDir = dirname(resolve(fleetReportPath));
  const entries: Array<[string, string, string, boolean, boolean]> = [];
  for (const s of subjects) {
    if (!isPlainObject(s)) return false;
    if (s.replayValid !== true || s.admitted !== true) return false;
    if (typeof s.subjectId !== 'string' || s.subjectId.length === 0) return false;
    entries.push([
      typeof s.subjectKey === 'string' ? s.subjectKey : '',
      s.subjectId,
      typeof s.reportPayloadSha256 === 'string' ? s.reportPayloadSha256 : '',
      true,
      true,
    ]);
  }
  const canonical = canonicalFleetSigningPayload(
    typeof doc.fleetId === 'string' ? doc.fleetId : '',
    typeof doc.sysmlSha256 === 'string' ? doc.sysmlSha256 : '',
    entries,
  );
  if (sha256Str(canonical) !== att.payloadSha256) return false;
  if (!ed25519VerifyRaw(fleetPub, canonical, att.signature)) return false;

  const seenRels = new Set<string>();
  for (const s of subjects) {
    if (!isPlainObject(s)) return false;
    const rel = s.reportRelativePath;
    if (typeof rel !== 'string' || seenRels.has(rel)) return false;
    seenRels.add(rel);
    const childPath = resolveContainedChildReportPath(fleetDir, rel);
    if (!childPath) return false;
    if (!verifyReportOffline(childPath, trustPair)) return false;
    const cdoc = readJsonObject(childPath);
    const catt = cdoc && isPlainObject(cdoc.attestation) ? cdoc.attestation : null;
    if (!catt || catt.payloadSha256 !== s.reportPayloadSha256) return false;
    if (cdoc?.subject !== s.subjectId) return false;
  }
  return true;
}

export function verifyCacheOffline(
  cachePath: string,
  trustPair: TrustPair,
  freshness: CacheFreshnessOptions = {},
): number | null {
  if (lstatKind(cachePath) !== 'regular') return null;
  const doc = readJsonObject(cachePath);
  if (!doc || !isPlainObject(doc.entries)) return null;
  const entries = Object.entries(doc.entries);
  if (entries.length === 0) return null;

  const effectiveNow = freshness.nowEpoch ?? Math.floor(Date.now() / 1000);
  const maxSkew = freshness.maxFutureSkewSeconds ?? 60;

  for (const [stepStr, rec] of entries) {
    if (!isPlainObject(rec)) return null;
    const pub = trustStoreKeyAdmitted(trustPair.trusted, trustPair.revoked, rec.keyId);
    if (!pub) return null;
    if (typeof rec.toolchainFingerprint !== 'string' || typeof rec.signature !== 'string') {
      return null;
    }
    if (!witnessEpochFresh(rec.issuedAtEpoch, effectiveNow, freshness.maxAgeSeconds, maxSkew)) {
      return null;
    }
    const issuedStr =
      typeof rec.issuedAtEpoch === 'number' && Number.isInteger(rec.issuedAtEpoch)
        ? String(rec.issuedAtEpoch)
        : '';
    const canonical = canonicalWitnessSigningPayload(
      stepStr,
      typeof rec.obligation === 'string' ? rec.obligation : '',
      typeof rec.method === 'string' ? rec.method : '',
      typeof rec.claimKind === 'string' ? rec.claimKind : '',
      typeof rec.outcome === 'string' ? rec.outcome : '',
      typeof rec.detail === 'string' ? rec.detail : '',
      rec.toolchainFingerprint,
      objectToStringPairs(rec.inputDigests),
      issuedStr,
    );
    if (!ed25519VerifyRaw(pub, canonical, rec.signature)) return null;
  }
  return entries.length;
}

export function packFleetBundleOffline(fleetReportPath: string, outPath: string): number {
  if (typeof fleetReportPath !== 'string' || lstatKind(fleetReportPath) !== 'regular') {
    throw new Error(`Fleet report file not found or symlink: ${String(fleetReportPath)}`);
  }
  assertSafeStatementOutputPath(outPath);
  const fleetDoc = readJsonObject(fleetReportPath);
  if (!fleetDoc || !Array.isArray(fleetDoc.subjects) || fleetDoc.subjects.length === 0) {
    throw new Error(`Invalid or empty fleet report subjects: ${fleetReportPath}`);
  }
  const fleetDir = dirname(resolve(fleetReportPath));
  const childReports: Record<string, Record<string, unknown>> = {};
  for (const s of fleetDoc.subjects) {
    if (!isPlainObject(s)) {
      throw new Error('Malformed subject entry in fleet report');
    }
    const rel = s.reportRelativePath;
    const childPath = resolveContainedChildReportPath(fleetDir, rel);
    if (!childPath || typeof rel !== 'string') {
      throw new Error(
        `Refusing to pack uncontained/symlink/missing child report: ${String(rel)}`,
      );
    }
    if (Object.prototype.hasOwnProperty.call(childReports, rel)) {
      throw new Error(`Duplicate child reportRelativePath in fleet report: ${rel}`);
    }
    const childDoc = readJsonObject(childPath);
    const catt = childDoc && isPlainObject(childDoc.attestation) ? childDoc.attestation : null;
    if (!childDoc || !catt || catt.payloadSha256 !== s.reportPayloadSha256) {
      throw new Error(`Child report Merkle payloadSha256 mismatch while packing: ${rel}`);
    }
    childReports[rel] = childDoc;
  }
  const bundle = {
    schema: FLEET_BUNDLE_SCHEMA,
    fleetReport: fleetDoc,
    childReports,
  };
  writeJsonFileAtomicOffline(outPath, bundle);
  return fleetDoc.subjects.length;
}

export function inspectFleetBundleVerified(
  bundlePath: string,
  trustPair: TrustPair,
  optsOrSha?: string | FleetVerifyOptions,
): VerifiedFleetBundleSummary | null {
  const opts = normalizeFleetOpts(optsOrSha);
  if (lstatKind(bundlePath) !== 'regular') return null;
  const bundle = readJsonObject(bundlePath);
  if (!bundle || bundle.schema !== FLEET_BUNDLE_SCHEMA) return null;
  const fleetDoc = bundle.fleetReport;
  const childReports = bundle.childReports;
  if (!isPlainObject(fleetDoc) || !isPlainObject(childReports)) return null;
  if (fleetDoc.schema !== FLEET_REPORT_SCHEMA) return null;
  if (fleetDoc.allAdmitted !== undefined && fleetDoc.allAdmitted !== true) return null;
  if (opts.expectedSysmlSha256 !== undefined && fleetDoc.sysmlSha256 !== opts.expectedSysmlSha256) {
    return null;
  }
  const att = fleetDoc.attestation;
  const subjects = fleetDoc.subjects;
  if (!isPlainObject(att) || !Array.isArray(subjects) || subjects.length === 0) return null;
  if (!checkFleetSubjectCoverage(subjects, opts)) return null;
  const fleetPub = trustStoreKeyAdmitted(trustPair.trusted, trustPair.revoked, att.keyId);
  if (!fleetPub || att.algorithm !== 'Ed25519' || typeof att.keyId !== 'string') return null;

  const entries: Array<[string, string, string, boolean, boolean]> = [];
  for (const s of subjects) {
    if (!isPlainObject(s)) return null;
    if (s.replayValid !== true || s.admitted !== true) return null;
    if (typeof s.subjectId !== 'string' || s.subjectId.length === 0) return null;
    entries.push([
      typeof s.subjectKey === 'string' ? s.subjectKey : '',
      s.subjectId,
      typeof s.reportPayloadSha256 === 'string' ? s.reportPayloadSha256 : '',
      true,
      true,
    ]);
  }
  const fleetId = typeof fleetDoc.fleetId === 'string' ? fleetDoc.fleetId : '';
  const sysmlSha256 = typeof fleetDoc.sysmlSha256 === 'string' ? fleetDoc.sysmlSha256 : '';
  const canonical = canonicalFleetSigningPayload(fleetId, sysmlSha256, entries);
  if (sha256Str(canonical) !== att.payloadSha256) return null;
  if (!ed25519VerifyRaw(fleetPub, canonical, att.signature)) return null;

  const embeddedKeys = Object.keys(childReports);
  if (embeddedKeys.length !== subjects.length) return null;
  const seenRels = new Set<string>();
  const verifiedSubjects: VerifiedSubjectSummary[] = [];

  for (const s of subjects) {
    if (!isPlainObject(s)) return null;
    const rel = s.reportRelativePath;
    if (!safeRelativeChildPath(rel) || seenRels.has(rel)) return null;
    seenRels.add(rel);
    if (!Object.prototype.hasOwnProperty.call(childReports, rel)) return null;
    const childDoc = childReports[rel];
    if (!isPlainObject(childDoc)) return null;
    if (!verifyReportDocOffline(childDoc, trustPair)) return null;
    const catt = isPlainObject(childDoc.attestation) ? childDoc.attestation : null;
    if (!catt || catt.payloadSha256 !== s.reportPayloadSha256 || typeof catt.keyId !== 'string') {
      return null;
    }
    if (childDoc.subject !== s.subjectId) return null;
    const ev = Array.isArray(childDoc.evidence) ? childDoc.evidence : [];
    verifiedSubjects.push({
      subjectKey: typeof s.subjectKey === 'string' ? s.subjectKey : '',
      subjectId: typeof s.subjectId === 'string' ? s.subjectId : '',
      keyId: catt.keyId,
      evidenceCount: ev.length,
    });
  }
  if (seenRels.size !== embeddedKeys.length) return null;
  verifiedSubjects.sort((a, b) => codePointCompare(a.subjectKey, b.subjectKey));
  return {
    fleetId,
    sysmlSha256,
    fleetPayloadSha256: att.payloadSha256,
    rootKeyId: att.keyId,
    subjectCount: verifiedSubjects.length,
    verifiedSubjects,
  };
}

export function buildIntotoVerificationStatement(
  summary: VerifiedFleetBundleSummary,
): IntotoVerificationStatement {
  return {
    _type: INTOTO_STATEMENT_TYPE,
    subject: [
      {name: INTOTO_SYSML_SUBJECT_NAME, digest: {sha256: summary.sysmlSha256}},
      {name: `fleet:${summary.fleetId}`, digest: {sha256: summary.fleetPayloadSha256}},
    ],
    predicateType: INTOTO_PREDICATE_TYPE,
    predicate: {
      verifier: 'de.offline-attestation-verifier.v1',
      fleetId: summary.fleetId,
      sysmlSha256: summary.sysmlSha256,
      fleetPayloadSha256: summary.fleetPayloadSha256,
      rootKeyId: summary.rootKeyId,
      subjectCount: summary.subjectCount,
      verifiedSubjects: summary.verifiedSubjects,
    },
  };
}

export function emitIntotoVerificationStatement(
  outPath: string,
  summary: VerifiedFleetBundleSummary,
): IntotoVerificationStatement {
  const stmt = buildIntotoVerificationStatement(summary);
  writeJsonFileAtomicOffline(outPath, stmt);
  return stmt;
}

export function verifyFleetBundleOffline(
  bundlePath: string,
  trustPair: TrustPair,
  optsOrSha?: string | FleetVerifyOptions,
): boolean {
  return inspectFleetBundleVerified(bundlePath, trustPair, optsOrSha) !== null;
}

function intotoSubjectDigestMatches(
  subjects: unknown,
  targetName: string,
  expectedSha: string,
): boolean {
  if (!Array.isArray(subjects) || expectedSha.length === 0) return false;
  return subjects.some((s) => {
    if (!isPlainObject(s)) return false;
    const dig = s.digest;
    return s.name === targetName && isPlainObject(dig) && dig.sha256 === expectedSha;
  });
}

export function inspectDsseStatementVerified(
  dssePath: string,
  trustPair: TrustPair,
  optsOrSha?: string | FleetVerifyOptions,
): VerifiedDsseStatementSummary | null {
  const opts = normalizeFleetOpts(optsOrSha);
  const minSignatures = opts.minSignatures ?? 1;
  if (!Number.isInteger(minSignatures) || minSignatures < 1) return null;
  if (lstatKind(dssePath) !== 'regular') return null;
  const env = readJsonObject(dssePath);
  if (!env || env.payloadType !== INTOTO_DSSE_PAYLOAD_TYPE) return null;
  const payloadB64 = env.payload;
  const sigs = env.signatures;
  if (typeof payloadB64 !== 'string' || payloadB64.length === 0 || !Array.isArray(sigs) || sigs.length === 0) {
    return null;
  }
  const decodedPayload = decodeStrictBase64Utf8(payloadB64);
  if (!decodedPayload) return null;
  const {bytes: payloadBuf, text: payloadStr} = decodedPayload;
  const paeBuf = dsseV1Pae(INTOTO_DSSE_PAYLOAD_TYPE, payloadBuf);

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
  if (verifiedKeyIds.length < minSignatures) return null;
  if (opts.requiredSigners !== undefined) {
    for (const reqSigner of opts.requiredSigners) {
      if (!verifiedKeyIds.includes(reqSigner)) return null;
    }
  }
  const roleSet = new Set<string>();
  const keyRoles = trustPair.keyRoles ?? {};
  for (const kid of verifiedKeyIds) {
    const roles = keyRoles[kid];
    if (Array.isArray(roles)) {
      if (hasForbiddenSodRoleCollision(roles)) return null;
      for (const r of roles) {
        if (typeof r === 'string' && r.length > 0) roleSet.add(r);
      }
    }
  }
  const verifiedRoles = [...roleSet].sort(codePointCompare);
  if (opts.requiredRoles !== undefined) {
    for (const reqRole of opts.requiredRoles) {
      if (!roleSet.has(reqRole)) return null;
    }
    if (
      opts.requiredRoles.length > 1 &&
      !canAssignDistinctKeysToRoles(verifiedKeyIds, keyRoles, opts.requiredRoles)
    ) {
      return null;
    }
  }

  let stmt: unknown;
  try {
    stmt = JSON.parse(payloadStr);
  } catch {
    return null;
  }
  if (!isPlainObject(stmt)) return null;
  if (stmt._type !== INTOTO_STATEMENT_TYPE || stmt.predicateType !== INTOTO_PREDICATE_TYPE) {
    return null;
  }
  const pred = stmt.predicate;
  if (!isPlainObject(pred) || pred.verifier !== 'de.offline-attestation-verifier.v1') return null;

  const fleetId = pred.fleetId;
  const sysmlSha256 = pred.sysmlSha256;
  const fleetPayloadSha256 = pred.fleetPayloadSha256;
  const rootKeyId = pred.rootKeyId;
  const subjectCount = pred.subjectCount;
  const verifiedSubjectsRaw = pred.verifiedSubjects;

  if (
    typeof fleetId !== 'string' ||
    fleetId.length === 0 ||
    typeof sysmlSha256 !== 'string' ||
    sysmlSha256.length === 0 ||
    typeof fleetPayloadSha256 !== 'string' ||
    fleetPayloadSha256.length === 0 ||
    typeof rootKeyId !== 'string' ||
    rootKeyId.length === 0 ||
    typeof subjectCount !== 'number' ||
    !Number.isInteger(subjectCount) ||
    subjectCount < 1 ||
    !Array.isArray(verifiedSubjectsRaw) ||
    verifiedSubjectsRaw.length !== subjectCount
  ) {
    return null;
  }

  if (!intotoSubjectDigestMatches(stmt.subject, INTOTO_SYSML_SUBJECT_NAME, sysmlSha256)) return null;
  if (!intotoSubjectDigestMatches(stmt.subject, `fleet:${fleetId}`, fleetPayloadSha256)) return null;
  if (opts.expectedSysmlSha256 !== undefined && sysmlSha256 !== opts.expectedSysmlSha256) return null;
  if (!checkFleetSubjectCoverage(verifiedSubjectsRaw, opts)) return null;

  const verifiedSubjects: VerifiedSubjectSummary[] = [];
  for (const s of verifiedSubjectsRaw) {
    if (
      !isPlainObject(s) ||
      typeof s.subjectKey !== 'string' ||
      s.subjectKey.length === 0 ||
      typeof s.subjectId !== 'string' ||
      s.subjectId.length === 0 ||
      typeof s.keyId !== 'string' ||
      s.keyId.length === 0 ||
      typeof s.evidenceCount !== 'number' ||
      !Number.isInteger(s.evidenceCount) ||
      s.evidenceCount < 0
    ) {
      return null;
    }
    verifiedSubjects.push({
      subjectKey: s.subjectKey,
      subjectId: s.subjectId,
      keyId: s.keyId,
      evidenceCount: s.evidenceCount,
    });
  }
  verifiedKeyIds.sort(codePointCompare);
  return {
    fleetId,
    sysmlSha256,
    fleetPayloadSha256,
    rootKeyId,
    verifiedKeyIds,
    verifiedRoles,
    subjectCount,
    verifiedSubjects,
  };
}

export function verifyDsseStatementOffline(
  dssePath: string,
  trustPair: TrustPair,
  optsOrSha?: string | FleetVerifyOptions,
): boolean {
  return inspectDsseStatementVerified(dssePath, trustPair, optsOrSha) !== null;
}

export function cosignDsseStatementOffline(
  inDssePath: string,
  privPath: string,
  pubPath: string,
  trustPair: TrustPair,
  outPath: string,
  optsOrSha?: string | FleetVerifyOptions,
): CosignDsseResult {
  const preSummary = inspectDsseStatementVerified(inDssePath, trustPair, optsOrSha);
  if (preSummary === null) {
    throw new Error(`Refusing to cosign unverified or policy-failing DSSE envelope: ${inDssePath}`);
  }
  assertSafeStatementOutputPath(outPath);
  const cwd = process.cwd();
  const resolvedPriv = resolveTrustedPemPath(cwd, privPath);
  const resolvedPub = resolveTrustedPemPath(cwd, pubPath);
  const pubPem = readFileSync(resolvedPub, 'utf8');
  if (!isInlinePemString(pubPem)) {
    throw new Error(`Cosigner public key must be a valid PUBLIC KEY PEM: ${pubPath}`);
  }
  const cosignerKid = sha256Str(pubPem).slice(0, 16);
  const admittedPub = trustStoreKeyAdmitted(trustPair.trusted, trustPair.revoked, cosignerKid);
  if (!admittedPub) {
    throw new Error(`Refusing to cosign with untrusted or revoked keyId: ${cosignerKid}`);
  }
  const cosignerRoles = trustPair.keyRoles?.[cosignerKid] ?? [];
  if (hasForbiddenSodRoleCollision(cosignerRoles)) {
    throw new Error(
      `Refusing to cosign with Role-SoD colluding keyId=${cosignerKid}: ${JSON.stringify(cosignerRoles)}`,
    );
  }
  const env = readJsonObject(inDssePath);
  if (!env || typeof env.payloadType !== 'string' || typeof env.payload !== 'string') {
    throw new Error(`Malformed DSSE envelope: ${inDssePath}`);
  }
  const payloadBuf = Buffer.from(env.payload, 'base64');
  const paeBuf = dsseV1Pae(env.payloadType, payloadBuf);
  const privPem = readFileSync(resolvedPriv, 'utf8');
  const privKey = createPrivateKey(privPem);
  if (privKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Ed25519 cosigning failed: non-Ed25519 private key PEM: ${privPath}`);
  }
  const newSig = cryptoSign(null, paeBuf, privKey).toString('base64');
  if (!ed25519VerifyBytes(pubPem, paeBuf, newSig)) {
    throw new Error(`Cosigner private/public keypair mismatch (self-verification failed): ${cosignerKid}`);
  }
  const priorSigs = Array.isArray(env.signatures) ? env.signatures : [];
  const keptSigs = priorSigs.filter((e) => isPlainObject(e) && e.keyid !== cosignerKid);
  const nextSigs = [...keptSigs, {keyid: cosignerKid, sig: newSig}];
  const nextEnv = {
    payloadType: env.payloadType,
    payload: env.payload,
    signatures: nextSigs,
  };
  writeJsonFileAtomicOffline(outPath, nextEnv);
  const postSummary = inspectDsseStatementVerified(outPath, trustPair, optsOrSha);
  if (postSummary === null) {
    throw new Error(`Post-cosign DSSE self-verification failed: ${outPath}`);
  }
  return {
    cosignerKeyId: cosignerKid,
    verifiedKeyIds: postSummary.verifiedKeyIds,
    signatureCount: nextSigs.length,
  };
}
