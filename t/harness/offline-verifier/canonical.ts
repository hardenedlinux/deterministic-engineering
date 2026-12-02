// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Pure Canonical Framing, DSSE v1 PAE, Path Containment & Role-SoD Predicates (10.154).
 * Byte-for-byte isomorphic to `library/verification-flow/attestation.ss` (zero I/O).
 */

export const FORBIDDEN_SOD_ROLE_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ['ai-agent', 'human-approver'],
  ['ai-agent', 'policy-admin'],
  ['human-approver', 'policy-admin'],
];

/**
 * Standard DSSE v1 Pre-Authentication Encoding (PAE) using exact UTF-8 byte lengths:
 *   "DSSEv1 " + utf8ByteLen(payloadType) + " " + payloadType + " " + utf8ByteLen(payload) + " " + payload
 */
export function dsseV1Pae(payloadType: string, payloadBytes: Buffer | string): Buffer {
  const typeBuf = Buffer.from(payloadType, 'utf8');
  const bodyBuf =
    typeof payloadBytes === 'string' ? Buffer.from(payloadBytes, 'utf8') : payloadBytes;
  const prefix = Buffer.from(`DSSEv1 ${typeBuf.length} `, 'utf8');
  const mid = Buffer.from(` ${bodyBuf.length} `, 'utf8');
  return Buffer.concat([prefix, typeBuf, mid, bodyBuf]);
}

/** Unicode code-point length matching Gambit/Gerbil `(string-length s)`. */
export function codePointLength(s: string): number {
  let n = 0;
  for (const _cp of s) n += 1;
  return n;
}

/** Strict Unicode code-point comparator matching Scheme `(string<? a b)`. */
export function codePointCompare(a: string, b: string): number {
  const iterA = a[Symbol.iterator]();
  const iterB = b[Symbol.iterator]();
  while (true) {
    const na = iterA.next();
    const nb = iterB.next();
    if (na.done && nb.done) return 0;
    if (na.done) return -1;
    if (nb.done) return 1;
    const ca = na.value.codePointAt(0)!;
    const cb = nb.value.codePointAt(0)!;
    if (ca !== cb) return ca < cb ? -1 : 1;
  }
}

export function frameCanonicalKv(k: string, v: string): string {
  return `${k}=${codePointLength(v)}:${v}\n`;
}

export function trustStoreKeyAdmitted(
  trustedKeys: ReadonlyArray<readonly [string, string]>,
  revokedKeyIds: ReadonlyArray<string>,
  keyId: unknown,
): string | null {
  if (typeof keyId !== 'string' || keyId.length === 0) return null;
  if (revokedKeyIds.includes(keyId)) return null;
  let found: string | null = null;
  for (const [kid, pub] of trustedKeys) {
    if (kid === keyId) {
      if (found !== null) return null; // Fail closed on duplicate keyId shadowing
      found = pub;
    }
  }
  return found;
}

export function safeRelativeChildPath(rel: unknown): rel is string {
  if (typeof rel !== 'string' || rel.length === 0) return false;
  if (rel.startsWith('/') || rel.startsWith('\\')) return false;
  for (let i = 0; i < rel.length; i += 1) {
    const ch = rel.charCodeAt(i);
    if (ch === 92 /* '\\' */ || ch === 0 /* '\0' */) return false;
  }
  const segs = rel.split('/');
  if (segs.length === 0) return false;
  return segs.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

export function hasForbiddenSodRoleCollision(roles: ReadonlyArray<string>): boolean {
  const s = new Set(roles);
  return FORBIDDEN_SOD_ROLE_PAIRS.some(([a, b]) => s.has(a) && s.has(b));
}

/**
 * Injective bipartite Role-SoD matcher: verifies that every distinct required role
 * can be discharged by a DISTINCT verified cryptographic signing key (defeating
 * single-key dual-role collusion when `requiredRoles.length >= 2`).
 */
export function canAssignDistinctKeysToRoles(
  verifiedKeyIds: ReadonlyArray<string>,
  keyRoles: Record<string, string[]>,
  requiredRoles: ReadonlyArray<string>,
): boolean {
  const uniqueRoles = [...new Set(requiredRoles)];
  if (uniqueRoles.length === 0) return true;
  if (verifiedKeyIds.length < uniqueRoles.length) return false;
  const usedKeys = new Set<string>();
  const assign = (idx: number): boolean => {
    if (idx === uniqueRoles.length) return true;
    const role = uniqueRoles[idx];
    for (const kid of verifiedKeyIds) {
      if (usedKeys.has(kid)) continue;
      const roles = keyRoles[kid];
      if (Array.isArray(roles) && roles.includes(role)) {
        usedKeys.add(kid);
        if (assign(idx + 1)) return true;
        usedKeys.delete(kid);
      }
    }
    return false;
  };
  return assign(0);
}

export function witnessEpochFresh(
  issuedEpoch: unknown,
  nowEpoch: number,
  maxAgeSeconds?: number,
  maxFutureSkewSeconds = 60,
): boolean {
  if (maxAgeSeconds === undefined) return true;
  if (typeof issuedEpoch !== 'number' || !Number.isInteger(issuedEpoch) || issuedEpoch < 0) {
    return false;
  }
  if (!Number.isInteger(nowEpoch) || nowEpoch < 0) return false;
  if (!Number.isInteger(maxAgeSeconds) || maxAgeSeconds < 0) return false;
  if (!Number.isInteger(maxFutureSkewSeconds) || maxFutureSkewSeconds < 0) return false;
  return nowEpoch <= issuedEpoch + maxAgeSeconds && issuedEpoch <= nowEpoch + maxFutureSkewSeconds;
}

export function canonicalWitnessSigningPayload(
  step: string,
  obligation: string,
  method: string,
  claimKind: string,
  outcome: string,
  detail: string,
  toolchain: string,
  inputPairs: ReadonlyArray<readonly [string, string]>,
  issuedAt: string | number = '',
): string {
  const sortedInputs = [...inputPairs].sort(
    (a, b) => codePointCompare(a[0], b[0]) || codePointCompare(a[1], b[1]),
  );
  const issuedStr = typeof issuedAt === 'number' ? String(issuedAt) : issuedAt;
  const parts: string[] = [
    'de.verification-witness.v2\n',
    frameCanonicalKv('step', step),
    frameCanonicalKv('obligation', obligation),
    frameCanonicalKv('method', method),
    frameCanonicalKv('claimKind', claimKind),
    frameCanonicalKv('outcome', outcome),
    frameCanonicalKv('detail', detail),
    frameCanonicalKv('toolchain', toolchain),
  ];
  if (issuedStr.length > 0) {
    parts.push(frameCanonicalKv('issuedAt', issuedStr));
  }
  parts.push(frameCanonicalKv('inputCount', String(sortedInputs.length)));
  for (const [k, v] of sortedInputs) {
    parts.push(frameCanonicalKv(`in:${k}`, v));
  }
  return parts.join('');
}

export function canonicalReportSigningPayload(
  subject: string,
  requestId: string,
  replayStatus: string,
  replayValid: boolean,
  admittedSubjects: ReadonlyArray<string>,
  evidenceRows: ReadonlyArray<readonly [string, string, string, string, string, string]>,
  toolchainPairs: ReadonlyArray<readonly [string, string]>,
): string {
  const sortedAdmitted = [...admittedSubjects].sort(codePointCompare);
  const sortedTc = [...toolchainPairs].sort(
    (a, b) => codePointCompare(a[0], b[0]) || codePointCompare(a[1], b[1]),
  );
  const sortedEv = [...evidenceRows].sort((a, b) => {
    for (let i = 0; i < 6; i += 1) {
      const cmp = codePointCompare(a[i], b[i]);
      if (cmp !== 0) return cmp;
    }
    return 0;
  });
  const parts: string[] = [
    'de.verification-report.v2\n',
    frameCanonicalKv('subject', subject),
    frameCanonicalKv('requestId', requestId),
    frameCanonicalKv('replayStatus', replayStatus),
    frameCanonicalKv('replayValid', replayValid ? 'true' : 'false'),
    frameCanonicalKv('admittedCount', String(sortedAdmitted.length)),
  ];
  for (const s of sortedAdmitted) {
    parts.push(frameCanonicalKv('admitted', s));
  }
  parts.push(frameCanonicalKv('toolchainCount', String(sortedTc.length)));
  for (const [k, v] of sortedTc) {
    parts.push(frameCanonicalKv(`tc:${k}`, v));
  }
  parts.push(frameCanonicalKv('evidenceCount', String(sortedEv.length)));
  for (const ev of sortedEv) {
    parts.push(
      frameCanonicalKv('ev.step', ev[0]),
      frameCanonicalKv('ev.obligation', ev[1]),
      frameCanonicalKv('ev.method', ev[2]),
      frameCanonicalKv('ev.claimKind', ev[3]),
      frameCanonicalKv('ev.outcome', ev[4]),
      frameCanonicalKv('ev.detail', ev[5]),
    );
  }
  return parts.join('');
}

export function canonicalFleetSigningPayload(
  fleetId: string,
  sysmlSha256: string,
  subjectEntries: ReadonlyArray<readonly [string, string, string, boolean, boolean]>,
): string {
  const sortedEntries = [...subjectEntries]
    .map((e): readonly [string, string, string, string, string] => [
      e[0],
      e[1],
      e[2],
      e[3] ? 'true' : 'false',
      e[4] ? 'true' : 'false',
    ])
    .sort((a, b) => {
      for (let i = 0; i < 5; i += 1) {
        const cmp = codePointCompare(a[i], b[i]);
        if (cmp !== 0) return cmp;
      }
      return 0;
    });
  const parts: string[] = [
    'de.verification-fleet-report.v1\n',
    frameCanonicalKv('fleetId', fleetId),
    frameCanonicalKv('sysmlSha256', sysmlSha256),
    frameCanonicalKv('subjectCount', String(sortedEntries.length)),
  ];
  for (const e of sortedEntries) {
    parts.push(
      frameCanonicalKv('sub.key', e[0]),
      frameCanonicalKv('sub.id', e[1]),
      frameCanonicalKv('sub.reportSha256', e[2]),
      frameCanonicalKv('sub.replayValid', e[3]),
      frameCanonicalKv('sub.admitted', e[4]),
    );
  }
  return parts.join('');
}
