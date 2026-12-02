// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Offline Attestation Verifier — Crypto, POSIX lstat Containment & Trust Store (10.154).
 * Zero external dependencies: uses only Node/Bun built-ins (`node:crypto`, `node:fs`, `node:path`).
 */

import {createHash, createPublicKey, randomBytes, verify as cryptoVerify} from 'node:crypto';
import {existsSync, lstatSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {codePointCompare, safeRelativeChildPath} from './canonical.ts';

export interface TrustPair {
  trusted: Array<[string, string]>;
  revoked: string[];
  keyRoles?: Record<string, string[]>;
}

export interface ExportBundleResult {
  active: string[];
  revoked: string[];
}

export const TRUST_STORE_SCHEMA = 'de.attestation.ed25519-trust-store.v1';
export const PUBLIC_KEY_HEADER = '-----BEGIN PUBLIC KEY-----';
export const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export function sha256File(filePath: string): string {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

export function sha256Str(text: string): string {
  return createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
}

export function isInlinePemString(val: unknown): val is string {
  return typeof val === 'string' && val.startsWith(PUBLIC_KEY_HEADER);
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function readJsonObject(filePath: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(filePath, 'utf8'));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function objectToStringPairs(obj: unknown): Array<[string, string]> {
  if (!isPlainObject(obj)) return [];
  const out: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(obj)) {
    out.push([k, typeof v === 'string' ? v : String(v ?? '')]);
  }
  return out;
}

export function lstatKind(targetPath: string): 'regular' | 'directory' | 'other' | null {
  try {
    const st = lstatSync(targetPath);
    if (st.isSymbolicLink()) return 'other';
    if (st.isFile()) return 'regular';
    if (st.isDirectory()) return 'directory';
    return 'other';
  } catch {
    return null;
  }
}

export function resolveContainedChildReportPath(baseDir: string, rel: unknown): string | null {
  if (!safeRelativeChildPath(rel)) return null;
  const segs = rel.split('/');
  let acc = baseDir;
  for (let i = 0; i < segs.length; i += 1) {
    const cur = join(acc, segs[i]);
    const kind = lstatKind(cur);
    if (i === segs.length - 1) {
      return kind === 'regular' ? cur : null;
    }
    if (kind !== 'directory') return null;
    acc = cur;
  }
  return null;
}

export function resolveTrustedPemPath(baseDir: string, rawPath: unknown): string {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    throw new Error(`Invalid trusted public key path: ${String(rawPath)}`);
  }
  if (rawPath.startsWith('/')) {
    if (lstatKind(rawPath) !== 'regular') {
      throw new Error(`Trusted public key must be an existing regular non-symlink file: ${rawPath}`);
    }
    return rawPath;
  }
  const contained = resolveContainedChildReportPath(baseDir, rawPath);
  if (!contained) {
    throw new Error(`Relative trusted public key path rejected (missing, traversal, or symlink): ${rawPath}`);
  }
  return contained;
}

export function assertSafeStatementOutputPath(outPath: string): void {
  if (typeof outPath !== 'string' || outPath.length === 0) {
    throw new Error(`Invalid output path: ${String(outPath)}`);
  }
  try {
    const st = lstatSync(outPath);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new Error(`Refusing to write to symlink or non-regular path: ${outPath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
      throw err;
    }
  }
  const parent = dirname(resolve(outPath));
  if (parent !== '/' && parent !== '/tmp' && parent !== '/var') {
    try {
      const pst = lstatSync(parent);
      if (!pst.isDirectory() || pst.isSymbolicLink()) {
        throw new Error(`Refusing to write inside symlinked or non-directory parent: ${parent}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }
  }
}

export function writeJsonFileAtomicOffline(outPath: string, payload: unknown): void {
  assertSafeStatementOutputPath(outPath);
  const parentDir = dirname(resolve(outPath));
  if (!existsSync(parentDir)) {
    mkdirSync(parentDir, {recursive: true});
  }
  const tmpPath = `${outPath}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
  try {
    writeFileSync(tmpPath, `${JSON.stringify(payload)}\n`, 'utf8');
    renameSync(tmpPath, outPath);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file
    }
    throw err;
  }
}

export function decodeStrictBase64Utf8(b64: unknown): {bytes: Buffer; text: string} | null {
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length % 4 !== 0 || !STRICT_BASE64_RE.test(b64)) {
    return null;
  }
  const bytes = Buffer.from(b64, 'base64');
  if (bytes.toString('base64') !== b64) return null;
  try {
    const text = new TextDecoder('utf-8', {fatal: true}).decode(bytes);
    return {bytes, text};
  } catch {
    return null;
  }
}

export function ed25519VerifyBytes(pubPemOrPath: string, payloadBuf: Buffer, sigB64: unknown): boolean {
  if (typeof pubPemOrPath !== 'string' || typeof sigB64 !== 'string' || sigB64.length === 0) {
    return false;
  }
  if (sigB64.length % 4 !== 0 || !STRICT_BASE64_RE.test(sigB64)) return false;
  const sigBuf = Buffer.from(sigB64, 'base64');
  if (sigBuf.length !== 64 || sigBuf.toString('base64') !== sigB64) return false;
  try {
    const pemStr = isInlinePemString(pubPemOrPath)
      ? pubPemOrPath
      : lstatKind(pubPemOrPath) === 'regular'
        ? readFileSync(pubPemOrPath, 'utf8')
        : null;
    if (!pemStr) return false;
    const pubKey = createPublicKey(pemStr);
    if (pubKey.asymmetricKeyType !== 'ed25519') return false;
    return cryptoVerify(null, payloadBuf, pubKey, sigBuf);
  } catch {
    return false;
  }
}

export function ed25519VerifyRaw(pubPemOrPath: string, payloadStr: string, sigB64: unknown): boolean {
  return ed25519VerifyBytes(pubPemOrPath, Buffer.from(payloadStr, 'utf8'), sigB64);
}

export function loadTrustStoreJsonLite(storePath: string): TrustPair {
  if (typeof storePath !== 'string' || lstatKind(storePath) !== 'regular') {
    throw new Error(`Ed25519 trust store must be an existing regular non-symlink file: ${storePath}`);
  }
  const baseDir = dirname(resolve(storePath));
  const doc = readJsonObject(storePath);
  if (!doc || doc.schema !== TRUST_STORE_SCHEMA) {
    throw new Error(`Invalid Ed25519 trust store schema: ${storePath}`);
  }
  const keysObj = doc.trustedKeys;
  if (!isPlainObject(keysObj)) {
    throw new Error(`Ed25519 trust store missing trustedKeys map: ${storePath}`);
  }
  const trusted: Array<[string, string]> = [];
  for (const [declaredKid, rawVal] of Object.entries(keysObj)) {
    if (typeof declaredKid !== 'string' || typeof rawVal !== 'string') {
      throw new Error(`Invalid trustedKeys entry for ${declaredKid}`);
    }
    if (isInlinePemString(rawVal)) {
      const actualKid = sha256Str(rawVal).slice(0, 16);
      if (actualKid !== declaredKid) {
        throw new Error(
          `Inline trusted public keyId mismatch (possible spoofing): declared=${declaredKid} actual=${actualKid}`,
        );
      }
      trusted.push([declaredKid, rawVal]);
    } else {
      const resolved = resolveTrustedPemPath(baseDir, rawVal);
      const actualKid = sha256File(resolved).slice(0, 16);
      if (actualKid !== declaredKid) {
        throw new Error(
          `Trusted public keyId mismatch (possible spoofing): declared=${declaredKid} actual=${actualKid} path=${resolved}`,
        );
      }
      trusted.push([declaredKid, resolved]);
    }
  }
  const revoked: string[] = [];
  if (doc.revokedKeyIds !== undefined) {
    if (!Array.isArray(doc.revokedKeyIds)) {
      throw new Error(`Ed25519 trust store revokedKeyIds must be an array of non-empty strings: ${storePath}`);
    }
    const seenRevoked = new Set<string>();
    for (const r of doc.revokedKeyIds) {
      if (typeof r !== 'string' || r.length === 0) {
        throw new Error(`Invalid empty or non-string entry in revokedKeyIds: ${storePath}`);
      }
      if (!seenRevoked.has(r)) {
        seenRevoked.add(r);
        revoked.push(r);
      }
    }
  }
  const keyRoles: Record<string, string[]> = {};
  if (doc.keyRoles !== undefined) {
    if (!isPlainObject(doc.keyRoles)) {
      throw new Error(`Ed25519 trust store keyRoles must be a JSON object: ${storePath}`);
    }
    for (const [kid, rlist] of Object.entries(doc.keyRoles)) {
      if (!Object.prototype.hasOwnProperty.call(keysObj, kid)) {
        throw new Error(`keyRoles references unknown keyId not in trustedKeys: ${kid}`);
      }
      if (!Array.isArray(rlist)) {
        throw new Error(`keyRoles value must be an array of non-empty strings for keyId: ${kid}`);
      }
      const cleanRoles = new Set<string>();
      for (const r of rlist) {
        if (typeof r !== 'string' || r.length === 0) {
          throw new Error(`Invalid empty or non-string role in keyRoles for keyId: ${kid}`);
        }
        cleanRoles.add(r);
      }
      keyRoles[kid] = [...cleanRoles].sort(codePointCompare);
    }
  }
  return {trusted, revoked, keyRoles};
}

export function exportTrustBundleOffline(
  outPath: string,
  pubPaths: ReadonlyArray<string>,
  revokedKeyIds: ReadonlyArray<string> = [],
  roleBindings: ReadonlyArray<readonly [string, string]> = [],
): ExportBundleResult {
  if (typeof outPath !== 'string' || outPath.length === 0) {
    throw new Error(`Invalid output trust bundle path: ${String(outPath)}`);
  }
  if (!Array.isArray(pubPaths) || pubPaths.length === 0) {
    throw new Error('At least one public key PEM path is required to export a trust bundle');
  }
  const cwd = process.cwd();
  const keysMap: Record<string, string> = {};
  const allKids: string[] = [];
  for (const rawPath of pubPaths) {
    const resolved = resolveTrustedPemPath(cwd, rawPath);
    const pemStr = readFileSync(resolved, 'utf8');
    if (!isInlinePemString(pemStr)) {
      throw new Error(
        `Refusing to bundle non-public-key PEM (private keys and malformed PEMs are rejected): ${rawPath}`,
      );
    }
    const kid = sha256Str(pemStr).slice(0, 16);
    keysMap[kid] = pemStr;
    if (!allKids.includes(kid)) allKids.push(kid);
  }
  const revokedSet = new Set<string>();
  for (const r of revokedKeyIds) {
    if (typeof r !== 'string' || r.length === 0) {
      throw new Error(`Invalid --revoke keyId: ${String(r)}`);
    }
    revokedSet.add(r);
  }
  const revoked = [...revokedSet].sort(codePointCompare);
  const active = allKids.filter((kid) => !revokedSet.has(kid)).sort(codePointCompare);
  if (active.length === 0) {
    throw new Error(
      `Refusing to export trust bundle with zero active unrevoked keys: revoked=${JSON.stringify(revoked)}`,
    );
  }
  const keyRoles: Record<string, string[]> = {};
  for (const [kid, role] of roleBindings) {
    if (!Object.prototype.hasOwnProperty.call(keysMap, kid)) {
      throw new Error(`Refusing to assign role to unknown keyId not in exported bundle: ${kid}`);
    }
    if (typeof role !== 'string' || role.length === 0) {
      throw new Error(`Invalid empty role name for keyId: ${kid}`);
    }
    const cur = keyRoles[kid] ?? [];
    if (!cur.includes(role)) {
      keyRoles[kid] = [...cur, role].sort(codePointCompare);
    }
  }
  const doc: Record<string, unknown> = {
    schema: TRUST_STORE_SCHEMA,
    trustedKeys: keysMap,
    revokedKeyIds: revoked,
  };
  if (Object.keys(keyRoles).length > 0) {
    doc.keyRoles = keyRoles;
  }
  writeJsonFileAtomicOffline(outPath, doc);
  return {active, revoked};
}
