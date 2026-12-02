// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {createHash, randomBytes} from 'node:crypto';
import {existsSync, lstatSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync} from 'node:fs';
import {dirname, join, relative, resolve} from 'node:path';
import {
  REPO_ROOT,
  findFiles,
  type CacheEntry,
  type CacheFile,
  type QueryOptions,
  type UnitKind,
  type VerificationUnit,
} from './types-and-sexpr.ts';

export function splitCsv(val: string): string[] {
  return val
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function parseGitZOutput(raw: string): string[] {
  const entries = raw
    .split('\0')
    .map((s) => s.replace(/^\.\//, ''))
    .filter(Boolean);
  return [...new Set(entries)].sort();
}

export function getGitChangedFiles(cwd: string = REPO_ROOT): string[] {
  const tracked = Bun.spawnSync(
    ['git', '-c', 'core.quotepath=false', 'diff', '--name-only', '-z', 'HEAD', '--'],
    {
      cwd,
      stdout: 'pipe',
      stderr: 'pipe',
    },
  );
  if (tracked.exitCode !== 0) {
    const err = new TextDecoder().decode(tracked.stderr).trim();
    throw new Error(`git diff --name-only -z HEAD failed (exit ${tracked.exitCode}): ${err}`);
  }
  const untracked = Bun.spawnSync(
    ['git', '-c', 'core.quotepath=false', 'ls-files', '--others', '--exclude-standard', '-z'],
    {
      cwd,
      stdout: 'pipe',
      stderr: 'pipe',
    },
  );
  if (untracked.exitCode !== 0) {
    const err = new TextDecoder().decode(untracked.stderr).trim();
    throw new Error(`git ls-files --others -z failed (exit ${untracked.exitCode}): ${err}`);
  }
  return parseGitZOutput(
    new TextDecoder().decode(tracked.stdout) + '\0' + new TextDecoder().decode(untracked.stdout),
  );
}

export function matchesToken(unit: VerificationUnit, token: string): boolean {
  return (
    unit.kind === token ||
    unit.domain === token ||
    unit.mount === token ||
    unit.module === token ||
    unit.id === token ||
    unit.tags.includes(token) ||
    unit.tags.includes(`step:${token}`) ||
    unit.tags.includes(`lang:${token}`)
  );
}

export function filterUnits(units: VerificationUnit[], opts: QueryOptions): VerificationUnit[] {
  const changedSet = opts.impact
    ? new Set(opts.changedFiles.length > 0 ? opts.changedFiles : getGitChangedFiles())
    : null;

  let filtered = units.filter((u) => {
    if (!opts.includeExternal && u.tags.includes('requires:env')) return false;
    if (opts.portable && (u.tags.includes('requires:gerbil') || u.tags.includes('requires:apalache'))) {
      return false;
    }
    if (opts.mounts.size > 0 && !opts.mounts.has(u.mount)) return false;
    if (opts.langs.size > 0 && !opts.langs.has(u.kind)) return false;
    if (opts.domains.size > 0 && !opts.domains.has(u.domain)) return false;
    if (opts.modules.size > 0 && !opts.modules.has(u.module)) return false;

    for (const group of opts.tagGroups) {
      if (!group.some((t) => matchesToken(u, t))) return false;
    }
    for (const t of opts.allTags) {
      if (!matchesToken(u, t)) return false;
    }
    if (opts.only.size > 0 && ![...opts.only].some((tok) => matchesToken(u, tok))) {
      return false;
    }
    if (opts.skip.size > 0 && [...opts.skip].some((tok) => matchesToken(u, tok))) {
      return false;
    }
    if (changedSet !== null) {
      if (changedSet.size === 0) return false;
      const touched = u.inputs.some((inp) => changedSet.has(inp));
      if (!touched) return false;
    }
    return true;
  });

  if (opts.limit !== null) {
    if (!Number.isInteger(opts.limit) || opts.limit < 0) {
      throw new Error(`Invalid filterUnits limit (expected non-negative integer): ${String(opts.limit)}`);
    }
    filtered = filtered.slice(0, opts.limit);
  }
  return filtered;
}

const MAX_VERIFY_CACHE_ENTRIES = 2048;

let cachedHarnessFingerprint: string | null = null;
const cachedToolFingerprints = new Map<string, string>();

export function computeHarnessFingerprint(): string {
  if (cachedHarnessFingerprint !== null) return cachedHarnessFingerprint;
  const h = createHash('sha256');
  h.update(`schema:de.verify-framework-cas.v2\nplatform:${process.platform}:${process.arch}\nbun:${Bun.version}\n`);
  const submodFiles = findFiles(join(REPO_ROOT, 't/harness/verify-framework'), (_, n) => n.endsWith('.ts')).map((f) =>
    relative(REPO_ROOT, f),
  );
  const harnessFiles = ['t/harness/verify-framework.ts', ...submodFiles, 'bun.lock'];
  for (const rel of harnessFiles) {
    const full = join(REPO_ROOT, rel);
    if (existsSync(full) && statSync(full).isFile()) {
      h.update(`harness:${rel}\n`);
      h.update(readFileSync(full));
      h.update('\n');
    }
  }
  cachedHarnessFingerprint = h.digest('hex');
  return cachedHarnessFingerprint;
}

function probeCommandVersion(cmd: string[]): string {
  const key = cmd.join(' ');
  const existing = cachedToolFingerprints.get(key);
  if (existing !== undefined) return existing;
  try {
    const proc = Bun.spawnSync(cmd, {cwd: REPO_ROOT, stdout: 'pipe', stderr: 'pipe'});
    const out = (new TextDecoder().decode(proc.stdout) + new TextDecoder().decode(proc.stderr)).trim().split('\n')[0] ?? '';
    const val = proc.exitCode === 0 ? out : `exit:${proc.exitCode}`;
    cachedToolFingerprints.set(key, val);
    return val;
  } catch {
    cachedToolFingerprints.set(key, 'unavailable');
    return 'unavailable';
  }
}

export function computeEngineFingerprintForKind(kind: UnitKind): string {
  const existing = cachedToolFingerprints.get(`kind:${kind}`);
  if (existing !== undefined) return existing;
  const h = createHash('sha256');
  h.update(`kind:${kind}\nharness:${computeHarnessFingerprint()}\n`);
  if (kind === 'lean') {
    for (const rel of ['packages/lean-models/lean-toolchain', 'packages/lean-models/lakefile.toml']) {
      const full = join(REPO_ROOT, rel);
      if (existsSync(full)) {
        h.update(`lean-meta:${rel}\n`);
        h.update(readFileSync(full));
        h.update('\n');
      }
    }
    const leanPooDir = resolve(REPO_ROOT, 'packages/lean-models/../../../../tao3k/lean-poo');
    if (existsSync(leanPooDir)) {
      h.update(`lean-poo:${probeCommandVersion(['git', '-C', leanPooDir, 'rev-parse', 'HEAD'])}\n`);
    }
  } else if (kind === 'go') {
    h.update(`go:${probeCommandVersion(['go', 'version'])}\n`);
  } else if (kind === 'rust') {
    h.update(`rustc:${probeCommandVersion(['rustc', '--version'])}\n`);
  } else if (kind === 'c' || kind === 'cpp') {
    h.update(`cc:${probeCommandVersion(['cc', '--version'])}\n`);
  } else if (kind === 'cbmc') {
    h.update(`cbmc:${probeCommandVersion(['cbmc', '--version'])}\n`);
  } else if (kind === 'quint') {
    const resolverSrc = join(REPO_ROOT, 'packages/quint-modules-resolver/src');
    for (const f of findFiles(resolverSrc, (_, n) => n.endsWith('.ts'))) {
      h.update(`qmr:${relative(REPO_ROOT, f)}\n`);
      h.update(readFileSync(f));
      h.update('\n');
    }
  }
  const digest = h.digest('hex');
  cachedToolFingerprints.set(`kind:${kind}`, digest);
  return digest;
}

function isSafeRepoRelativeInputPath(relPath: string): boolean {
  if (
    relPath.length === 0 ||
    relPath.startsWith('/') ||
    relPath.includes('\\') ||
    relPath.includes('\0') ||
    /^[A-Za-z]:/.test(relPath)
  ) {
    return false;
  }
  const segs = relPath.split('/');
  return segs.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

export function computeUnitDigest(unit: VerificationUnit, checkAxioms = true): string {
  const h = createHash('sha256');
  h.update(
    `unit:${unit.id}\nkind:${unit.kind}\nengine:${computeEngineFingerprintForKind(unit.kind)}\naxioms:${checkAxioms}\nmeta:${JSON.stringify(unit.meta)}\n`,
  );
  for (const relPath of unit.inputs) {
    const full = join(REPO_ROOT, relPath);
    h.update(`file:${relPath}\n`);
    let leafSt;
    try {
      leafSt = lstatSync(full);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        if (!isSafeRepoRelativeInputPath(relPath)) {
          throw new Error(`Refusing repo-escaping verification input: ${relPath}`);
        }
        h.update('\n');
        continue;
      }
      throw err;
    }
    if (leafSt.isSymbolicLink()) {
      throw new Error(`Refusing symlinked verification input: ${relPath}`);
    }
    if (!isSafeRepoRelativeInputPath(relPath)) {
      throw new Error(`Refusing repo-escaping verification input: ${relPath}`);
    }
    let acc = REPO_ROOT;
    const segs = relPath.split('/');
    for (let i = 0; i < segs.length - 1; i += 1) {
      acc = join(acc, segs[i]!);
      const segSt = lstatSync(acc);
      if (segSt.isSymbolicLink()) {
        throw new Error(`Refusing symlinked verification input directory: ${relPath}`);
      }
    }
    if (leafSt.isFile()) {
      h.update(readFileSync(full));
    }
    h.update('\n');
  }
  return h.digest('hex');
}

export function assertNotSymlinkPath(targetPath: string, label: string): void {
  let st;
  try {
    st = lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink for ${label}: ${targetPath}`);
  }
}

export function writeJsonFileAtomic(targetPath: string, payload: unknown, label: string): void {
  const parentDir = dirname(targetPath);
  if (parentDir !== '/' && parentDir !== '/tmp' && parentDir !== '/var') {
    assertNotSymlinkPath(parentDir, `${label} parent directory`);
    try {
      const pst = lstatSync(parentDir);
      if (!pst.isDirectory()) {
        throw new Error(`Refusing non-directory ${label} parent directory: ${parentDir}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
    }
  }
  assertNotSymlinkPath(targetPath, label);
  try {
    const tst = lstatSync(targetPath);
    if (!tst.isFile()) {
      throw new Error(`Refusing non-regular target for ${label}: ${targetPath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
  }
  mkdirSync(parentDir, {recursive: true});
  const tmpPath = `${targetPath}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
  try {
    writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n');
    renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file
    }
    throw err;
  }
}

export function loadCache(cacheDir: string | null): CacheFile {
  if (!cacheDir) return {schema: 'de.verify-framework-cache.v2', entries: {}};
  const absDir = resolve(REPO_ROOT, cacheDir);
  assertNotSymlinkPath(absDir, '--cache directory');
  const cachePath = join(absDir, 'verify-framework-cache.v2.json');
  assertNotSymlinkPath(cachePath, '--cache file');
  if (!existsSync(cachePath)) return {schema: 'de.verify-framework-cache.v2', entries: {}};
  try {
    const parsed: unknown = JSON.parse(readFileSync(cachePath, 'utf8'));
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      Array.isArray(parsed) ||
      (parsed as Record<string, unknown>).schema !== 'de.verify-framework-cache.v2' ||
      typeof (parsed as Record<string, unknown>).entries !== 'object' ||
      (parsed as Record<string, unknown>).entries === null ||
      Array.isArray((parsed as Record<string, unknown>).entries)
    ) {
      return {schema: 'de.verify-framework-cache.v2', entries: {}};
    }
    return parsed as CacheFile;
  } catch {
    return {schema: 'de.verify-framework-cache.v2', entries: {}};
  }
}

export function saveCache(cacheDir: string | null, cache: CacheFile, activeUnitIds?: Set<string>): void {
  if (!cacheDir) return;
  const absDir = resolve(REPO_ROOT, cacheDir);
  assertNotSymlinkPath(absDir, '--cache directory');

  const entries = Object.entries(cache.entries).filter(([id]) => !activeUnitIds || activeUnitIds.has(id));
  entries.sort((a, b) => (b[1].passedAt ?? '').localeCompare(a[1].passedAt ?? ''));
  const bounded: Record<string, CacheEntry> = {};
  for (const [id, entry] of entries.slice(0, MAX_VERIFY_CACHE_ENTRIES)) {
    bounded[id] = entry;
  }

  const targetPath = join(absDir, 'verify-framework-cache.v2.json');
  writeJsonFileAtomic(targetPath, {schema: 'de.verify-framework-cache.v2', entries: bounded}, '--cache file');
}

export function partitionParallelWaves(units: VerificationUnit[], maxJobs: number): VerificationUnit[][] {
  if (!Number.isInteger(maxJobs) || maxJobs < 1) {
    throw new Error(`Invalid maxJobs (${String(maxJobs)}): expected positive integer >= 1`);
  }
  const waves: VerificationUnit[][] = [];
  const remaining = [...units];
  while (remaining.length > 0) {
    const wave: VerificationUnit[] = [];
    const usedKeys = new Set<string>();
    const deferred: VerificationUnit[] = [];
    for (const u of remaining) {
      const conflicts = u.conflictKey !== null && usedKeys.has(u.conflictKey);
      if (!conflicts && wave.length < maxJobs) {
        wave.push(u);
        if (u.conflictKey !== null) usedKeys.add(u.conflictKey);
      } else {
        deferred.push(u);
      }
    }
    waves.push(wave);
    remaining.length = 0;
    remaining.push(...deferred);
  }
  return waves;
}
