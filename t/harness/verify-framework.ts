#!/usr/bin/env bun
// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Zero-Hardcoding Graph-Driven Multi-Language Verification Framework (Thin CLI Facade).
 * Delegates discovery, query/cache/CAS, and multi-language execution to cohesive <600-line
 * submodules under `t/harness/verify-framework/`:
 *   - `verify-framework/types-and-sexpr.ts`: shared types, filesystem & zero-dep S-expr reader
 *   - `verify-framework/discovery.ts`: Yuanxu, polyglot, Lean 4 & package graph discovery
 *   - `verify-framework/query-and-cache.ts`: query algebra, CAS digests, symlink-hardened cache & waves
 *   - `verify-framework/executors.ts`: Lean 4 comment-aware axiom audit & polyglot executors
 */

import {lstatSync} from 'node:fs';
import {join, resolve} from 'node:path';
import {
  REPO_ROOT,
  findFiles,
  listDirSorted,
  type QueryOptions,
  type UnitOutcome,
  type VerificationUnit,
} from './verify-framework/types-and-sexpr.ts';
import {discoverAllUnits} from './verify-framework/discovery.ts';
import {
  computeUnitDigest,
  filterUnits,
  loadCache,
  matchesToken,
  partitionParallelWaves,
  saveCache,
  splitCsv,
  writeJsonFileAtomic,
} from './verify-framework/query-and-cache.ts';
import {runLeanBatch, runSingleUnit} from './verify-framework/executors.ts';

export * from './verify-framework/types-and-sexpr.ts';
export * from './verify-framework/discovery.ts';
export * from './verify-framework/query-and-cache.ts';
export * from './verify-framework/executors.ts';

interface QuintShardEntry {
  shard: string;
  label: string;
  domain: string;
  subdomains: string;
  modelCount: number;
}

function isNonSymlinkDirectory(p: string): boolean {
  try {
    const st = lstatSync(p);
    return !st.isSymbolicLink() && st.isDirectory();
  } catch {
    return false;
  }
}

export function buildQuintSubdomainMatrix(maxModelsPerShard: number): {include: QuintShardEntry[]} {
  if (!Number.isInteger(maxModelsPerShard) || maxModelsPerShard < 1) {
    throw new Error(`Invalid maxModelsPerShard (expected positive integer): ${String(maxModelsPerShard)}`);
  }
  const modelsRoot = join(REPO_ROOT, 'packages/quint-models');
  const domainGroups = new Map<string, Array<{subdomain: string; count: number}>>();

  for (const domain of listDirSorted(modelsRoot)) {
    const domainDir = join(modelsRoot, domain);
    if (!isNonSymlinkDirectory(domainDir) || domain.startsWith('.') || domain === 'docs') continue;
    const subs: Array<{subdomain: string; count: number}> = [];
    for (const sub of listDirSorted(domainDir)) {
      const subDir = join(domainDir, sub);
      if (!isNonSymlinkDirectory(subDir)) continue;
      const count = findFiles(subDir, (_, n) => n.endsWith('.qnt')).length;
      if (count > 0) subs.push({subdomain: sub, count});
    }
    if (subs.length > 0) domainGroups.set(domain, subs);
  }

  const include: QuintShardEntry[] = [];
  for (const [domain, subs] of [...domainGroups.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const dedicated: Array<{subdomain: string; count: number}> = [];
    const packable: Array<{subdomain: string; count: number}> = [];
    for (const s of subs) {
      if (s.count >= Math.ceil(maxModelsPerShard * 0.6)) dedicated.push(s);
      else packable.push(s);
    }

    for (const s of dedicated) {
      include.push({
        shard: `${domain}-${s.subdomain}`,
        label: `${domain}/${s.subdomain} (${s.count} models)`,
        domain,
        subdomains: s.subdomain,
        modelCount: s.count,
      });
    }

    let bucket: Array<{subdomain: string; count: number}> = [];
    let bucketCount = 0;
    const flushBucket = () => {
      if (bucket.length === 0) return;
      const names = bucket.map((b) => b.subdomain);
      const shardSlug =
        names.length === 1 ? `${domain}-${names[0]}` : `${domain}-${names[0]}-plus-${names.length - 1}`;
      include.push({
        shard: shardSlug,
        label: `${domain}/{${names.join(',')}} (${bucketCount} models)`,
        domain,
        subdomains: names.join(','),
        modelCount: bucketCount,
      });
      bucket = [];
      bucketCount = 0;
    };

    for (const s of packable) {
      if (bucket.length > 0 && bucketCount + s.count > maxModelsPerShard) {
        flushBucket();
      }
      bucket.push(s);
      bucketCount += s.count;
    }
    flushBucket();
  }

  return {include};
}

export function buildStabilityProfileMatrix(units: VerificationUnit[]): {
  include: Array<{shard: string; label: string; langs: string; unitCount: number}>;
} {
  const stabilityTags = new Set([
    'stability',
    'go:concurrency',
    'quint.engineering.concurrency',
    'quint.engineering.gc',
    'lean.core.stability',
  ]);
  const relevant = units.filter(
    (u) =>
      u.kind !== 'cbmc' &&
      u.kind !== 'lean' &&
      u.kind !== 'scheme' &&
      [...stabilityTags].some((t) => matchesToken(u, t)),
  );
  const tsCount = relevant.filter((u) => u.kind === 'ts').length;
  const nativeLangs = [...new Set(relevant.filter((u) => u.kind !== 'ts').map((u) => u.kind))].sort();
  const nativeCount = relevant.filter((u) => u.kind !== 'ts').length;
  const include: Array<{shard: string; label: string; langs: string; unitCount: number}> = [];
  if (tsCount > 0) {
    include.push({
      shard: 'ts-fuzz-mbt',
      label: `TypeScript Fuzzing, Slope Oracle & Live ITF MBT (${tsCount} suite)`,
      langs: 'ts',
      unitCount: tsCount,
    });
  }
  if (nativeCount > 0) {
    include.push({
      shard: 'native-go-rust-c-cpp',
      label: `Native Polyglot Stability Contrasts (${nativeLangs.join('/')}, ${nativeCount} units)`,
      langs: nativeLangs.join(','),
      unitCount: nativeCount,
    });
  }
  return {include};
}

function printInventory(units: VerificationUnit[]): void {
  const byMount = new Map<string, number>();
  const byKind = new Map<string, number>();
  const byDomain = new Map<string, number>();
  for (const u of units) {
    byMount.set(u.mount, (byMount.get(u.mount) ?? 0) + 1);
    byKind.set(u.kind, (byKind.get(u.kind) ?? 0) + 1);
    byDomain.set(u.domain, (byDomain.get(u.domain) ?? 0) + 1);
  }
  console.log(`=== Deterministic Engineering Zero-Hardcoding Verification Graph (${units.length} units) ===`);
  console.log('\nBy Mount (discovered from init.ss + filesystem grammar):');
  for (const [k, v] of [...byMount.entries()].sort()) {
    console.log(`  ${k.padEnd(32)} ${v}`);
  }
  console.log('\nBy Language / Kind:');
  for (const [k, v] of [...byKind.entries()].sort()) {
    console.log(`  ${k.padEnd(32)} ${v}`);
  }
  console.log('\nBy Domain:');
  for (const [k, v] of [...byDomain.entries()].sort()) {
    console.log(`  ${k.padEnd(32)} ${v}`);
  }
}

export function parseQueryFlags(args: string[]): QueryOptions {
  const opts: QueryOptions = {
    tagGroups: [],
    allTags: [],
    mounts: new Set(),
    langs: new Set(),
    domains: new Set(),
    modules: new Set(),
    only: new Set(),
    skip: new Set(),
    portable: false,
    includeExternal: false,
    impact: false,
    changedFiles: [],
    cacheDir: null,
    jobs: 1,
    planOnly: false,
    reportPath: null,
    limit: null,
    checkAxioms: true,
  };
  let cbmcFlag = false;
  let cbmcOnlyFlag = false;

  for (const arg of args) {
    if (arg.startsWith('--tag=')) opts.tagGroups.push(splitCsv(arg.slice(6)));
    else if (arg.startsWith('--all-tags=')) opts.allTags.push(...splitCsv(arg.slice(11)));
    else if (arg.startsWith('--mount=')) splitCsv(arg.slice(8)).forEach((x) => opts.mounts.add(x));
    else if (arg.startsWith('--lang=')) splitCsv(arg.slice(7)).forEach((x) => opts.langs.add(x));
    else if (arg.startsWith('--domain=')) splitCsv(arg.slice(9)).forEach((x) => opts.domains.add(x));
    else if (arg.startsWith('--module=')) splitCsv(arg.slice(9)).forEach((x) => opts.modules.add(x));
    else if (arg.startsWith('--only=')) splitCsv(arg.slice(7)).forEach((x) => opts.only.add(x));
    else if (arg.startsWith('--skip=')) splitCsv(arg.slice(7)).forEach((x) => opts.skip.add(x));
    else if (arg === '--portable') opts.portable = true;
    else if (arg === '--include-external') opts.includeExternal = true;
    else if (arg === '--impact') opts.impact = true;
    else if (arg.startsWith('--changed=')) {
      opts.impact = true;
      opts.changedFiles.push(...splitCsv(arg.slice(10)).map((p) => p.replace(/^\.\//, '')));
    } else if (arg.startsWith('--cache=')) {
      const raw = arg.slice(8);
      if (raw.length === 0) throw new Error(`Invalid empty --cache value: ${arg}`);
      opts.cacheDir = raw;
    } else if (arg.startsWith('--jobs=')) {
      const raw = arg.slice(7);
      if (!/^[1-9]\d*$/.test(raw)) {
        throw new Error(`Invalid --jobs value (expected positive integer): ${arg}`);
      }
      opts.jobs = Number.parseInt(raw, 10);
    } else if (arg === '--plan') opts.planOnly = true;
    else if (arg.startsWith('--report=')) {
      const raw = arg.slice(9);
      if (raw.length === 0) throw new Error(`Invalid empty --report value: ${arg}`);
      opts.reportPath = raw;
    } else if (arg.startsWith('--limit=')) {
      const raw = arg.slice(8);
      if (!/^\d+$/.test(raw)) {
        throw new Error(`Invalid --limit value (expected non-negative integer): ${arg}`);
      }
      opts.limit = Number.parseInt(raw, 10);
    } else if (arg === '--no-axioms') opts.checkAxioms = false;
    else if (arg === '--axioms') opts.checkAxioms = true;
    else if (arg === '--cbmc') cbmcFlag = true;
    else if (arg === '--cbmc-only') cbmcOnlyFlag = true;
    else {
      throw new Error(`Unknown verify-framework CLI argument (fail-closed typo guard): ${arg}`);
    }
  }

  if (cbmcOnlyFlag) {
    opts.langs.delete('c');
    opts.langs.add('cbmc');
  } else if (cbmcFlag && opts.langs.has('c')) {
    opts.langs.add('cbmc');
  }
  return opts;
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const cmd = rawArgs[0] ?? 'list';
  const tStart = performance.now();
  const allUnits = discoverAllUnits();

  if (cmd === 'list' || cmd === '--list' || cmd === '--help' || cmd === '-h') {
    printInventory(allUnits);
    return;
  }

  if (cmd === 'matrix') {
    const target = rawArgs[1] ?? 'quint';
    const maxArg = rawArgs.find((a) => a.startsWith('--max-per-shard='));
    let maxPerShard = 24;
    if (maxArg !== undefined) {
      const raw = maxArg.slice(16);
      if (!/^[1-9]\d*$/.test(raw)) {
        throw new Error(`Invalid --max-per-shard value (expected positive integer): ${maxArg}`);
      }
      maxPerShard = Math.max(4, Number.parseInt(raw, 10));
    }
    if (target === 'quint') {
      console.log(JSON.stringify(buildQuintSubdomainMatrix(maxPerShard)));
      return;
    }
    if (target === 'stability') {
      console.log(JSON.stringify(buildStabilityProfileMatrix(allUnits)));
      return;
    }
    throw new Error(`Unknown matrix target '${target}' (expected 'quint' or 'stability')`);
  }

  const flagArgs = cmd === 'run' ? rawArgs.slice(1) : rawArgs;
  const opts = parseQueryFlags(flagArgs);
  const selected = filterUnits(allUnits, opts);

  if (selected.length === 0) {
    if (opts.impact) {
      console.log('✓ VERIFY-IMPACT-OK (0 affected units)');
      return;
    }
    throw new Error(
      `Query matched 0 verification units (out of ${allUnits.length} discovered). Flags: ${flagArgs.join(' ')}`,
    );
  }

  const cache = loadCache(opts.cacheDir);
  const digests = new Map<string, string>();
  const cachedUnits: VerificationUnit[] = [];
  const pendingUnits: VerificationUnit[] = [];

  for (const u of selected) {
    const digest = opts.cacheDir || opts.planOnly || opts.reportPath ? computeUnitDigest(u, opts.checkAxioms) : '';
    digests.set(u.id, digest);
    const hit = opts.cacheDir ? cache.entries[u.id] : undefined;
    if (hit && hit.digest === digest) {
      cachedUnits.push(u);
    } else {
      pendingUnits.push(u);
    }
  }

  const pendingNonLean = pendingUnits.filter((u) => u.kind !== 'lean');
  const pendingLean = pendingUnits.filter((u) => u.kind === 'lean');
  const waves = partitionParallelWaves(pendingNonLean, opts.jobs);
  if (pendingLean.length > 0) waves.push(pendingLean);

  if (opts.planOnly) {
    console.log(
      `=== Verification Execution Plan (selected=${selected.length}/${allUnits.length}, cached=${cachedUnits.length}, pending=${pendingUnits.length}, waves=${waves.length}, jobs=${opts.jobs}) ===`,
    );
    for (const u of cachedUnits) {
      console.log(`  [CACHE-HIT] ${u.id} (${digests.get(u.id)?.slice(0, 12)})`);
    }
    waves.forEach((w, idx) => {
      console.log(`  [WAVE ${idx + 1}] (${w.length} units): ${w.map((u) => u.id).join(', ')}`);
    });
    console.log(`✓ VERIFY-PLAN-OK (${Math.round(performance.now() - tStart)}ms)`);
    return;
  }

  const outcomes: UnitOutcome[] = cachedUnits.map((u) => ({
    id: u.id,
    kind: u.kind,
    status: 'cached',
    digest: digests.get(u.id) ?? '',
    durationMs: 0,
    detail: cache.entries[u.id]?.detail ?? 'cached pass',
  }));

  if (cachedUnits.length > 0) {
    console.log(`▶ [cache] Reused ${cachedUnits.length}/${selected.length} unchanged verification units`);
  }

  const failures: UnitOutcome[] = [];
  for (const wave of waves) {
    if (wave.length > 0 && wave.every((u) => u.kind === 'lean')) {
      const leanResults = await runLeanBatch(wave, digests, opts.checkAxioms);
      outcomes.push(...leanResults);
      for (const r of leanResults) {
        if (opts.cacheDir && r.status === 'pass') {
          cache.entries[r.id] = {digest: r.digest, passedAt: new Date().toISOString(), detail: r.detail};
        }
      }
      continue;
    }

    const maxConcurrency = opts.jobs;
    const boundedWave = wave.slice(0, maxConcurrency);
    const inherit = boundedWave.length === 1;
    const waveResults = await Promise.all(
      boundedWave.map((u) => runSingleUnit(u, digests.get(u.id) ?? '', opts, inherit)),
    );
    for (const r of waveResults) {
      outcomes.push(r);
      if (r.status === 'fail') {
        failures.push(r);
        if (!inherit) console.error(`\n✗ FAILED ${r.id}:\n${r.detail}`);
      } else if (opts.cacheDir) {
        cache.entries[r.id] = {digest: r.digest, passedAt: new Date().toISOString(), detail: r.detail};
      }
    }
    if (failures.length > 0) break;
  }

  if (opts.cacheDir) {
    const activeUnitIds = new Set(allUnits.map((u) => u.id));
    saveCache(opts.cacheDir, cache, activeUnitIds);
  }

  if (opts.reportPath) {
    const absReport = resolve(REPO_ROOT, opts.reportPath);
    writeJsonFileAtomic(
      absReport,
      {
        schema: 'deterministic-engineering.verify-framework-report.v1',
        totalDiscovered: allUnits.length,
        selectedCount: selected.length,
        executedCount: outcomes.filter((o) => o.status === 'pass').length,
        cachedCount: outcomes.filter((o) => o.status === 'cached').length,
        failedCount: failures.length,
        durationMs: Math.round(performance.now() - tStart),
        outcomes,
      },
      '--report file',
    );
  }

  if (failures.length > 0) {
    throw new Error(`${failures.length} verification unit(s) failed: ${failures.map((f) => f.id).join(', ')}`);
  }

  const totalMs = Math.round(performance.now() - tStart);
  const execCount = outcomes.filter((o) => o.status === 'pass').length;
  console.log(
    `\n✓ VERIFY-FRAMEWORK-OK (selected=${selected.length}, executed=${execCount}, cached=${cachedUnits.length}, ${totalMs}ms)`,
  );
}

if (import.meta.main) {
  main().catch((err) => {
    console.error(`\n✗ VERIFY-FRAMEWORK-FAILED: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
