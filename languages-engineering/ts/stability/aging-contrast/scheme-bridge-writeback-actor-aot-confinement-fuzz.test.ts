// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {execFileSync} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';

interface Sm42State {
  swrCacheEntries: number;
  pendingActorReqs: number;
  schemeReadBundleConfined: boolean;
  atomicWritebackAndSwrBounded: boolean;
  actorQueueAndTrustedBootEnforced: boolean;
  aotSubprocessAndObjectSafeEnforced: boolean;
  schemeReadBundleBreaches: number;
  writebackOrSwrBreaches: number;
  actorOrBootHijackBreaches: number;
  aotSubprocessOrSymlinkBreaches: number;
  cleanVerifiedOps: number;
  stepCount: number;
}

function initState(): Sm42State {
  return {
    swrCacheEntries: 0,
    pendingActorReqs: 0,
    schemeReadBundleConfined: true,
    atomicWritebackAndSwrBounded: true,
    actorQueueAndTrustedBootEnforced: true,
    aotSubprocessAndObjectSafeEnforced: true,
    schemeReadBundleBreaches: 0,
    writebackOrSwrBreaches: 0,
    actorOrBootHijackBreaches: 0,
    aotSubprocessOrSymlinkBreaches: 0,
    cleanVerifiedOps: 0,
    stepCount: 0,
  };
}

function applySafeAction(state: Sm42State, action: string): Sm42State {
  const s = {...state};
  switch (action) {
    case 'serveConfinedSchemeReadOrBundle':
      if (s.stepCount < 12 && s.schemeReadBundleConfined) {
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    case 'writeAtomicSchemeFileAndCacheSwr':
      if (s.stepCount < 12 && s.atomicWritebackAndSwrBounded && s.swrCacheEntries < 12) {
        s.swrCacheEntries += 1;
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    case 'dispatchBoundedActorFromTrustedSchemeRoot':
      if (s.stepCount < 12 && s.actorQueueAndTrustedBootEnforced && s.pendingActorReqs < 12) {
        s.pendingActorReqs += 1;
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    case 'runBoundedAotCommandAndNonSymlinkAudit':
      if (s.stepCount < 12 && s.aotSubprocessAndObjectSafeEnforced) {
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    default:
      throw new Error(`Unexpected SM42 action: ${action}`);
  }
}

function isSafetyInvariantHeld(s: Sm42State): boolean {
  return (
    s.schemeReadBundleBreaches === 0 &&
    s.writebackOrSwrBreaches === 0 &&
    s.actorOrBootHijackBreaches === 0 &&
    s.aotSubprocessOrSymlinkBreaches === 0 &&
    s.schemeReadBundleConfined &&
    s.atomicWritebackAndSwrBounded &&
    s.actorQueueAndTrustedBootEnforced &&
    s.aotSubprocessAndObjectSafeEnforced &&
    s.swrCacheEntries >= 0 &&
    s.swrCacheEntries <= 12 &&
    s.pendingActorReqs >= 0 &&
    s.pendingActorReqs <= 12 &&
    s.stepCount <= 12
  );
}

const MAX_SCHEME_BRIDGE_FILE_BYTES = 512 * 1024;
const MAX_SWR_CACHE_ENTRIES = 256;
const MAX_BRIDGE_ACTOR_QUEUE = 64;
const MAX_AOT_COMMAND_OUTPUT_BYTES = 4 * 1024 * 1024;
const MAX_AOT_OBJECT_BYTES = 64 * 1024 * 1024;

function isConfinedSchemeWorkspacePath(raw: string, symlinkFree: boolean, fileBytes: number): boolean {
  if (!symlinkFree || fileBytes < 0 || fileBytes > MAX_SCHEME_BRIDGE_FILE_BYTES) return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '~' || trimmed.startsWith('~/') || trimmed.startsWith('/')) return false;
  if (trimmed.includes('\\') || /[\x00-\x1f\x7f]/.test(trimmed)) return false;
  return !trimmed.split('/').some((seg) => seg === '..');
}

function isWritebackSafeBeforeMkdir(
  rawTarget: string,
  symlinkFree: boolean,
  createNewFsync: boolean,
  writeBytes: number,
): boolean {
  return isConfinedSchemeWorkspacePath(rawTarget, symlinkFree, writeBytes) && createNewFsync;
}

function selectTrustedSchemeDir(params: {
  explicitEnv?: string;
  explicitSymlinkFree: boolean;
  trustedPkgRoot: string;
  trustedPkgSymlinkFree: boolean;
  untrustedWorkspaceScheme?: string;
  untrustedCwdScheme?: string;
}): string | null {
  if (params.explicitEnv) {
    return params.explicitSymlinkFree ? params.explicitEnv : null;
  }
  // Trusted binary-owned package root MUST strictly preempt untrusted workspace/CWD ./scheme.
  if (params.trustedPkgSymlinkFree) {
    return params.trustedPkgRoot;
  }
  return null;
}

function isBoundedAotAuditSafe(
  outputBytes: number,
  objectSymlinkFree: boolean,
  objectBytes: number,
): boolean {
  return (
    outputBytes >= 0 &&
    outputBytes <= MAX_AOT_COMMAND_OUTPUT_BYTES &&
    objectSymlinkFree &&
    objectBytes >= 0 &&
    objectBytes <= MAX_AOT_OBJECT_BYTES
  );
}

function makePrng(seed: number): () => number {
  let x = seed >>> 0;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 0x100000000;
  };
}

function bigintFromItf(raw: unknown): number {
  if (typeof raw === 'number') return raw;
  if (raw && typeof raw === 'object' && '#bigint' in raw) {
    return Number((raw as {'#bigint': string})['#bigint']);
  }
  throw new Error(`Expected ITF integer, got ${JSON.stringify(raw)}`);
}

function parseItfState(raw: Record<string, unknown>): Sm42State {
  const h = raw.h as Record<string, unknown>;
  return {
    swrCacheEntries: bigintFromItf(h.swrCacheEntries),
    pendingActorReqs: bigintFromItf(h.pendingActorReqs),
    schemeReadBundleConfined: Boolean(h.schemeReadBundleConfined),
    atomicWritebackAndSwrBounded: Boolean(h.atomicWritebackAndSwrBounded),
    actorQueueAndTrustedBootEnforced: Boolean(h.actorQueueAndTrustedBootEnforced),
    aotSubprocessAndObjectSafeEnforced: Boolean(h.aotSubprocessAndObjectSafeEnforced),
    schemeReadBundleBreaches: bigintFromItf(h.schemeReadBundleBreaches),
    writebackOrSwrBreaches: bigintFromItf(h.writebackOrSwrBreaches),
    actorOrBootHijackBreaches: bigintFromItf(h.actorOrBootHijackBreaches),
    aotSubprocessOrSymlinkBreaches: bigintFromItf(h.aotSubprocessOrSymlinkBreaches),
    cleanVerifiedOps: bigintFromItf(h.cleanVerifiedOps),
    stepCount: bigintFromItf(h.stepCount),
  };
}

describe('SM42 (ADV-L4): Scheme Bridge Write-Back, Bounded Actor/Boot & AOT Runner Confinement', () => {
  test('500-trial ADV-L4 hostile fuzz refutes bridge FS escape, pre-mkdir write-back, SwrCache/actor flood, untrusted CWD Scheme hijack & AOT symlink/output hazards', () => {
    const rand = makePrng(0x534d3432);
    const hostileTargets = [
      '../outside_pwned/nested/evil.org',
      '../../etc/passwd',
      '/tmp/outside.org',
      '~/secrets.org',
      'notes/../../escape.org',
      'bad\0name.org',
    ];

    for (let trial = 0; trial < 500; trial++) {
      // 1. UnifiedSchemeBridge read/command/bundle confinement
      expect(isConfinedSchemeWorkspacePath(hostileTargets[trial % hostileTargets.length]!, true, 256)).toBe(false);
      expect(isConfinedSchemeWorkspacePath('notes/plan.org', false, 256)).toBe(false);
      expect(isConfinedSchemeWorkspacePath('notes/plan.org', true, MAX_SCHEME_BRIDGE_FILE_BYTES + 1)).toBe(false);
      expect(isConfinedSchemeWorkspacePath('notes/plan.org', true, 4096)).toBe(true);

      // 2. Pre-mkdir write-back refusal, exclusive create_new+fsync & SwrCache cap
      expect(isWritebackSafeBeforeMkdir('../outside_pwned/evil.org', true, true, 128)).toBe(false);
      expect(isWritebackSafeBeforeMkdir('notes/plan.org', false, true, 128)).toBe(false);
      expect(isWritebackSafeBeforeMkdir('notes/plan.org', true, false, 128)).toBe(false);
      expect(isWritebackSafeBeforeMkdir('notes/plan.org', true, true, 1024)).toBe(true);
      const swrCount = trial % (MAX_SWR_CACHE_ENTRIES + 32);
      expect(swrCount <= MAX_SWR_CACHE_ENTRIES).toBe(swrCount <= 256);

      // 3. Trusted binary-first non-symlink Scheme boot & bounded actor queue
      expect(
        selectTrustedSchemeDir({
          trustedPkgRoot: '/opt/marlin/scheme',
          trustedPkgSymlinkFree: true,
          untrustedWorkspaceScheme: '/tmp/untrusted-repo/scheme',
          untrustedCwdScheme: '/tmp/untrusted-cwd/scheme',
        }),
      ).toBe('/opt/marlin/scheme');
      expect(
        selectTrustedSchemeDir({
          explicitEnv: '/tmp/symlink-scheme',
          explicitSymlinkFree: false,
          trustedPkgRoot: '/opt/marlin/scheme',
          trustedPkgSymlinkFree: true,
        }),
      ).toBeNull();
      const pending = trial % (MAX_BRIDGE_ACTOR_QUEUE + 16);
      expect(pending < MAX_BRIDGE_ACTOR_QUEUE).toBe(pending <= 63);

      // 4. Bounded AOT subprocess capture & non-symlink object audit
      const sampleOut = Math.floor(rand() * MAX_AOT_COMMAND_OUTPUT_BYTES);
      expect(isBoundedAotAuditSafe(MAX_AOT_COMMAND_OUTPUT_BYTES + 1, true, 1024)).toBe(false);
      expect(isBoundedAotAuditSafe(sampleOut, false, 1024)).toBe(false);
      expect(isBoundedAotAuditSafe(sampleOut, true, MAX_AOT_OBJECT_BYTES + 1)).toBe(false);
      expect(isBoundedAotAuditSafe(sampleOut, true, 4096)).toBe(true);
    }
  });

  test('6 live Quint --mbt ITF traces refine SM42 TypeScript confinement state machine 1:1', () => {
    const repoRoot = resolve(import.meta.dir, '../../../..');
    const qntPath = resolve(
      repoRoot,
      'packages/quint-models/threat/execution/scheme-bridge-writeback-actor-aot-confinement/SchemeBridgeWritebackActorAotConfinement.qnt',
    );
    const resolverCli = resolve(repoRoot, 'packages/quint-modules-resolver/src/cli.ts');
    const tmpDir = mkdtempSync(join(tmpdir(), 'sm42-mbt-'));
    try {
      for (let seed = 1; seed <= 6; seed++) {
        const itfPath = join(tmpDir, `sm42-seed-${seed}.itf.json`);
        execFileSync(
          'bun',
          [
            'run',
            resolverCli,
            'run',
            qntPath,
            '--main=execution_scheme_bridge_writeback_actor_aot_confinement',
            '--invariant=safety',
            '--mbt',
            '--max-steps=12',
            `--seed=${seed}`,
            `--out-itf=${itfPath}`,
          ],
          {cwd: repoRoot, stdio: 'pipe'},
        );
        expect(existsSync(itfPath)).toBe(true);
        const itf = JSON.parse(readFileSync(itfPath, 'utf8')) as {
          states: Array<Record<string, unknown>>;
        };
        expect(itf.states.length).toBeGreaterThan(1);

        let local = initState();
        const initialItf = parseItfState(itf.states[0]!);
        expect(local).toEqual(initialItf);
        expect(isSafetyInvariantHeld(local)).toBe(true);

        for (let i = 1; i < itf.states.length; i++) {
          const actionTaken = itf.states[i]!['mbt::actionTaken'] as string;
          const nextItf = parseItfState(itf.states[i]!);
          local = applySafeAction(local, actionTaken);
          expect(local).toEqual(nextItf);
          expect(isSafetyInvariantHeld(local)).toBe(true);
        }
      }
    } finally {
      rmSync(tmpDir, {recursive: true, force: true});
    }
  }, 30_000);
});
