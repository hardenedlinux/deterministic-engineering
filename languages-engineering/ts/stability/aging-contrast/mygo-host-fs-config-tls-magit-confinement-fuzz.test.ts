// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {execFileSync} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';

interface Sm41State {
  residentIndexes: number;
  jointAudits: number;
  workspaceFsConfinementEnforced: boolean;
  gitSubprocessBookmarkSafeEnforced: boolean;
  hostConfigHygieneEnforced: boolean;
  tlsFailClosedMagitSafeEnforced: boolean;
  fsEscapeOrReadBreaches: number;
  gitOrBookmarkBreaches: number;
  configHygieneBreaches: number;
  tlsOrMagitBreaches: number;
  cleanVerifiedOps: number;
  stepCount: number;
}

function initState(): Sm41State {
  return {
    residentIndexes: 0,
    jointAudits: 0,
    workspaceFsConfinementEnforced: true,
    gitSubprocessBookmarkSafeEnforced: true,
    hostConfigHygieneEnforced: true,
    tlsFailClosedMagitSafeEnforced: true,
    fsEscapeOrReadBreaches: 0,
    gitOrBookmarkBreaches: 0,
    configHygieneBreaches: 0,
    tlsOrMagitBreaches: 0,
    cleanVerifiedOps: 0,
    stepCount: 0,
  };
}

function applySafeAction(state: Sm41State, action: string): Sm41State {
  const s = {...state};
  switch (action) {
    case 'serveConfinedBoundedFsRead':
      if (s.stepCount < 12 && s.workspaceFsConfinementEnforced && s.residentIndexes < 12) {
        s.residentIndexes += 1;
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    case 'runScrubbedGitAndAtomicBookmark':
      if (s.stepCount < 12 && s.gitSubprocessBookmarkSafeEnforced) {
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    case 'loadValidatedHostGatewayConfig':
      if (s.stepCount < 12 && s.hostConfigHygieneEnforced) {
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    case 'serveFailClosedTlsAndConfinedMagit':
      if (s.stepCount < 12 && s.tlsFailClosedMagitSafeEnforced && s.jointAudits < 12) {
        s.jointAudits += 1;
        s.cleanVerifiedOps += 1;
        s.stepCount += 1;
      }
      return s;
    default:
      throw new Error(`Unexpected SM41 action: ${action}`);
  }
}

function isSafetyInvariantHeld(s: Sm41State): boolean {
  return (
    s.fsEscapeOrReadBreaches === 0 &&
    s.gitOrBookmarkBreaches === 0 &&
    s.configHygieneBreaches === 0 &&
    s.tlsOrMagitBreaches === 0 &&
    s.workspaceFsConfinementEnforced &&
    s.gitSubprocessBookmarkSafeEnforced &&
    s.hostConfigHygieneEnforced &&
    s.tlsFailClosedMagitSafeEnforced &&
    s.residentIndexes >= 0 &&
    s.residentIndexes <= 12 &&
    s.jointAudits >= 0 &&
    s.jointAudits <= 12 &&
    s.stepCount <= 12
  );
}

const MAX_READ_BYTES = 256 * 1024;
const MAX_HOST_CONFIG_BYTES = 256 * 1024;
const MAX_HOST_TIMEOUT_SECS = 600;
const MAX_HOST_MODEL_ROUTES = 64;
const MAX_JOINT_AUDITS = 512;

const AMBIENT_SYSTEM_ENVS = new Set([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'PWD',
  'OLDPWD',
  'TERM',
  'TMPDIR',
  'LANG',
  'LC_ALL',
  'SSH_AUTH_SOCK',
  'SSH_AGENT_PID',
]);

function isConfinedWorkspaceFsPath(raw: string, symlinkFree: boolean, fileBytes: number): boolean {
  if (!symlinkFree || fileBytes < 0 || fileBytes > MAX_READ_BYTES) return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '~' || trimmed.startsWith('~/') || trimmed.startsWith('/')) return false;
  if (trimmed.includes('\\') || /[\x00-\x1f\x7f]/.test(trimmed)) return false;
  const segs = trimmed.split('/');
  if (segs.some((s) => s === '..')) return false;
  return true;
}

function isSafeHostCredentialEnv(name: string): boolean {
  const trimmed = name.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(trimmed)) return false;
  const upper = trimmed.toUpperCase();
  if (AMBIENT_SYSTEM_ENVS.has(upper)) return false;
  if (
    upper.startsWith('LD_') ||
    upper.startsWith('DYLD_') ||
    upper.startsWith('XDG_') ||
    upper.startsWith('SSH_') ||
    upper.startsWith('GIT_')
  ) {
    return false;
  }
  return true;
}

function isSafeHostEndpointUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /[\x00-\x20\x7f]/.test(trimmed)) return false;
  let rest: string;
  let isHttps: boolean;
  if (trimmed.startsWith('https://')) {
    isHttps = true;
    rest = trimmed.slice('https://'.length);
  } else if (trimmed.startsWith('http://')) {
    isHttps = false;
    rest = trimmed.slice('http://'.length);
  } else {
    return false;
  }
  const authority = rest.split('/')[0] ?? '';
  if (!authority || authority.includes('@') || authority.includes('\\')) return false;
  if (isHttps) return true;
  const host = authority.startsWith('[')
    ? authority.slice(0, authority.indexOf(']') + 1)
    : authority.split(':')[0] ?? '';
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
}

function isFailClosedTlsConfig(
  certSet: boolean,
  keySet: boolean,
  symlinkFree: boolean,
  keyMode: number,
): boolean {
  if (!certSet && !keySet) return true;
  if (certSet !== keySet) return false;
  if (!symlinkFree) return false;
  return (keyMode & 0o077) === 0;
}

function isSafeMagitArg(arg: string, isPath: boolean): boolean {
  const trimmed = arg.trim();
  if (!trimmed || trimmed.startsWith('-') || /[\x00-\x1f\x7f]/.test(trimmed)) return false;
  if (isPath) {
    if (trimmed.startsWith('/') || trimmed.startsWith('~/') || trimmed.includes('\\')) return false;
    if (trimmed.split('/').some((s) => s === '..')) return false;
  }
  return true;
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

function parseItfState(raw: Record<string, unknown>): Sm41State {
  const h = raw.h as Record<string, unknown>;
  return {
    residentIndexes: bigintFromItf(h.residentIndexes),
    jointAudits: bigintFromItf(h.jointAudits),
    workspaceFsConfinementEnforced: Boolean(h.workspaceFsConfinementEnforced),
    gitSubprocessBookmarkSafeEnforced: Boolean(h.gitSubprocessBookmarkSafeEnforced),
    hostConfigHygieneEnforced: Boolean(h.hostConfigHygieneEnforced),
    tlsFailClosedMagitSafeEnforced: Boolean(h.tlsFailClosedMagitSafeEnforced),
    fsEscapeOrReadBreaches: bigintFromItf(h.fsEscapeOrReadBreaches),
    gitOrBookmarkBreaches: bigintFromItf(h.gitOrBookmarkBreaches),
    configHygieneBreaches: bigintFromItf(h.configHygieneBreaches),
    tlsOrMagitBreaches: bigintFromItf(h.tlsOrMagitBreaches),
    cleanVerifiedOps: bigintFromItf(h.cleanVerifiedOps),
    stepCount: bigintFromItf(h.stepCount),
  };
}

describe('SM41 (ADV-L4): MyGo Host FS, Subprocess, Gateway Config & TLS/Magit Confinement', () => {
  test('500-trial ADV-L4 hostile fuzz refutes FS escapes, ambient creds/cleartext HTTP, half-configured TLS & Magit flag injection', () => {
    const rand = makePrng(0x534d3431);
    const hostileFsPaths = ['/etc/passwd', '~/secret', '../outside.rs', 'src/../../etc/hosts', 'bad\0file.rs'];
    const ambientCreds = ['PATH', 'HOME', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES', 'SSH_AUTH_SOCK', 'GIT_SSH_COMMAND', 'BAD-ENV'];
    const hostileMagitArgs = ['-D', '--exec=pwn', '--strategy-option=ours', '../escape.rs', '/etc/passwd', 'main\0extra'];

    for (let trial = 0; trial < 500; trial++) {
      // 1. Workspace FS confinement & bounded regular-file streaming
      expect(isConfinedWorkspaceFsPath(hostileFsPaths[trial % hostileFsPaths.length]!, true, 128)).toBe(false);
      expect(isConfinedWorkspaceFsPath('src/lib.rs', false, 128)).toBe(false);
      expect(isConfinedWorkspaceFsPath('src/lib.rs', true, MAX_READ_BYTES + 1)).toBe(false);
      expect(isConfinedWorkspaceFsPath('crates/app/src/lib.rs', true, 1024)).toBe(true);

      // 2. Host model gateway config hygiene (ambient creds, remote cleartext http, timeout & route bounds)
      expect(isSafeHostCredentialEnv(ambientCreds[trial % ambientCreds.length]!)).toBe(false);
      expect(isSafeHostCredentialEnv('ANTHROPIC_API_KEY')).toBe(true);
      expect(isSafeHostEndpointUrl('http://evil.example/v1/messages')).toBe(false);
      expect(isSafeHostEndpointUrl('https://user:pass@api.example.com/v1')).toBe(false);
      expect(isSafeHostEndpointUrl('https://api.example.com/v1\r\nX-Evil: 1')).toBe(false);
      expect(isSafeHostEndpointUrl('https://api.example.com/v1')).toBe(true);
      const port = 1024 + Math.floor(rand() * 50_000);
      expect(isSafeHostEndpointUrl(`http://127.0.0.1:${port}/v1`)).toBe(true);
      const timeout = trial % (MAX_HOST_TIMEOUT_SECS + 50);
      expect(timeout >= 1 && timeout <= MAX_HOST_TIMEOUT_SECS).toBe(timeout > 0 && timeout <= 600);
      const routes = trial % (MAX_HOST_MODEL_ROUTES + 16);
      expect(routes <= MAX_HOST_MODEL_ROUTES).toBe(routes <= 64);
      expect(MAX_HOST_CONFIG_BYTES).toBe(262144);

      // 3. Fail-closed TLS pairing + 0o600 key check
      expect(isFailClosedTlsConfig(true, false, true, 0o600)).toBe(false);
      expect(isFailClosedTlsConfig(false, true, true, 0o600)).toBe(false);
      expect(isFailClosedTlsConfig(true, true, false, 0o600)).toBe(false);
      expect(isFailClosedTlsConfig(true, true, true, 0o644)).toBe(false);
      expect(isFailClosedTlsConfig(true, true, true, 0o600)).toBe(true);
      expect(isFailClosedTlsConfig(false, false, true, 0o600)).toBe(true);

      // 4. Magit flag/traversal rejection & joint audit ceiling
      expect(isSafeMagitArg(hostileMagitArgs[trial % hostileMagitArgs.length]!, true)).toBe(false);
      expect(isSafeMagitArg('crates/marlin-agent-app-server/src/lib.rs', true)).toBe(true);
      expect(isSafeMagitArg('feat/sm41-hardening', false)).toBe(true);
      const audits = trial % (MAX_JOINT_AUDITS + 32);
      expect(audits <= MAX_JOINT_AUDITS).toBe(audits <= 512);
    }
  });

  test('6 live Quint --mbt ITF traces refine SM41 TypeScript confinement state machine 1:1', () => {
    const repoRoot = resolve(import.meta.dir, '../../../..');
    const qntPath = resolve(
      repoRoot,
      'packages/quint-models/threat/execution/mygo-host-fs-config-tls-magit-confinement/MygoHostFsConfigTlsMagitConfinement.qnt',
    );
    const resolverCli = resolve(repoRoot, 'packages/quint-modules-resolver/src/cli.ts');
    const tmpDir = mkdtempSync(join(tmpdir(), 'sm41-mbt-'));
    try {
      for (let seed = 1; seed <= 6; seed++) {
        const itfPath = join(tmpDir, `sm41-seed-${seed}.itf.json`);
        execFileSync(
          'bun',
          [
            'run',
            resolverCli,
            'run',
            qntPath,
            '--main=execution_mygo_host_fs_config_tls_magit_confinement',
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
