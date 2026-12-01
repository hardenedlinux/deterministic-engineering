// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {basename, dirname, isAbsolute, join, relative, resolve} from 'node:path';
import {newIdGenerator, parsePhase1fromText} from '@informalsystems/quint';
import {type ItfTrace, traceSatisfiesItfPredicate} from './itf.ts';
import {expandExtendedQntFile} from './compose.ts';

const QUINT_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const SAFE_LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SAFE_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const SAFE_CONST_BINDINGS_RE =
  /^[A-Za-z_][A-Za-z0-9_]*\s*=\s*[A-Za-z0-9_+-]+(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*[A-Za-z0-9_+-]+)*$/;
const ALLOWED_QUINT_SUBCOMMANDS = new Set(['typecheck', 'test', 'verify', 'run']);

function assertQuintIdentifier(field: string, value: unknown): string {
  if (typeof value !== 'string' || !QUINT_IDENT_RE.test(value)) {
    throw new Error(`Invalid Quint identifier for ${field}: ${JSON.stringify(value)}`);
  }
  return value;
}

function assertSafeStepLabel(field: string, value: unknown): string {
  if (typeof value !== 'string' || !SAFE_LABEL_RE.test(value) || value.includes('..')) {
    throw new Error(`Invalid plan step label for ${field}: ${JSON.stringify(value)}`);
  }
  return value;
}

function assertSafeVersion(field: string, value: unknown): string {
  if (typeof value !== 'string' || !SAFE_VERSION_RE.test(value) || value.includes('..')) {
    throw new Error(`Invalid tool version for ${field}: ${JSON.stringify(value)}`);
  }
  return value;
}

function assertSafeConstBindings(value: unknown): string {
  if (typeof value !== 'string' || !SAFE_CONST_BINDINGS_RE.test(value.trim())) {
    throw new Error(`Invalid verifyConstBindings expression: ${JSON.stringify(value)}`);
  }
  return value.trim();
}

function isContainedPath(baseDir: string, targetPath: string): boolean {
  const rel = relative(baseDir, targetPath);
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
}

function resolveContainedQntPath(planDir: string, relFile: unknown): string {
  if (
    typeof relFile !== 'string' ||
    relFile.length === 0 ||
    relFile.includes('\0') ||
    relFile.includes('\\') ||
    isAbsolute(relFile) ||
    !relFile.endsWith('.qnt')
  ) {
    throw new Error(`Invalid plan.file path: ${JSON.stringify(relFile)}`);
  }
  const canonicalBase = realpathSync(planDir);
  const candidate = resolve(canonicalBase, relFile);
  if (!isContainedPath(canonicalBase, candidate)) {
    throw new Error(`plan.file escapes plan directory: ${JSON.stringify(relFile)}`);
  }
  if (!existsSync(candidate)) {
    throw new Error(`plan.file does not exist: ${candidate}`);
  }
  if (lstatSync(candidate).isSymbolicLink()) {
    throw new Error(`plan.file must not be a symlink: ${JSON.stringify(relFile)}`);
  }
  const realCandidate = realpathSync(candidate);
  if (!isContainedPath(canonicalBase, realCandidate)) {
    throw new Error(`plan.file realpath escapes plan directory: ${JSON.stringify(relFile)}`);
  }
  return realCandidate;
}

export interface PlanStep {
  label: string;
  command: string[];
  expectedExit: number;
  kind: 'typecheck' | 'deterministic-traces' | 'bounded-safety' | 'required-countermodel';
  droppedGuard?: string;
  expectedItfPredicate?: string;
}

export interface QuintPlan {
  module: string;
  file: string;
  quintVersion: string;
  apalacheVersion: string;
  seed: number;
  positiveDepth: number;
  negativeDepth: number;
  timeout: number;
  verifyConstBindings?: string;
  steps: PlanStep[];
}

export interface PlanRunOptions {
  verify?: boolean;
  cliPath?: string;
}

export interface QntHeaderDirectives {
  modelIdentity?: string;
  quintVersion: string;
  apalacheVersion: string;
  verify?: {invariant: string; maxSteps: number; constBindings?: string};
  countermodels: Array<{
    droppedGuard: string;
    stepAction: string;
    maxSteps: number;
    expectedItfPredicate?: string;
  }>;
}

export function parseQntHeaderDirectives(source: string): QntHeaderDirectives {
  const result: QntHeaderDirectives = {
    quintVersion: '0.33.0',
    apalacheVersion: '0.62.1',
    countermodels: [],
  };
  for (const rawLine of source.split('\n')) {
    const line = rawLine.trim();
    if (!line.startsWith('//')) {
      if (line.startsWith('module ')) break;
      continue;
    }
    const modelMatch = line.match(/^\/\/\s*@quint-model\s+(\S+)/);
    if (modelMatch) {
      result.modelIdentity = modelMatch[1];
      continue;
    }
    const verMatch = line.match(/^\/\/\s*@quint-version\s+(\S+)/);
    if (verMatch) {
      result.quintVersion = assertSafeVersion('@quint-version', verMatch[1]!);
      continue;
    }
    const apaMatch = line.match(/^\/\/\s*@apalache-version\s+(\S+)/);
    if (apaMatch) {
      result.apalacheVersion = assertSafeVersion('@apalache-version', apaMatch[1]!);
      continue;
    }
    const verifyMatch = line.match(
      /^\/\/\s*@verify\s+(\S+)(?:\s+max-steps=(\d+))?(?:\s+const="([^"]+)")?/,
    );
    if (verifyMatch) {
      result.verify = {
        invariant: assertQuintIdentifier('@verify invariant', verifyMatch[1]!),
        maxSteps: verifyMatch[2] ? Number(verifyMatch[2]) : 12,
        constBindings: verifyMatch[3] !== undefined ? assertSafeConstBindings(verifyMatch[3]) : undefined,
      };
      continue;
    }
    const cmMatch = line.match(
      /^\/\/\s*@countermodel\s+(\S+)\s+step=(\S+)(?:\s+max-steps=(\d+))?(?:\s+itf="([^"]*)")?/,
    );
    if (cmMatch) {
      result.countermodels.push({
        droppedGuard: assertSafeStepLabel('@countermodel droppedGuard', cmMatch[1]!),
        stepAction: assertQuintIdentifier('@countermodel step', cmMatch[2]!),
        maxSteps: cmMatch[3] ? Number(cmMatch[3]) : 6,
        expectedItfPredicate: cmMatch[4],
      });
    }
  }
  return result;
}

export function parsePlanFromQnt(qntPath: string): QuintPlan {
  const fullPath = resolve(process.cwd(), qntPath);
  const expanded = expandExtendedQntFile(fullPath);
  const source = expanded.expandedText;
  const fileName = basename(fullPath);
  const directives = parseQntHeaderDirectives(source);

  const parsed = parsePhase1fromText(newIdGenerator(), source, fullPath);
  if (parsed.errors.length > 0 || parsed.modules.length === 0) {
    throw new Error(`Failed to parse Quint module '${fullPath}' while building plan`);
  }
  const mod = parsed.modules[0]!;
  const hasRuns = mod.declarations.some(d => d.kind === 'def' && d.qualifier === 'run');
  const steps: PlanStep[] = [
    {label: 'typecheck', command: ['typecheck', fileName], expectedExit: 0, kind: 'typecheck'},
  ];
  if (hasRuns) {
    steps.push({
      label: 'traces',
      command: ['test', fileName, `--main=${mod.name}`, '--max-samples=1', '--seed=7', '--backend=typescript'],
      expectedExit: 0,
      kind: 'deterministic-traces',
    });
  }
  if (directives.verify) {
    steps.push({
      label: directives.verify.invariant,
      command: [
        'verify',
        fileName,
        `--main=${mod.name}`,
        `--invariant=${directives.verify.invariant}`,
        `--max-steps=${directives.verify.maxSteps}`,
      ],
      expectedExit: 0,
      kind: 'bounded-safety',
    });
  }
  for (const cm of directives.countermodels) {
    steps.push({
      label: `countermodel-${cm.droppedGuard}`,
      command: [
        'verify',
        fileName,
        `--main=${mod.name}`,
        `--step=${cm.stepAction}`,
        '--invariant=safety',
        `--max-steps=${cm.maxSteps}`,
      ],
      expectedExit: 1,
      kind: 'required-countermodel',
      droppedGuard: cm.droppedGuard,
      expectedItfPredicate: cm.expectedItfPredicate,
    });
  }
  return {
    module: mod.name,
    file: fileName,
    quintVersion: directives.quintVersion,
    apalacheVersion: directives.apalacheVersion,
    seed: 7,
    positiveDepth: directives.verify?.maxSteps ?? 12,
    negativeDepth: directives.countermodels[0]?.maxSteps ?? 6,
    timeout: 120,
    verifyConstBindings: directives.verify?.constBindings,
    steps,
  };
}

function hasUnboundConst(qntPath: string): boolean {
  const source = expandExtendedQntFile(qntPath).expandedText;
  return /^\s*const\s+[A-Za-z0-9_]+\s*:/m.test(source);
}

export function executePlan(planOrQntPath: string, options: PlanRunOptions = {}): {passed: number; skipped: number} {
  const fullPath = resolve(process.cwd(), planOrQntPath);
  const planDir = dirname(fullPath);
  const plan = fullPath.endsWith('.qnt')
    ? parsePlanFromQnt(fullPath)
    : (JSON.parse(readFileSync(fullPath, 'utf8')) as QuintPlan);
  const moduleName = assertQuintIdentifier('plan.module', plan.module);
  const apalacheVersion = assertSafeVersion('plan.apalacheVersion', plan.apalacheVersion);
  const safeConstBindings =
    plan.verifyConstBindings !== undefined ? assertSafeConstBindings(plan.verifyConstBindings) : undefined;
  if (typeof plan.timeout !== 'number' || !Number.isFinite(plan.timeout) || plan.timeout <= 0) {
    throw new Error(`Invalid plan.timeout: ${JSON.stringify(plan.timeout)}`);
  }
  if (!Array.isArray(plan.steps)) {
    throw new Error('Invalid plan.steps: expected an array');
  }
  const qntPath = fullPath.endsWith('.qnt')
    ? resolveContainedQntPath(planDir, basename(fullPath))
    : resolveContainedQntPath(planDir, plan.file);
  const parameterized = hasUnboundConst(qntPath);
  const cliPath = options.cliPath ?? resolve(dirname(new URL(import.meta.url).pathname), 'cli.ts');

  let passed = 0;
  let skipped = 0;
  const workDir = realpathSync(mkdtempSync(join(tmpdir(), 'qmr-plan-')));
  let instPath: string | undefined;
  const instModule = '__verify_inst';
  if (parameterized && safeConstBindings) {
    const relImport = relative(workDir, realpathSync(qntPath)).replace(/\.qnt$/, '').replaceAll('\\', '/');
    const importSpec = relImport.startsWith('.') ? relImport : `./${relImport}`;
    instPath = join(workDir, `${instModule}.qnt`);
    writeFileSync(
      instPath,
      `module ${instModule} {\n  import ${moduleName}(${safeConstBindings}).* from "${importSpec}"\n}\n`,
      'utf8',
    );
  }
  try {
    for (const step of plan.steps) {
      const safeLabel = assertSafeStepLabel('step.label', step.label);
      if (!Array.isArray(step.command) || step.command.length < 2) {
        throw new Error(`Invalid step.command for '${safeLabel}': expected [subcommand, target, ...]`);
      }
      if (!ALLOWED_QUINT_SUBCOMMANDS.has(step.command[0]!)) {
        throw new Error(`Disallowed Quint subcommand in step '${safeLabel}': ${JSON.stringify(step.command[0])}`);
      }
      for (const tok of step.command) {
        if (typeof tok !== 'string' || tok.includes('\0')) {
          throw new Error(`Invalid command token in step '${safeLabel}'`);
        }
      }

      const isVerify = step.kind === 'bounded-safety' || step.kind === 'required-countermodel';
      if (isVerify && !options.verify) {
        skipped++;
        continue;
      }
      if (parameterized && step.kind !== 'typecheck' && !instPath) {
        skipped++;
        continue;
      }

      const targetFile = parameterized && step.kind !== 'typecheck' && instPath ? instPath : qntPath;
      const cmdArgs = step.command.map((token, idx) => {
        if (idx === 1) return targetFile;
        if (targetFile === instPath && token.startsWith('--main=')) return `--main=${instModule}`;
        return token;
      });
      let itfOut: string | undefined;
      if (isVerify) {
        cmdArgs.push('--backend=apalache', `--apalache-version=${apalacheVersion}`);
      }
      if (step.kind === 'required-countermodel') {
        const candidateItf = resolve(workDir, `${safeLabel}.itf.json`);
        if (!isContainedPath(workDir, candidateItf)) {
          throw new Error(`Countermodel ITF output path escapes workDir: ${safeLabel}`);
        }
        itfOut = candidateItf;
        cmdArgs.push(`--out-itf=${itfOut}`);
      }

      const proc = Bun.spawnSync(['bun', cliPath, ...cmdArgs], {
        cwd: workDir,
        stdout: 'pipe',
        stderr: 'pipe',
        timeout: plan.timeout * 1000,
      });

      if (proc.exitCode !== step.expectedExit) {
        const out = proc.stdout.toString() + proc.stderr.toString();
        throw new Error(
          `Plan step '${step.label}' (${plan.module}) exited ${proc.exitCode}, expected ${step.expectedExit}:\n${out}`,
        );
      }
      if (itfOut) {
        if (!existsSync(itfOut)) {
          throw new Error(`Countermodel step '${step.label}' did not emit ITF file: ${itfOut}`);
        }
        const itf = JSON.parse(readFileSync(itfOut, 'utf8')) as ItfTrace;
        if (!Array.isArray(itf.vars) || itf.vars.length === 0 || !Array.isArray(itf.states) || itf.states.length === 0) {
          throw new Error(`Countermodel step '${step.label}' emitted empty ITF trace`);
        }
        if (step.expectedItfPredicate && !traceSatisfiesItfPredicate(itf, step.expectedItfPredicate)) {
          throw new Error(
            `Countermodel step '${step.label}' ITF trace did not satisfy expected predicate: ${step.expectedItfPredicate}`,
          );
        }
      }
      passed++;
    }
  } finally {
    rmSync(workDir, {recursive: true, force: true});
  }
  return {passed, skipped};
}
