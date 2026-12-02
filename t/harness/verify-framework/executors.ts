// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, mkdirSync, readFileSync} from 'node:fs';
import {basename, join, relative} from 'node:path';
import {
  BUILD_DIR,
  REPO_ROOT,
  findFiles,
  listDirSorted,
  type QueryOptions,
  type UnitOutcome,
  type VerificationUnit,
} from './types-and-sexpr.ts';

export function posixShellQuote(arg: string): string {
  if (arg.includes('\0')) {
    throw new Error('Refusing NUL byte in shell argument');
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export function whichTool(candidates: string[]): string | null {
  for (const name of candidates) {
    const found = Bun.which(name);
    if (found) return found;
  }
  return null;
}

export function resolveRustTool(tool: 'rustc' | 'cargo'): string {
  const envOverride = tool === 'cargo' ? process.env.RESOURCE_CARGO : process.env.RESOURCE_RUSTC;
  if (envOverride && existsSync(envOverride)) return envOverride;
  const rustup = join(process.env.HOME ?? '', '.cargo/bin/rustup');
  if (existsSync(rustup)) {
    const proc = Bun.spawnSync([rustup, 'which', tool], {stdout: 'pipe', stderr: 'pipe'});
    if (proc.exitCode === 0) {
      const p = new TextDecoder().decode(proc.stdout).trim();
      if (p) return p;
    }
  }
  const homeBin = join(process.env.HOME ?? '', '.cargo/bin', tool);
  if (existsSync(homeBin)) return homeBin;
  const found = whichTool([tool]);
  if (!found) throw new Error(`${tool} not found on PATH or via rustup`);
  return found;
}

function workspaceAugmentedPath(basePath: string | undefined): string {
  const candidates = [
    join(REPO_ROOT, 'packages/quint-modules-resolver/node_modules/.bin'),
    join(REPO_ROOT, 'node_modules/.bin'),
  ].filter((p) => existsSync(p));
  const current = basePath ?? '';
  const parts = current ? current.split(':') : [];
  const missing = candidates.filter((p) => !parts.includes(p));
  return [...missing, ...parts].filter(Boolean).join(':');
}

export async function execAsync(
  cmd: string[],
  opts: {cwd?: string; env?: Record<string, string | undefined>; inherit?: boolean} = {},
): Promise<{exitCode: number; output: string}> {
  const mergedEnv: Record<string, string | undefined> = {...process.env, ...opts.env};
  mergedEnv.PATH = workspaceAugmentedPath(mergedEnv.PATH);
  const proc = Bun.spawn(cmd, {
    cwd: opts.cwd ?? REPO_ROOT,
    env: mergedEnv,
    stdout: opts.inherit ? 'inherit' : 'pipe',
    stderr: opts.inherit ? 'inherit' : 'pipe',
  });
  let output = '';
  if (!opts.inherit) {
    const [out, err] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
    ]);
    output = out + (err ? `\n${err}` : '');
  }
  const exitCode = await proc.exited;
  return {exitCode, output};
}

export function stripLeanComments(src: string): string {
  let out = '';
  let i = 0;
  let blockDepth = 0;
  let inString = false;
  while (i < src.length) {
    const ch = src[i]!;
    const next = src[i + 1];
    if (blockDepth > 0) {
      if (ch === '/' && next === '-') {
        blockDepth++;
        i += 2;
      } else if (ch === '-' && next === '/') {
        blockDepth--;
        i += 2;
      } else {
        if (ch === '\n') out += '\n';
        i++;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && next === '-') {
      blockDepth = 1;
      i += 2;
      continue;
    }
    if (ch === '-' && next === '-') {
      while (i < src.length && src[i] !== '\n') i++;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

export function extractLeanTheoremsFromSource(rawSrc: string): {fullName: string}[] {
  const src = stripLeanComments(rawSrc);
  const results: {fullName: string}[] = [];
  const nsStack: string[] = [];
  for (const line of src.split('\n')) {
    const nsOpen = /^\s*namespace\s+([A-Za-z0-9_.]+)/.exec(line);
    if (nsOpen) {
      nsStack.push(nsOpen[1]!);
      continue;
    }
    const nsClose = /^\s*end\s+([A-Za-z0-9_.]+)/.exec(line);
    if (nsClose && nsStack.length > 0 && nsStack[nsStack.length - 1] === nsClose[1]) {
      nsStack.pop();
      continue;
    }
    const thm =
      /^\s*(?:@\[[^\]]*\]\s*)*(?:(private|protected)\s+)?(?:noncomputable\s+)?(?:theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_']*)\b/.exec(
        line,
      );
    if (thm && thm[1] !== 'private') {
      const prefix = nsStack.join('.');
      results.push({fullName: prefix ? `${prefix}.${thm[2]!}` : thm[2]!});
    }
  }
  return results;
}

export function extractLeanTheorems(filePath: string): {fullName: string}[] {
  return extractLeanTheoremsFromSource(readFileSync(filePath, 'utf8'));
}

const ALLOWED_LEAN_AXIOMS = new Set(['propext', 'Classical.choice', 'Quot.sound']);

export function checkLeanAxiomOutput(
  modName: string,
  stdout: string,
  expectedTheoremCount: number,
  expectedTheorems?: string[],
): void {
  if (!Number.isInteger(expectedTheoremCount) || expectedTheoremCount < 1) {
    throw new Error(
      `CRITICAL: checkLeanAxiomOutput requires expectedTheoremCount >= 1 for ${modName}, got ${String(expectedTheoremCount)}`,
    );
  }
  if (stdout.includes('sorryAx')) {
    throw new Error(`CRITICAL: sorryAx detected in ${modName}:\n${stdout}`);
  }
  const reported = new Set<string>();
  const noAxRe = /^'([^']+)'\s+does not depend on any axioms$/;
  const someAxRe = /^'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]$/;

  // Lean 4's pretty-printer wraps long `#print axioms` lines onto indented continuation lines.
  const unfolded = stdout.replace(/\r?\n[ \t]+/g, ' ');
  for (const rawLine of unfolded.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const mNo = noAxRe.exec(line);
    if (mNo) {
      const name = mNo[1]!;
      if (reported.has(name)) {
        throw new Error(`CRITICAL: duplicate Lean axiom report for '${name}' in ${modName}:\n${stdout}`);
      }
      reported.add(name);
      continue;
    }
    const mSome = someAxRe.exec(line);
    if (mSome) {
      const name = mSome[1]!;
      if (reported.has(name)) {
        throw new Error(`CRITICAL: duplicate Lean axiom report for '${name}' in ${modName}:\n${stdout}`);
      }
      const axioms = mSome[2]!
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (axioms.length === 0) {
        throw new Error(`CRITICAL: empty Lean axiom list for '${name}' in ${modName}:\n${stdout}`);
      }
      for (const ax of axioms) {
        if (!ALLOWED_LEAN_AXIOMS.has(ax)) {
          throw new Error(`CRITICAL: disallowed axiom '${ax}' in ${modName}:\n${stdout}`);
        }
      }
      reported.add(name);
      continue;
    }
    if (line.includes('depends on axioms:') || line.includes('does not depend on any axioms')) {
      throw new Error(`CRITICAL: malformed Lean axiom line in ${modName}: ${line}`);
    }
  }

  if (reported.size < expectedTheoremCount) {
    throw new Error(
      `CRITICAL: Lean axiom output truncated in ${modName}: expected >= ${expectedTheoremCount} reports, got ${reported.size}:\n${stdout}`,
    );
  }
  if (expectedTheorems) {
    for (const thm of expectedTheorems) {
      if (!reported.has(thm)) {
        throw new Error(
          `CRITICAL: Lean axiom output missing expected theorem '${thm}' in ${modName}:\n${stdout}`,
        );
      }
    }
  }
}

export async function runLeanBatch(
  leanUnits: VerificationUnit[],
  digests: Map<string, string>,
  checkAxioms: boolean,
): Promise<UnitOutcome[]> {
  const leanDir = join(REPO_ROOT, 'packages/lean-models');
  const modNames = leanUnits.map((u) => String(u.meta.modName));
  const t0 = performance.now();
  console.log(`\n▶ [lean] Building ${modNames.length} auto-discovered Lean 4 modules`);
  const build = await execAsync(['lake', 'build', ...modNames], {cwd: leanDir, inherit: true});
  if (build.exitCode !== 0) {
    throw new Error(`lake build failed (${build.exitCode})`);
  }

  let totalTheorems = 0;
  let auditedMods = 0;
  if (checkAxioms) {
    for (const u of leanUnits) {
      const mod = String(u.meta.modName);
      if (!/^[A-Za-z_][A-Za-z0-9_.]*$/.test(mod)) {
        throw new Error(`Refusing unsafe Lean module identifier: ${mod}`);
      }
      const fullPath = join(REPO_ROOT, String(u.meta.file));
      const theorems = extractLeanTheorems(fullPath);
      if (theorems.length === 0) continue;
      totalTheorems += theorems.length;
      auditedMods++;
      const stdinLines = [`import ${mod}`, ...theorems.map((t) => `#print axioms ${t.fullName}`)].join('\n');
      const proc = Bun.spawnSync(['lake', 'env', 'lean', '--stdin'], {
        cwd: leanDir,
        stdin: new TextEncoder().encode(stdinLines + '\n'),
        stdout: 'pipe',
        stderr: 'pipe',
      });
      const out = new TextDecoder().decode(proc.stdout);
      const err = new TextDecoder().decode(proc.stderr);
      if (proc.exitCode !== 0) {
        throw new Error(`Lean axiom audit failed on ${mod}:\n${err}\n${out}`);
      }
      checkLeanAxiomOutput(
        mod,
        out,
        theorems.length,
        theorems.map((t) => t.fullName),
      );
    }
    console.log(
      `  ✓ [lean-axioms] Audited ${totalTheorems} theorems across ${auditedMods} Lean modules (0 sorryAx, standard kernel axioms only)`,
    );
  }
  const dt = Math.round(performance.now() - t0);
  return leanUnits.map((u) => ({
    id: u.id,
    kind: 'lean',
    status: 'pass',
    digest: digests.get(u.id) ?? '',
    durationMs: Math.round(dt / Math.max(1, leanUnits.length)),
    detail: `lake build + axioms OK`,
  }));
}

export async function runSingleUnit(
  unit: VerificationUnit,
  digest: string,
  opts: QueryOptions,
  inheritOutput: boolean,
): Promise<UnitOutcome> {
  const t0 = performance.now();
  mkdirSync(BUILD_DIR, {recursive: true});

  const fail = (detail: string): UnitOutcome => ({
    id: unit.id,
    kind: unit.kind,
    status: 'fail',
    digest,
    durationMs: Math.round(performance.now() - t0),
    detail,
  });

  const ok = (detail: string): UnitOutcome => ({
    id: unit.id,
    kind: unit.kind,
    status: 'pass',
    digest,
    durationMs: Math.round(performance.now() - t0),
    detail,
  });

  if (unit.kind === 'ts') {
    const dir = String(unit.meta.dir);
    console.log(`\n▶ [${unit.id}] Running ${unit.meta.testCount} Bun tests under ${dir}`);
    const r = await execAsync(['bun', 'test', dir], {inherit: inheritOutput});
    return r.exitCode === 0 ? ok(`bun test ${dir} (${unit.meta.testCount} files)`) : fail(r.output || `exit ${r.exitCode}`);
  }

  if (unit.kind === 'c') {
    const cc = whichTool(['clang', 'cc', 'gcc']);
    if (!cc) return fail('No C compiler found');
    const sources = (unit.meta.sources as string[]).map((s) => join(REPO_ROOT, s));
    const binOut = join(BUILD_DIR, `c_${unit.domain}_${unit.module}`);
    console.log(`\n▶ [${unit.id}] Compiling & running native C contrast (${sources.length} units)`);
    const comp = await execAsync([cc, '-Wall', '-Wextra', '-Werror', ...sources, '-o', binOut], {inherit: inheritOutput});
    if (comp.exitCode !== 0) return fail(comp.output || `cc exit ${comp.exitCode}`);
    const run = await execAsync([binOut], {inherit: inheritOutput});
    return run.exitCode === 0 ? ok('C native contrast PASS') : fail(run.output || `exit ${run.exitCode}`);
  }

  if (unit.kind === 'cbmc') {
    const cbmc = whichTool(['cbmc']);
    if (!cbmc) return fail('cbmc not found on PATH');
    const files = (unit.meta.files as string[]).map((f) => join(REPO_ROOT, f));
    console.log(`\n▶ [${unit.id}] Bounded model checking ${files.map((f) => basename(f)).join(', ')}`);
    const r = await execAsync(
      [cbmc, ...files, '--bounds-check', '--pointer-check', '--unsigned-overflow-check'],
      {inherit: inheritOutput},
    );
    return r.exitCode === 0 ? ok('CBMC VERIFICATION SUCCESSFUL') : fail(r.output || `exit ${r.exitCode}`);
  }

  if (unit.kind === 'cpp') {
    const cxx = whichTool(['clang++', 'c++', 'g++']);
    if (!cxx) return fail('No C++ compiler found');
    const driver = join(REPO_ROOT, String(unit.meta.driver));
    const binOut = join(BUILD_DIR, `cpp_${unit.domain}_${unit.module}`);
    console.log(`\n▶ [${unit.id}] Compiling & running C++20 contrast`);
    const comp = await execAsync([cxx, '-std=c++20', '-Wall', '-Wextra', '-Werror', driver, '-o', binOut], {
      inherit: inheritOutput,
    });
    if (comp.exitCode !== 0) return fail(comp.output || `cxx exit ${comp.exitCode}`);
    const run = await execAsync([binOut], {inherit: inheritOutput});
    return run.exitCode === 0 ? ok('C++20 contrast PASS') : fail(run.output || `exit ${run.exitCode}`);
  }

  if (unit.kind === 'rust') {
    const dir = join(REPO_ROOT, String(unit.meta.dir));
    if (unit.meta.mode === 'cargo') {
      const cargo = resolveRustTool('cargo');
      const cargoEnv = {PATH: `${join(process.env.HOME ?? '', '.cargo/bin')}:${process.env.PATH ?? ''}`};
      console.log(`\n▶ [${unit.id}] Running Cargo clippy + lib + integration tests`);
      for (const args of [
        ['clippy', '--all-targets', '--', '-D', 'warnings'],
        ['test', '--lib', '--', '--nocapture'],
      ]) {
        const r = await execAsync([cargo, ...args], {cwd: dir, env: cargoEnv, inherit: inheritOutput});
        if (r.exitCode !== 0) return fail(r.output || `cargo ${args[0]} exit ${r.exitCode}`);
      }
      const testsDir = join(dir, 'tests');
      for (const tf of listDirSorted(testsDir).filter((f) => f.endsWith('.rs'))) {
        const stem = tf.replace(/\.rs$/, '');
        const r = await execAsync([cargo, 'test', '--test', stem, '--', '--nocapture', '--test-threads=1'], {
          cwd: dir,
          env: cargoEnv,
          inherit: inheritOutput,
        });
        if (r.exitCode !== 0) return fail(r.output || `cargo test --test ${stem} exit ${r.exitCode}`);
      }
      return ok('Cargo clippy + tests PASS');
    }
    const rustc = resolveRustTool('rustc');
    const file = join(REPO_ROOT, String(unit.meta.file));
    const binOut = join(BUILD_DIR, `rust_${unit.domain}_${unit.module}`);
    console.log(`\n▶ [${unit.id}] Compiling & running standalone Rust contrast`);
    const comp = await execAsync([rustc, '--test', file, '-o', binOut], {inherit: inheritOutput});
    if (comp.exitCode !== 0) return fail(comp.output || `rustc exit ${comp.exitCode}`);
    const run = await execAsync([binOut], {inherit: inheritOutput});
    return run.exitCode === 0 ? ok('Rust contrast PASS') : fail(run.output || `exit ${run.exitCode}`);
  }

  if (unit.kind === 'go') {
    const dir = join(REPO_ROOT, String(unit.meta.dir));
    const hasGo = Boolean(whichTool(['go']));
    const devenv =
      whichTool(['devenv']) ??
      (existsSync(join(process.env.HOME ?? '', '.nix-profile/bin/devenv'))
        ? join(process.env.HOME ?? '', '.nix-profile/bin/devenv')
        : null);
    const nixShell = whichTool(['nix-shell']);
    const script = `cd ${posixShellQuote(dir)} && go vet ./... && go test -race -v ./...`;
    console.log(`\n▶ [${unit.id}] Running go vet + go test -race`);
    const cmd = hasGo
      ? ['bash', '-euo', 'pipefail', '-c', script]
      : devenv
        ? [devenv, 'shell', '--', 'bash', '-euo', 'pipefail', '-c', script]
        : nixShell
          ? [nixShell, '-p', 'go', '--run', script]
          : null;
    if (!cmd) return fail('Neither go, devenv, nor nix-shell available');
    const r = await execAsync(cmd, {inherit: inheritOutput});
    return r.exitCode === 0 ? ok('Go vet + race tests PASS') : fail(r.output || `exit ${r.exitCode}`);
  }

  if (unit.kind === 'scheme') {
    const runner = join(REPO_ROOT, 't/harness/run-gxtest.sh');
    const testPath = String(unit.meta.testPath);
    console.log(`\n▶ [${unit.id}] Running Gerbil/Yuanxu test ${testPath}`);
    const r = await execAsync([runner, 'file', testPath, '.*', `${unit.timeoutSec}s`], {inherit: inheritOutput});
    return r.exitCode === 0 ? ok(`gxtest PASS ${testPath}`) : fail(r.output || `exit ${r.exitCode}`);
  }

  if (unit.kind === 'pkg' || unit.kind === 'quint') {
    const mode = String(unit.meta.mode);
    if (mode === 'quint-resolver-tests') {
      const testDir = join(REPO_ROOT, String(unit.meta.cwd), 'test');
      const allTests = findFiles(testDir, (_, n) => n.endsWith('.test.ts'));
      const hasGerbil = Boolean(whichTool(['gerbil']));
      const hasApalache = Boolean(whichTool(['apalache-mc', 'java']));
      const selected: string[] = [];
      const skipped: string[] = [];
      for (const file of allTests) {
        const src = readFileSync(file, 'utf8');
        const needsGerbil = /['"]gerbil['"]/.test(src);
        const needsApalache = /(?:['"]verify['"]|--verify|guard-probe|auditGuardNecessity|probeGuards)/.test(src);
        if (opts.portable && (needsGerbil || needsApalache)) {
          skipped.push(`${basename(file)} (${[needsGerbil && 'gerbil', needsApalache && 'apalache'].filter(Boolean).join('+')})`);
          continue;
        }
        if ((needsGerbil && !hasGerbil) || (needsApalache && !hasApalache)) {
          skipped.push(`${basename(file)} (missing host engine)`);
          continue;
        }
        selected.push(relative(REPO_ROOT, file));
      }
      console.log(
        `\n▶ [${unit.id}] Running ${selected.length}/${allTests.length} resolver tests${skipped.length ? ` (skipped: ${skipped.join(', ')})` : ''}`,
      );
      if (selected.length === 0) {
        return fail(`No eligible resolver tests matched host/portable constraints (${skipped.length} skipped)`);
      }
      const r = await execAsync(['bun', 'test', ...selected], {inherit: inheritOutput});
      return r.exitCode === 0 ? ok(`resolver tests (${selected.length}/${allTests.length}) PASS`) : fail(r.output || `exit ${r.exitCode}`);
    }
    if (mode === 'pkg-script') {
      const cwd = join(REPO_ROOT, String(unit.meta.cwd));
      const scriptName = String(unit.meta.scriptName);
      console.log(`\n▶ [${unit.id}] bun run --cwd ${unit.meta.cwd} ${scriptName}`);
      const r = await execAsync(['bun', 'run', scriptName], {cwd, inherit: inheritOutput});
      return r.exitCode === 0 ? ok(`pkg script ${scriptName} PASS`) : fail(r.output || `exit ${r.exitCode}`);
    }
    const scriptName = String(unit.meta.scriptName);
    console.log(`\n▶ [${unit.id}] bun run ${scriptName}`);
    const r = await execAsync(['bun', 'run', scriptName], {inherit: inheritOutput});
    return r.exitCode === 0 ? ok(`root script ${scriptName} PASS`) : fail(r.output || `exit ${r.exitCode}`);
  }

  return fail(`Unsupported unit kind: ${unit.kind}`);
}
