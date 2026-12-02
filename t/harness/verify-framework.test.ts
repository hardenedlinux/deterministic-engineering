// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {afterAll, describe, expect, test} from 'bun:test';
import {mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, relative} from 'node:path';
import {
  REPO_ROOT,
  assertNotSymlinkPath,
  buildQuintSubdomainMatrix,
  checkLeanAxiomOutput,
  computeHarnessFingerprint,
  computeUnitDigest,
  extractLeanTheoremsFromSource,
  filterUnits,
  findFiles,
  getGitChangedFiles,
  loadCache,
  parseGitZOutput,
  parseQueryFlags,
  partitionParallelWaves,
  posixShellQuote,
  saveCache,
  stripLeanComments,
  writeJsonFileAtomic,
  type VerificationUnit,
} from './verify-framework.ts';

const WORK_DIR = mkdtempSync(join(tmpdir(), 'de-verify-fw-redteam-'));

afterAll(() => {
  rmSync(WORK_DIR, {recursive: true, force: true});
});

describe('verify-framework.ts Red-Team security controls (BUG-R17)', () => {
  test('stripLeanComments & extractLeanTheoremsFromSource handle nested block comments, strings & attributes', () => {
    const leanSrc = [
      'namespace Demo',
      '-- theorem commented_out : True := trivial',
      '/- outer comment',
      '   /- nested comment',
      '      theorem deeply_commented : True := trivial',
      '   -/',
      '   theorem also_commented : True := trivial',
      '-/',
      'def tricky := "/- not a comment"',
      '@[simp] protected noncomputable theorem real_thm_1 : True := trivial',
      'private theorem hidden_helper : True := trivial',
      'lemma real_thm_2 : True := trivial',
      'end Demo',
    ].join('\n');

    expect(stripLeanComments(leanSrc)).not.toContain('commented_out');
    expect(stripLeanComments(leanSrc)).not.toContain('deeply_commented');
    const thms = extractLeanTheoremsFromSource(leanSrc).map((t) => t.fullName);
    expect(thms).toEqual(['Demo.real_thm_1', 'Demo.real_thm_2']);
  });

  test('checkLeanAxiomOutput rejects sorryAx, disallowed axioms, and truncated theorem reports', () => {
    const okOut = [
      "'Demo.real_thm_1' does not depend on any axioms",
      "'Demo.real_thm_2' depends on axioms: [propext, Classical.choice]",
    ].join('\n');
    expect(() => checkLeanAxiomOutput('Demo', okOut, 2)).not.toThrow();

    // Truncated output (expected 3, got 2) MUST fail closed!
    expect(() => checkLeanAxiomOutput('Demo', okOut, 3)).toThrow(/truncated/);

    // sorryAx MUST fail closed!
    expect(() =>
      checkLeanAxiomOutput('Demo', "'Demo.t' depends on axioms: [sorryAx]", 1),
    ).toThrow(/sorryAx/);

    // Custom/unsound axiom MUST fail closed!
    expect(() =>
      checkLeanAxiomOutput('Demo', "'Demo.t' depends on axioms: [Evil.fakeAxiom]", 1),
    ).toThrow(/disallowed axiom/);
  });

  test('loadCache & saveCache refuse symlinked cache directories and cache files', () => {
    const victimDir = join(WORK_DIR, 'victim');
    mkdirSync(victimDir, {recursive: true});
    const linkDir = join(WORK_DIR, 'cache-dir-link');
    symlinkSync(victimDir, linkDir);

    expect(() => loadCache(linkDir)).toThrow(/Refusing symlink/);
    expect(() => saveCache(linkDir, {schema: 'de.verify-framework-cache.v2', entries: {}})).toThrow(/Refusing symlink/);

    const realCacheDir = join(WORK_DIR, 'real-cache');
    mkdirSync(realCacheDir, {recursive: true});
    const victimFile = join(victimDir, 'secret.json');
    writeFileSync(victimFile, '{}', 'utf8');
    symlinkSync(victimFile, join(realCacheDir, 'verify-framework-cache.v2.json'));

    expect(() => loadCache(realCacheDir)).toThrow(/Refusing symlink/);
    expect(() => saveCache(realCacheDir, {schema: 'de.verify-framework-cache.v2', entries: {}})).toThrow(/Refusing symlink/);
  });

  test('computeHarnessFingerprint returns stable 64-hex SHA-256 covering modularized submodules', () => {
    const fp = computeHarnessFingerprint();
    expect(fp).toMatch(/^[0-9a-f]{64}$/);
    expect(computeHarnessFingerprint()).toBe(fp);
  });
});

describe('verify-framework.ts Red-Team hardening (BUG-R41 / BUG-R42 / BUG-R43 / BUG-R44)', () => {
  test('BUG-R41: dangling symlinks are refused on cache/report paths and writeJsonFileAtomic leaves no tmp files', () => {
    const danglingDir = join(WORK_DIR, 'dangling-cache-dir');
    symlinkSync(join(WORK_DIR, 'does-not-exist-dir'), danglingDir);
    expect(() => assertNotSymlinkPath(danglingDir, 'dangling dir')).toThrow(/Refusing symlink/);
    expect(() => loadCache(danglingDir)).toThrow(/Refusing symlink/);
    expect(() => saveCache(danglingDir, {schema: 'de.verify-framework-cache.v2', entries: {}})).toThrow(
      /Refusing symlink/,
    );

    const realDir = join(WORK_DIR, 'dangling-file-parent');
    mkdirSync(realDir, {recursive: true});
    const danglingFile = join(realDir, 'verify-framework-cache.v2.json');
    symlinkSync(join(WORK_DIR, 'does-not-exist-file.json'), danglingFile);
    expect(() => loadCache(realDir)).toThrow(/Refusing symlink/);
    expect(() => saveCache(realDir, {schema: 'de.verify-framework-cache.v2', entries: {}})).toThrow(/Refusing symlink/);

    const danglingReport = join(realDir, 'dangling-report.json');
    symlinkSync(join(WORK_DIR, 'nonexistent-report.json'), danglingReport);
    expect(() => writeJsonFileAtomic(danglingReport, {ok: true}, '--report file')).toThrow(/Refusing symlink/);

    const cleanDir = join(WORK_DIR, 'atomic-clean');
    const cleanReport = join(cleanDir, 'report.json');
    writeJsonFileAtomic(cleanReport, {ok: true, count: 42}, '--report file');
    expect(JSON.parse(readFileSync(cleanReport, 'utf8'))).toEqual({ok: true, count: 42});
    expect(readdirSync(cleanDir)).toEqual(['report.json']);
  });

  test('BUG-R42: parseGitZOutput preserves UTF-8/quotes/newlines and getGitChangedFiles fails closed outside git', () => {
    const parsed = parseGitZOutput('./café/file "quoted".ts\0line1\nline2.ss\0./a.ts\0a.ts\0');
    expect(parsed).toEqual(['a.ts', 'café/file "quoted".ts', 'line1\nline2.ss']);

    const nonGitDir = join(WORK_DIR, 'not-a-git-repo');
    mkdirSync(nonGitDir, {recursive: true});
    expect(() => getGitChangedFiles(nonGitDir)).toThrow(/git diff --name-only -z HEAD failed/);
  });

  test('BUG-R43: posixShellQuote neutralizes bash command substitution, partitionParallelWaves guards maxJobs<1, CLI rejects typos', () => {
    const payloads = ["$(touch /tmp/pwn)", "`id`", "$HOME/x'y\"z", "dir with spaces & ; |"];
    for (const p of payloads) {
      const q = posixShellQuote(p);
      const proc = Bun.spawnSync(['bash', '-c', `printf '%s' ${q}`], {stdout: 'pipe', stderr: 'pipe'});
      expect(proc.exitCode).toBe(0);
      expect(new TextDecoder().decode(proc.stdout)).toBe(p);
    }
    expect(() => posixShellQuote('bad\0byte')).toThrow(/NUL byte/);

    const dummyUnit: VerificationUnit = {
      id: 'u1',
      kind: 'ts',
      mount: 'm',
      module: 'mod',
      domain: 'd',
      tags: [],
      inputs: [],
      conflictKey: null,
      timeoutSec: 10,
      meta: {},
    };
    expect(() => partitionParallelWaves([dummyUnit], 0)).toThrow(/Invalid maxJobs/);
    expect(() => partitionParallelWaves([dummyUnit], -3)).toThrow(/Invalid maxJobs/);
    expect(() => partitionParallelWaves([dummyUnit], Number.NaN)).toThrow(/Invalid maxJobs/);
    expect(partitionParallelWaves([dummyUnit], 2)).toHaveLength(1);

    expect(() => parseQueryFlags(['--lnag=lean'])).toThrow(/Unknown verify-framework CLI argument/);
    expect(() => parseQueryFlags(['--jobs=0'])).toThrow(/Invalid --jobs/);
    expect(() => parseQueryFlags(['--limit=-1'])).toThrow(/Invalid --limit/);
    expect(parseQueryFlags(['--lang=lean', '--jobs=4', '--limit=0'])).toMatchObject({jobs: 4, limit: 0});
  });

  test('BUG-R44: checkLeanAxiomOutput binds exact theorem names & rejects duplicates/malformed lines; findFiles & computeUnitDigest block symlinks', () => {
    const dupOut = [
      "'Demo.real_thm_1' does not depend on any axioms",
      "'Demo.real_thm_1' does not depend on any axioms",
    ].join('\n');
    expect(() => checkLeanAxiomOutput('Demo', dupOut, 2)).toThrow(/duplicate Lean axiom report/);

    const spoofedOut = [
      "'Demo.real_thm_1' does not depend on any axioms",
      "'Demo.spoofed_thm' does not depend on any axioms",
    ].join('\n');
    expect(() =>
      checkLeanAxiomOutput('Demo', spoofedOut, 2, ['Demo.real_thm_1', 'Demo.real_thm_2']),
    ).toThrow(/missing expected theorem 'Demo.real_thm_2'/);

    expect(() => checkLeanAxiomOutput('Demo', "'Demo.t' depends on axioms: []", 1)).toThrow(/empty Lean axiom list/);
    expect(() => checkLeanAxiomOutput('Demo', "'Demo.t' depends on axioms: [propext", 1)).toThrow(/malformed Lean axiom/);

    const walkDir = join(WORK_DIR, 'walk-symlink-cycle');
    mkdirSync(walkDir, {recursive: true});
    const realFile = join(walkDir, 'ok.ts');
    writeFileSync(realFile, 'export const ok = 1;\n', 'utf8');
    symlinkSync(walkDir, join(walkDir, 'loop-dir'));
    symlinkSync(join(WORK_DIR, 'missing-target.ts'), join(walkDir, 'dangling.ts'));
    expect(findFiles(walkDir, (_, n) => n.endsWith('.ts'))).toEqual([realFile]);

    const symInput = join(walkDir, 'escape-input.ts');
    symlinkSync(realFile, symInput);
    const relSym = relative(REPO_ROOT, symInput);
    const symUnit: VerificationUnit = {
      id: 'sym-unit',
      kind: 'ts',
      mount: 'm',
      module: 'mod',
      domain: 'd',
      tags: [],
      inputs: [relSym],
      conflictKey: null,
      timeoutSec: 10,
      meta: {},
    };
    expect(() => computeUnitDigest(symUnit)).toThrow(/Refusing symlinked verification input/);
  });

  test('BUG-R62: empty CLI paths, negative filterUnits limit, zero-theorem Lean guard, non-regular atomic target, array cache & repo-escaping inputs fail closed', () => {
    expect(() => parseQueryFlags(['--cache='])).toThrow(/Invalid empty --cache/);
    expect(() => parseQueryFlags(['--report='])).toThrow(/Invalid empty --report/);

    const unit: VerificationUnit = {
      id: 'u-r62',
      kind: 'ts',
      mount: 'm',
      module: 'mod',
      domain: 'd',
      tags: [],
      inputs: ['../outside-r62-nonexistent.ts'],
      conflictKey: null,
      timeoutSec: 10,
      meta: {},
    };
    const badOpts = {...parseQueryFlags([]), limit: -1};
    expect(() => filterUnits([unit], badOpts)).toThrow(/Invalid filterUnits limit/);

    expect(() => checkLeanAxiomOutput('Demo', '', 0)).toThrow(/expectedTheoremCount >= 1/);
    expect(() => checkLeanAxiomOutput('Demo', '', -2)).toThrow(/expectedTheoremCount >= 1/);
    expect(() => buildQuintSubdomainMatrix(0)).toThrow(/Invalid maxModelsPerShard/);
    expect(() => buildQuintSubdomainMatrix(-3)).toThrow(/Invalid maxModelsPerShard/);

    const dirTarget = join(WORK_DIR, 'dir-as-json-target');
    mkdirSync(dirTarget, {recursive: true});
    expect(() => writeJsonFileAtomic(dirTarget, {ok: true}, '--report file')).toThrow(/Refusing non-regular target/);

    const badCacheDir = join(WORK_DIR, 'array-cache-entries');
    mkdirSync(badCacheDir, {recursive: true});
    writeFileSync(
      join(badCacheDir, 'verify-framework-cache.v2.json'),
      JSON.stringify({schema: 'de.verify-framework-cache.v2', entries: []}),
      'utf8',
    );
    expect(loadCache(badCacheDir)).toEqual({schema: 'de.verify-framework-cache.v2', entries: {}});

    expect(() => computeUnitDigest(unit)).toThrow(/Refusing repo-escaping verification input/);
    expect(() => computeUnitDigest({...unit, inputs: ['/etc/passwd']})).toThrow(/Refusing repo-escaping verification input/);
  });
});
