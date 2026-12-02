// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {afterAll, describe, expect, test} from 'bun:test';
import {mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {
  checkLeanAxiomOutput,
  computeHarnessFingerprint,
  extractLeanTheoremsFromSource,
  loadCache,
  saveCache,
  stripLeanComments,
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
