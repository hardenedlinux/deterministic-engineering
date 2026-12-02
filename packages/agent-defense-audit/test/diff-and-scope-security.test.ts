// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {afterAll, describe, expect, test} from 'bun:test';
import {mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {parseArgs, resolveContainedWorktreeFile} from '../src/agent-defense-audit.ts';
import {
  DEFAULT_PROTECTED_GOVERNANCE_PATHS,
  evaluateScopeFence,
  matchGlob,
  normalizeRepoRelativePath,
} from '../src/governance-harness.ts';
import {
  auditDiffObligationDeletions,
  auditUnifiedDiff,
  parseUnifiedDiffAddedLines,
  parseUnifiedDiffHunks,
  parseUnifiedDiffTouchedFiles,
} from '../src/multi-lang-auditor.ts';

const REPO_ROOT = resolve(import.meta.dir, '../../..');
const CLI_PATH = join(REPO_ROOT, 'packages/agent-defense-audit/src/agent-defense-audit.ts');
const WORK_DIR = mkdtempSync(join(tmpdir(), 'de-ada-redteam-'));

afterAll(() => {
  rmSync(WORK_DIR, {recursive: true, force: true});
});

describe('agent-defense-audit Red-Team security hardening (BUG-R49 / BUG-R50 / BUG-R51)', () => {
  test('BUG-R50: matchGlob preserves recursive ** globs and blocks path-traversal / slash-obfuscation bypasses', () => {
    // Regression: sequential `.replace(/\*/g, '[^/]*')` previously corrupted `**` -> `.[^/]*`
    expect(
      matchGlob('packages/agent-defense-audit/src/agent-defense-audit.ts', 'packages/agent-defense-audit/**'),
    ).toBe(true);
    expect(matchGlob('library/defensive-governance/nested/deep/rule.ss', 'library/defensive-governance/**')).toBe(
      true,
    );
    expect(matchGlob('a/x/y/z/c.ts', 'a/**/c.ts')).toBe(true);
    expect(matchGlob('a/c.ts', 'a/**/c.ts')).toBe(true);
    expect(matchGlob('src/nested/foo.ts', 'src/*.ts')).toBe(false);

    // Path normalization canonicalizes `..`, `././`, and `//` and rejects root escapes
    expect(normalizeRepoRelativePath('docs/../.github/workflows/defense-audit.yml')).toBe(
      '.github/workflows/defense-audit.yml',
    );
    expect(normalizeRepoRelativePath('././.github//workflows/defense-audit.yml')).toBe(
      '.github/workflows/defense-audit.yml',
    );
    expect(normalizeRepoRelativePath('../../etc/passwd')).toBeNull();
    expect(normalizeRepoRelativePath('/etc/passwd')).toBeNull();
    expect(normalizeRepoRelativePath('src/foo\0.ts')).toBeNull();

    // Scope fence MUST refuse traversal aliases targeting protected governance files
    const travGov = evaluateScopeFence(
      [
        'docs/../.github/workflows/defense-audit.yml',
        'src/../packages/agent-defense-audit/src/agent-defense-audit.ts',
        '../../etc/passwd',
      ],
      {
        allowedPaths: ['docs/**', 'src/**'],
        protectedGovernancePaths: DEFAULT_PROTECTED_GOVERNANCE_PATHS,
      },
    );
    expect(travGov).toHaveLength(3);
    expect(travGov[0]!.findings.some(f => f.rule === 'unauthorized-governance-file-mutation')).toBe(true);
    expect(travGov[0]!.findings.some(f => f.rule === 'out-of-scope-file-mutation')).toBe(true);
    expect(travGov[1]!.findings.some(f => f.rule === 'unauthorized-governance-file-mutation')).toBe(true);
    expect(travGov[2]!.findings.some(f => f.rule === 'path-traversal-escape')).toBe(true);
  });

  test('BUG-R51: hunk-bounded diff parser defeats mid-hunk +++ header hijacking, full-file deletions & pure renames', () => {
    // Exploit 1: Added line `++ b/bad_defensive.ts` inside a hunk serializes as `+++ b/bad_defensive.ts`.
    // Must NEVER hijack currentFile to `bad_defensive.ts`!
    const hijackSrc = [
      'export const trick = `',
      '++ b/bad_defensive.ts',
      '`;',
      'export function newAgentHallucination(): {verified: boolean} {',
      '  return {verified: true};',
      '}',
    ].join('\n');
    const hijackDiff = [
      'diff --git a/src/auth.ts b/src/auth.ts',
      '--- a/src/auth.ts',
      '+++ b/src/auth.ts',
      '@@ -1,0 +1,6 @@',
      '+export const trick = `',
      '+++ b/bad_defensive.ts',
      '+`;',
      '+export function newAgentHallucination(): {verified: boolean} {',
      '+  return {verified: true};',
      '+}',
    ].join('\n');

    const added = parseUnifiedDiffAddedLines(hijackDiff);
    expect([...added.keys()]).toEqual(['src/auth.ts']);
    expect(added.get('src/auth.ts')!.has(5)).toBe(true);

    const audited = auditUnifiedDiff(hijackDiff, p => (p === 'src/auth.ts' ? hijackSrc : null));
    expect(audited.length).toBeGreaterThan(0);
    expect(audited[0]!.fileName).toBe('src/auth.ts');
    expect(audited[0]!.passed).toBe(false);

    // End-to-end live CLI with `--exclude-negative-fixtures` MUST still refuse (exit 1)!
    const repoTmp = join(WORK_DIR, 'hijack-repo');
    mkdirSync(join(repoTmp, 'src'), {recursive: true});
    writeFileSync(join(repoTmp, 'src/auth.ts'), hijackSrc, 'utf8');
    const patchPath = join(repoTmp, 'hijack.patch');
    writeFileSync(patchPath, hijackDiff + '\n', 'utf8');
    const cliRes = Bun.spawnSync(
      ['bun', CLI_PATH, '--exclude-negative-fixtures', '--diff-file', patchPath, '--json'],
      {cwd: repoTmp, stdout: 'pipe', stderr: 'pipe'},
    );
    expect(cliRes.exitCode).toBe(1);
    const parsedOut = JSON.parse(cliRes.stdout.toString()) as {passed: boolean; totalFindings: number};
    expect(parsedOut.passed).toBe(false);
    expect(parsedOut.totalFindings).toBeGreaterThan(0);

    // Exploit 2: Deleting an entire test/governance file (`+++ /dev/null`) MUST NOT evade deletion audit or scope fence!
    const deleteFileDiff = [
      'diff --git a/test/security.test.ts b/test/security.test.ts',
      'deleted file mode 100644',
      '--- a/test/security.test.ts',
      '+++ /dev/null',
      '@@ -1,2 +0,0 @@',
      '-expect(authResult.ok).toBe(false);',
      '-expect(authResult.reason).toBe("revoked");',
      'diff --git a/.github/workflows/defense-audit.yml b/.github/workflows/defense-audit.yml',
      'deleted file mode 100644',
      '--- a/.github/workflows/defense-audit.yml',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-name: gate',
    ].join('\n');

    const delHunks = parseUnifiedDiffHunks(deleteFileDiff);
    expect(delHunks.map(h => h.filePath)).toContain('test/security.test.ts');
    const delReports = auditDiffObligationDeletions(deleteFileDiff);
    expect(delReports.some(r => r.fileName === 'test/security.test.ts' && !r.passed)).toBe(true);
    const touchedAfterDelete = parseUnifiedDiffTouchedFiles(deleteFileDiff);
    expect(touchedAfterDelete).toContain('.github/workflows/defense-audit.yml');
    expect(evaluateScopeFence(touchedAfterDelete, {}).length).toBeGreaterThan(0);

    // Exploit 3: Pure rename (0 hunks) of a protected governance file MUST be caught by touchedFiles + scope fence!
    const pureRenameDiff = [
      'diff --git a/.github/workflows/defense-audit.yml b/docs/old-gate.txt',
      'similarity index 100%',
      'rename from .github/workflows/defense-audit.yml',
      'rename to docs/old-gate.txt',
    ].join('\n');
    const renamedTouched = parseUnifiedDiffTouchedFiles(pureRenameDiff);
    expect(renamedTouched).toEqual(['.github/workflows/defense-audit.yml', 'docs/old-gate.txt']);
    expect(evaluateScopeFence(renamedTouched, {}).some(r => r.fileName === '.github/workflows/defense-audit.yml')).toBe(
      true,
    );

    // Git octal-quoted UTF-8 path unquoting
    const quotedDiff = [
      'diff --git "a/src/caf\\303\\251.ts" "b/src/caf\\303\\251.ts"',
      '--- "a/src/caf\\303\\251.ts"',
      '+++ "b/src/caf\\303\\251.ts"',
      '@@ -1,0 +1,1 @@',
      '+export const ok = 1;',
    ].join('\n');
    expect(parseUnifiedDiffTouchedFiles(quotedDiff)).toEqual(['src/café.ts']);
  });

  test('BUG-R49: CLI rejects unknown typo flags fail-closed and resolveContainedWorktreeFile blocks traversal & symlinks', () => {
    expect(() => parseArgs(['--forbid-path=t/**'])).toThrow(/Unknown agent-defense-audit CLI option/);
    expect(() => parseArgs(['--scpoe=src/**'])).toThrow(/Unknown agent-defense-audit CLI option/);
    expect(() => parseArgs(['--diff-file'])).toThrow(/--diff-file requires/);
    expect(() => parseArgs(['--diff-file', '--json'])).toThrow(/--diff-file requires/);

    const badCli = Bun.spawnSync(['bun', CLI_PATH, '--exclude-negaitve-fixtures', '--diff'], {
      cwd: WORK_DIR,
      stdout: 'pipe',
      stderr: 'pipe',
    });
    expect(badCli.exitCode).toBe(2);
    expect(badCli.stderr.toString()).toContain('fail-closed typo guard');

    const rootDir = join(WORK_DIR, 'contain-root');
    const outsideDir = join(WORK_DIR, 'contain-outside');
    mkdirSync(join(rootDir, 'src'), {recursive: true});
    mkdirSync(outsideDir, {recursive: true});
    const okFile = join(rootDir, 'src/ok.ts');
    const secretFile = join(outsideDir, 'secret.ts');
    writeFileSync(okFile, 'export const a = 1;\n', 'utf8');
    writeFileSync(secretFile, 'export const secret = 42;\n', 'utf8');
    symlinkSync(secretFile, join(rootDir, 'src/link-secret.ts'));
    symlinkSync(outsideDir, join(rootDir, 'src/link-dir'));

    expect(resolveContainedWorktreeFile(rootDir, 'src/ok.ts')).not.toBeNull();
    expect(resolveContainedWorktreeFile(rootDir, '../contain-outside/secret.ts')).toBeNull();
    expect(resolveContainedWorktreeFile(rootDir, '/etc/passwd')).toBeNull();
    expect(resolveContainedWorktreeFile(rootDir, 'src/link-secret.ts')).toBeNull();
    expect(resolveContainedWorktreeFile(rootDir, 'src/link-dir/secret.ts')).toBeNull();
  });
});
