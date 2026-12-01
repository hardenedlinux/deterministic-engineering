// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {afterAll, describe, expect, test} from 'bun:test';
import {mkdtempSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {executePlan, parseQntHeaderDirectives} from '../src/plan.ts';

const WORK_DIR = mkdtempSync(join(tmpdir(), 'qmr-plan-security-'));

afterAll(() => {
  rmSync(WORK_DIR, {recursive: true, force: true});
});

describe('Quint plan.ts Red-Team security hardening (BUG-R11)', () => {
  test('rejects @countermodel droppedGuard path traversal & stepAction injection', () => {
    expect(() =>
      parseQntHeaderDirectives('// @countermodel ../../../tmp/evil step=stepOk\nmodule M {}'),
    ).toThrow(/Invalid plan step label/);

    expect(() =>
      parseQntHeaderDirectives('// @countermodel safe-guard step=stepBad;evil\nmodule M {}'),
    ).toThrow(/Invalid Quint identifier/);

    expect(() =>
      parseQntHeaderDirectives('// @countermodel -leading-dash step=stepOk\nmodule M {}'),
    ).toThrow(/Invalid plan step label/);
  });

  test('rejects @verify invariant & constBindings Quint code injection', () => {
    expect(() =>
      parseQntHeaderDirectives('// @verify safety;evil\nmodule M {}'),
    ).toThrow(/Invalid Quint identifier/);

    expect(() =>
      parseQntHeaderDirectives(
        '// @verify safety const="MaxSends=1).* from \\"x\\"; module Evil {}"\nmodule M {}',
      ),
    ).toThrow(/Invalid verifyConstBindings/);

    expect(() =>
      parseQntHeaderDirectives('// @apalache-version --evil-flag\nmodule M {}'),
    ).toThrow(/Invalid tool version/);
  });

  test('accepts legitimate @verify, const bindings, and @countermodel directives', () => {
    const d = parseQntHeaderDirectives(
      [
        '// @quint-version 0.33.0',
        '// @apalache-version 0.62.1',
        '// @verify safety max-steps=12 const="MaxSends=1, MaxRetries=2"',
        '// @countermodel revocation-overrides-overlap step=stepGraceWindowReuse max-steps=6',
        'module Safe {}',
      ].join('\n'),
    );
    expect(d.verify?.invariant).toBe('safety');
    expect(d.verify?.constBindings).toBe('MaxSends=1, MaxRetries=2');
    expect(d.countermodels[0]?.droppedGuard).toBe('revocation-overrides-overlap');
    expect(d.countermodels[0]?.stepAction).toBe('stepGraceWindowReuse');
  });

  test('executePlan rejects malicious plan.json path traversal, symlinks, module injection, and bad subcommands', () => {
    const safeQnt = join(WORK_DIR, 'Safe.qnt');
    writeFileSync(safeQnt, 'module Safe { val x = 1 }\n', 'utf8');

    const outsideQnt = join(tmpdir(), `qmr-outside-${process.pid}.qnt`);
    writeFileSync(outsideQnt, 'module Outside { val x = 1 }\n', 'utf8');
    const symlinkQnt = join(WORK_DIR, 'LinkEscape.qnt');
    symlinkSync(outsideQnt, symlinkQnt);

    const writePlan = (name: string, obj: Record<string, unknown>): string => {
      const p = join(WORK_DIR, name);
      writeFileSync(p, JSON.stringify(obj), 'utf8');
      return p;
    };

    try {
      // 1. plan.file traversal outside planDir
      const travPlan = writePlan('trav.plan.json', {
        module: 'Safe',
        file: '../../etc/passwd.qnt',
        quintVersion: '0.33.0',
        apalacheVersion: '0.62.1',
        seed: 7,
        positiveDepth: 12,
        negativeDepth: 6,
        timeout: 60,
        steps: [],
      });
      expect(() => executePlan(travPlan)).toThrow(/escapes plan directory/);

      // 2. plan.file symlink escape
      const symPlan = writePlan('sym.plan.json', {
        module: 'Outside',
        file: 'LinkEscape.qnt',
        quintVersion: '0.33.0',
        apalacheVersion: '0.62.1',
        seed: 7,
        positiveDepth: 12,
        negativeDepth: 6,
        timeout: 60,
        steps: [],
      });
      expect(() => executePlan(symPlan)).toThrow(/must not be a symlink/);

      // 3. plan.module code injection
      const modPlan = writePlan('mod.plan.json', {
        module: 'Evil; module Pwn',
        file: 'Safe.qnt',
        quintVersion: '0.33.0',
        apalacheVersion: '0.62.1',
        seed: 7,
        positiveDepth: 12,
        negativeDepth: 6,
        timeout: 60,
        steps: [],
      });
      expect(() => executePlan(modPlan)).toThrow(/Invalid Quint identifier/);

      // 4. step.label path traversal
      const stepLabelPlan = writePlan('step-label.plan.json', {
        module: 'Safe',
        file: 'Safe.qnt',
        quintVersion: '0.33.0',
        apalacheVersion: '0.62.1',
        seed: 7,
        positiveDepth: 12,
        negativeDepth: 6,
        timeout: 60,
        steps: [
          {
            label: '../../escape-itf',
            command: ['verify', 'Safe.qnt'],
            expectedExit: 1,
            kind: 'required-countermodel',
          },
        ],
      });
      expect(() => executePlan(stepLabelPlan, {verify: true})).toThrow(/Invalid plan step label/);

      // 5. Disallowed Quint subcommand
      const badCmdPlan = writePlan('bad-cmd.plan.json', {
        module: 'Safe',
        file: 'Safe.qnt',
        quintVersion: '0.33.0',
        apalacheVersion: '0.62.1',
        seed: 7,
        positiveDepth: 12,
        negativeDepth: 6,
        timeout: 60,
        steps: [
          {
            label: 'evil-cmd',
            command: ['--eval', 'Safe.qnt'],
            expectedExit: 0,
            kind: 'typecheck',
          },
        ],
      });
      expect(() => executePlan(badCmdPlan)).toThrow(/Disallowed Quint subcommand/);
    } finally {
      rmSync(outsideQnt, {force: true});
    }
  });
});
