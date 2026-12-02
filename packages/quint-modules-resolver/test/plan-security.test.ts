// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {afterAll, describe, expect, test} from 'bun:test';
import {spawnSync} from 'node:child_process';
import {mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {expandExtendedQntFile} from '../src/compose.ts';
import {probeGuardNecessity} from '../src/guard-probe.ts';
import {evaluateItfPredicateOnState} from '../src/itf.ts';
import {auditMbtCoverage} from '../src/mbt.ts';
import {executePlan, parseQntHeaderDirectives} from '../src/plan.ts';
import {packageSourceResolver} from '../src/resolver.ts';
import {resolveQuintSpec} from '../src/spec.ts';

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

  test('BUG-R15: compose.ts rejects @quint-const multi-declaration AST injection', () => {
    const baseQnt = join(WORK_DIR, 'BaseConst.qnt');
    const childQnt = join(WORK_DIR, 'EvilConst.qnt');
    writeFileSync(baseQnt, 'module BaseConst {\n  const MaxSends: int\n  val x = MaxSends\n}\n', 'utf8');
    writeFileSync(
      childQnt,
      [
        '// @quint-extends "./BaseConst.qnt"',
        '// @quint-const MaxSends = 1  val pwned = 2',
        'module EvilConst {}',
        '',
      ].join('\n'),
      'utf8',
    );
    expect(() => expandExtendedQntFile(childQnt)).toThrow(/declaration injection/);
  });

  test('BUG-R16: guard-probe.ts & mbt.ts reject AST breakout fallbackExpr, bad flags & symlink outDir', () => {
    const smQnt = join(WORK_DIR, 'TinySm.qnt');
    writeFileSync(
      smQnt,
      [
        'module TinySm {',
        '  var x: int',
        '  action init = { x\' = 0 }',
        '  action inc = all { x < 3, x\' = x + 1 }',
        '  action step = inc',
        '  val safety = x <= 3',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    // guard-probe AST breakout via fallbackExpr
    expect(() =>
      probeGuardNecessity(smQnt, {
        action: 'inc',
        guardExpr: 'x < 3',
        fallbackExpr: 'true }\n  action injected = { x\' = 99 }\n  action dummy = all { true',
      }),
    ).toThrow(/AST structural breakout/);

    // guard-probe invalid invariant & maxSteps
    expect(() =>
      probeGuardNecessity(smQnt, {
        action: 'inc',
        guardExpr: 'x < 3',
        invariant: 'safety;evil',
      }),
    ).toThrow(/Invalid guard-probe invariant/);

    expect(() =>
      probeGuardNecessity(smQnt, {
        action: 'inc',
        guardExpr: 'x < 3',
        maxSteps: 0,
      }),
    ).toThrow(/Invalid guard-probe maxSteps/);

    // mbt.ts symlink outDir refusal & flag validation
    const victimDir = join(WORK_DIR, 'victim-dir');
    mkdirSync(victimDir, {recursive: true});
    const outLink = join(WORK_DIR, 'evil-out-link');
    symlinkSync(victimDir, outLink);
    expect(() =>
      auditMbtCoverage(smQnt, {outDir: outLink}),
    ).toThrow(/symlink outDir/);

    expect(() =>
      auditMbtCoverage(smQnt, {invariant: 'safety --evil'}),
    ).toThrow(/Invalid MBT invariant/);

    expect(() =>
      auditMbtCoverage(smQnt, {seed: '7; rm -rf /'}),
    ).toThrow(/Invalid MBT seed/);
  });

  test('BUG-R18: spec.ts rejects bare-specifier subpath traversal & symlink escape outside package root', () => {
    const fakeRoot = join(WORK_DIR, 'fake-resolve-root');
    const pkgDir = join(fakeRoot, 'packages', 'demo-models');
    mkdirSync(pkgDir, {recursive: true});
    writeFileSync(join(pkgDir, 'package.json'), JSON.stringify({name: '@acme/demo-models', version: '1.0.0'}), 'utf8');
    writeFileSync(join(pkgDir, 'Legit.qnt'), 'module Legit {}\n', 'utf8');
    const outsideSecret = join(fakeRoot, 'outside-secret.qnt');
    writeFileSync(outsideSecret, 'module Secret {}\n', 'utf8');
    symlinkSync(outsideSecret, join(pkgDir, 'LinkEscape.qnt'));

    const prevRoot = process.env.QUINT_RESOLVE_ROOT;
    process.env.QUINT_RESOLVE_ROOT = fakeRoot;
    try {
      expect(resolveQuintSpec('@acme/demo-models/Legit').fullPath.endsWith('Legit.qnt')).toBe(true);
      expect(() => resolveQuintSpec('@acme/demo-models/../../outside-secret')).toThrow(/escapes package root/);
      expect(() => resolveQuintSpec('@acme/demo-models/LinkEscape')).toThrow(/must not be a symlink/);
    } finally {
      if (prevRoot === undefined) delete process.env.QUINT_RESOLVE_ROOT;
      else process.env.QUINT_RESOLVE_ROOT = prevRoot;
    }
  });

  test('BUG-R30: itf.ts blocks prototype-chain keys and fails closed on missing variables (no false-green null == null / missing != 0)', () => {
    const state = {s: {count: {'#bigint': '2'}, ok: true}};
    const vars = ['s'];
    expect(evaluateItfPredicateOnState('s.count == 2 and s.ok', state, vars)).toBe(true);
    expect(evaluateItfPredicateOnState('s.count != 0', state, vars)).toBe(true);

    // Missing/renamed fields MUST fail closed to false on ==, !=, and not(...)
    expect(evaluateItfPredicateOnState('s.missing == s.otherMissing', state, vars)).toBe(false);
    expect(evaluateItfPredicateOnState('s.missing != 0', state, vars)).toBe(false);
    expect(evaluateItfPredicateOnState('not(s.missing)', state, vars)).toBe(false);
    expect(evaluateItfPredicateOnState('s.toString == s.valueOf', state, vars)).toBe(false);

    // Prototype keys MUST throw explicitly
    expect(() => evaluateItfPredicateOnState('s.__proto__ == 0', state, vars)).toThrow(/Forbidden prototype key/);
    expect(() => evaluateItfPredicateOnState('s.constructor == 0', state, vars)).toThrow(/Forbidden prototype key/);
    expect(() => evaluateItfPredicateOnState('s.prototype == 0', state, vars)).toThrow(/Forbidden prototype key/);
  });

  test('BUG-R31: cli.ts fails closed on typo flags (--verfiy), unknown compose options, missing values & NaN numbers', () => {
    const cliPath = resolve(import.meta.dir, '../src/cli.ts');
    const run = (args: string[]) => spawnSync('bun', [cliPath, ...args], {encoding: 'utf8'});

    // Typo `--verfiy` in run-plan MUST exit 2 instead of silently running verify=false!
    const rTypo = run(['run-plan', 'Dummy.qnt', '--verfiy']);
    expect(rTypo.status).toBe(2);
    expect(rTypo.stderr).toContain('Unknown run-plan option: --verfiy');

    // Unknown compose flag MUST exit 2 instead of silent ignore!
    const rCompose = run(['compose', 'a.qnt', 'b.qnt', '--out', 'c.qnt', '--bogus-flag']);
    expect(rCompose.status).toBe(2);
    expect(rCompose.stderr).toContain('Unknown compose option: --bogus-flag');

    // Missing value for --out MUST exit 2!
    const rMissing = run(['expand', 'a.qnt', '--out']);
    expect(rMissing.status).toBe(2);
    expect(rMissing.stderr).toContain('requires a value');

    // Non-numeric --max-steps MUST exit 2!
    const rNan = run(['mbt-audit', 'a.qnt', '--max-steps=notanumber']);
    expect(rNan.status).toBe(2);
    expect(rNan.stderr).toContain('requires a finite number');
  });

  test('BUG-R32: resolver.ts & spec.ts refuse node: builtins, non-.qnt files, and bare-specifier traversal', () => {
    const resolver = packageSourceResolver();
    expect(() => resolver.lookupPath(WORK_DIR, 'node:fs')).toThrow(/Invalid or unsafe bare Quint specifier/);
    expect(() => resolver.lookupPath(WORK_DIR, '@informalsystems/quint/package.json')).toThrow(/non-\.qnt file/);
    expect(() => resolver.lookupPath(WORK_DIR, '@informalsystems/quint/../../etc/passwd')).toThrow(/Invalid or unsafe bare Quint specifier/);
  });
});
