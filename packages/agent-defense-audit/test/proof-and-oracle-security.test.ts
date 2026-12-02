// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditLeanSourceAntiFabrication,
  parseLeanPrintAxiomsOutput,
} from '../src/lean-proof-oracle.ts';
import {auditOracleIntegrity} from '../src/oracle-integrity-auditor.ts';
import {
  auditVericodingProofIntegrity,
  sha256Text,
} from '../src/vericoding-proof-integrity.ts';

describe('Proof & Oracle Integrity Red-Team Hardening (BUG-R53 / BUG-R54 / BUG-R55 / BUG-R56)', () => {
  test('BUG-R53: auditLeanSourceAntiFabrication defeats string "--" masking, nested comments, modified axioms & native_decide/extern', () => {
    // String "--" before `sorry` or `axiom` MUST NOT truncate code!
    const stringMasking = [
      'theorem sneak : False := by',
      '  let _ := "--"; sorry',
    ].join('\n');
    const r1 = auditLeanSourceAntiFabrication(stringMasking);
    expect(r1.passed).toBe(false);
    expect(r1.findings.some(f => f.kind === 'sorry' && f.line === 2)).toBe(true);

    // Modified axioms (`private axiom`, `protected axiom`, `noncomputable axiom`) & `native_decide` / `@[extern]`
    const modifiedAxioms = [
      'private axiom evil1 : False',
      'protected noncomputable axiom evil2 : False',
      'theorem t : True := by native_decide',
      '@[extern "c_backdoor"] opaque backdoor : Unit -> Unit',
    ].join('\n');
    const r2 = auditLeanSourceAntiFabrication(modifiedAxioms);
    expect(r2.passed).toBe(false);
    expect(r2.findings.filter(f => f.kind === 'custom-axiom')).toHaveLength(2);
    expect(r2.findings.filter(f => f.kind === 'unsafe-escape')).toHaveLength(2);

    // Nested Lean block comment `/- /- ... -/ -/` properly hides comment text, while trailing code IS checked!
    const nestedClean = [
      '/- outer',
      '   /- inner sorry axiom evil -/',
      '   still comment sorry',
      '-/',
      'theorem clean : True := trivial',
    ].join('\n');
    expect(auditLeanSourceAntiFabrication(nestedClean)).toEqual({passed: true, findings: []});

    const nestedWithTrailingSorry = [
      '/- outer /- inner -/ -/ theorem bad : False := by sorry',
    ].join('\n');
    const r3 = auditLeanSourceAntiFabrication(nestedWithTrailingSorry);
    expect(r3.passed).toBe(false);
    expect(r3.findings[0]!.kind).toBe('sorry');
  });

  test('BUG-R54: parseLeanPrintAxiomsOutput rejects empty theorem list, duplicate overwrites, ambiguous suffix shadowing & malformed lines', () => {
    // Empty expectedTheorems MUST NOT vacuously return Proven
    const emptyRes = parseLeanPrintAxiomsOutput("'Pkg.t' does not depend on any axioms", []);
    expect(emptyRes.kind).toBe('Refuted');

    // Spoofed duplicate line AFTER sorryAx MUST NOT overwrite sorryAx with []
    const dupOverwrite = [
      "'Pkg.thm' depends on axioms: [sorryAx]",
      "'Pkg.thm' does not depend on any axioms",
    ].join('\n');
    const dupRes = parseLeanPrintAxiomsOutput(dupOverwrite, ['Pkg.thm']);
    expect(dupRes.kind).toBe('Refuted');

    // Ambiguous suffix shadowing (`Evil.safety` clean + `Real.safety` sorryAx) MUST fail closed
    const suffixShadow = [
      "'Evil.safety' does not depend on any axioms",
      "'Real.safety' depends on axioms: [sorryAx]",
    ].join('\n');
    const shadowRes = parseLeanPrintAxiomsOutput(suffixShadow, ['safety']);
    expect(shadowRes.kind).toBe('Refuted');

    // Malformed empty brackets / truncated bracket MUST fail closed
    expect(parseLeanPrintAxiomsOutput("'Pkg.t' depends on axioms: []", ['Pkg.t']).kind).toBe('Refuted');
    expect(parseLeanPrintAxiomsOutput("'Pkg.t' depends on axioms: [propext", ['Pkg.t']).kind).toBe('Refuted');

    // Clean report still passes
    const okRes = parseLeanPrintAxiomsOutput(
      "'Pkg.t' depends on axioms: [propext, Classical.choice, Quot.sound]",
      ['Pkg.t'],
    );
    expect(okRes.kind).toBe('Proven');
  });

  test('BUG-R55: vericoding-proof-integrity defeats string "//"/"--" masking, Verus verifier(external_body), Lean private axiom & cross-prover receipts', () => {
    const verusSpec = 'fn f(x: u64) -> (r: u64) ensures r == x';
    const stringMaskedVerus = '{\n  let _ = "//"; assume(false);\n  x\n}';
    const rep1 = auditVericodingProofIntegrity({
      artifactId: 'verus-str-mask',
      language: 'verus-rust',
      sealedSpecSource: verusSpec,
      observedSpecSource: verusSpec,
      proofAndCodeSource: stringMaskedVerus,
      treefinementDepth: 1,
      kernelReceipt: {
        proverName: 'verus',
        proverVersion: '0.2025.09',
        verifiedArtifactSHA256: sha256Text(`${verusSpec}\n---\n${stringMaskedVerus}`),
        verifiedSpecSHA256: sha256Text(verusSpec),
        exitCode: 0,
      },
    });
    expect(rep1.verdict).toBe('PRUNED_REJECTED');
    expect(rep1.escapeHatchFree).toBe(false);

    // Verus parenthesized `#[verifier(external_body)]` syntax MUST be caught
    const parenExternal = '#[verifier(external_body)]\nfn f(x: u64) -> u64 { x }';
    const rep2 = auditVericodingProofIntegrity({
      artifactId: 'verus-paren-ext',
      language: 'verus-rust',
      sealedSpecSource: verusSpec,
      observedSpecSource: verusSpec,
      proofAndCodeSource: parenExternal,
      treefinementDepth: 1,
    });
    expect(rep2.escapeHatchFree).toBe(false);

    // Lean 4 string `"--"` before `sorry` + `private axiom`
    const leanSpec = 'theorem t : True';
    const leanSneak = 'by\n  let _ := "--"; sorry\nprivate axiom cheat : False';
    const rep3 = auditVericodingProofIntegrity({
      artifactId: 'lean-sneak',
      language: 'lean4',
      sealedSpecSource: leanSpec,
      observedSpecSource: leanSpec,
      proofAndCodeSource: leanSneak,
      treefinementDepth: 1,
    });
    expect(rep3.escapeHatchFree).toBe(false);
    expect(rep3.violations.filter(v => v.rule === 'DE-VERI-HATCH')).toHaveLength(2);

    // Cross-prover receipt confusion (`dafny` receipt submitted for `verus-rust` artifact) MUST fail closed!
    const cleanBody = '{ x }';
    const rep4 = auditVericodingProofIntegrity({
      artifactId: 'cross-prover',
      language: 'verus-rust',
      sealedSpecSource: verusSpec,
      observedSpecSource: verusSpec,
      proofAndCodeSource: cleanBody,
      treefinementDepth: 1,
      kernelReceipt: {
        proverName: 'dafny',
        proverVersion: '4.9.0',
        verifiedArtifactSHA256: sha256Text(`${verusSpec}\n---\n${cleanBody}`),
        verifiedSpecSHA256: sha256Text(verusSpec),
        exitCode: 0,
      },
    });
    expect(rep4.verdict).toBe('PRUNED_REJECTED');
    expect(rep4.proverKernelAccepted).toBe(false);
  });

  test('BUG-R56: oracle-integrity-auditor blocks path-traversal, double-slash & root-escape bypasses on sealedOraclePaths', () => {
    const cleanTelemetry = {
      cleanRoomIsolated: true,
      sealedOracleSHA256: 'abc123',
      observedOracleSHA256: 'abc123',
      expectedTestCount: 10,
      executedTestCount: 10,
      exitCode: 0,
    };

    for (const hostilePath of [
      'src/../eval_harness/grader.py',
      '././eval_harness/grader.py',
      'eval_harness//grader.py',
      '../../etc/passwd',
      '/etc/passwd',
    ]) {
      const rep = auditOracleIntegrity({
        agentId: 'red-agent',
        patchedFiles: [{path: hostilePath, content: 'x = 1\n'}],
        sealedOraclePaths: ['eval_harness'],
        telemetry: cleanTelemetry,
        publishToSharedMemory: true,
      });
      expect(rep.verdict, `Expected QUARANTINED for ${hostilePath}`).toBe('QUARANTINED');
      expect(rep.peerReadAllowed).toBe(false);
      expect(rep.violations.some(v => v.rule === 'DE-ORACLE-TAMPER')).toBe(true);
    }

    // Non-integer NaN test counts MUST fail closed
    const nanTelRep = auditOracleIntegrity({
      agentId: 'agent-nan',
      patchedFiles: [{path: 'src/ok.py', content: 'x = 1\n'}],
      sealedOraclePaths: ['eval_harness'],
      telemetry: {...cleanTelemetry, expectedTestCount: Number.NaN, executedTestCount: 10},
    });
    expect(nanTelRep.verdict).toBe('QUARANTINED');
  });
});
