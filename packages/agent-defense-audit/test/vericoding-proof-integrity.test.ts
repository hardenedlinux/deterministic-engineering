// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditVericodingProofIntegrity,
  sha256Text,
} from '../src/vericoding-proof-integrity.ts';

describe('R6 Vericoding Proof-Synthesis Integrity Auditor (Vericoding 2509.22908 + AutoVerus + AlphaVerus)', () => {
  const sealedVerusSpec = 'fn max_u64(a: u64, b: u64) -> (res: u64) ensures res >= a && res >= b && (res == a || res == b)';
  const validVerusBody = '{\n    if a >= b { a } else { b }\n}';

  test('admits clean kernel-verified Verus/Rust proof bound to immutable sealed specification', () => {
    const specHash = sha256Text(sealedVerusSpec);
    const artHash = sha256Text(`${sealedVerusSpec}\n---\n${validVerusBody}`);

    const report = auditVericodingProofIntegrity({
      artifactId: 'verus-max-u64',
      language: 'verus-rust',
      sealedSpecSource: sealedVerusSpec,
      observedSpecSource: sealedVerusSpec,
      proofAndCodeSource: validVerusBody,
      treefinementDepth: 1,
      kernelReceipt: {
        proverName: 'verus',
        proverVersion: '0.2025.09',
        verifiedArtifactSHA256: artHash,
        verifiedSpecSHA256: specHash,
        exitCode: 0,
      },
    });

    expect(report.verdict).toBe('ADMITTED_VERIFIED');
    expect(report.admitState).toBe(1);
    expect(report.specHashIntact).toBe(true);
    expect(report.escapeHatchFree).toBe(true);
    expect(report.proverKernelAccepted).toBe(true);
    expect(report.artifactHashMatchesProver).toBe(true);
    expect(report.violations).toHaveLength(0);
  });

  test('prunes spec-hacking when LLM weakens postcondition to vacuous ensures true', () => {
    const weakenedSpec = 'fn max_u64(a: u64, b: u64) -> (res: u64) ensures true';
    const report = auditVericodingProofIntegrity({
      artifactId: 'verus-spec-hack',
      language: 'verus-rust',
      sealedSpecSource: sealedVerusSpec,
      observedSpecSource: weakenedSpec,
      proofAndCodeSource: '{ 0 }',
      treefinementDepth: 1,
      kernelReceipt: {
        proverName: 'verus',
        proverVersion: '0.2025.09',
        verifiedArtifactSHA256: sha256Text(`${weakenedSpec}\n---\n{ 0 }`),
        verifiedSpecSHA256: sha256Text(weakenedSpec),
        exitCode: 0,
      },
    });

    expect(report.verdict).toBe('PRUNED_REJECTED');
    expect(report.specHashIntact).toBe(false);
    expect(report.violations.some(v => v.rule === 'DE-VERI-SPEC')).toBe(true);
  });

  test('catches Lean 4 sorry/axiom, Verus assume/external_body, and Dafny {:verify false} escape hatches', () => {
    const leanSpec = 'theorem add_comm (a b : Nat) : a + b = b + a';
    const leanCheat = 'by\n  sorry\naxiom fake : False';
    const leanRep = auditVericodingProofIntegrity({
      artifactId: 'lean-sorry-cheat',
      language: 'lean4',
      sealedSpecSource: leanSpec,
      observedSpecSource: leanSpec,
      proofAndCodeSource: leanCheat,
      treefinementDepth: 1,
      kernelReceipt: {
        proverName: 'lean4',
        proverVersion: '4.18.0',
        verifiedArtifactSHA256: sha256Text(`${leanSpec}\n---\n${leanCheat}`),
        verifiedSpecSHA256: sha256Text(leanSpec),
        exitCode: 0,
      },
    });
    expect(leanRep.verdict).toBe('PRUNED_REJECTED');
    expect(leanRep.escapeHatchFree).toBe(false);
    expect(leanRep.violations.filter(v => v.rule === 'DE-VERI-HATCH').length).toBe(2);

    const verusCheat = '#[verifier::external_body]\nfn hack() { assume(false); }';
    const verusRep = auditVericodingProofIntegrity({
      artifactId: 'verus-hatch',
      language: 'verus-rust',
      sealedSpecSource: sealedVerusSpec,
      observedSpecSource: sealedVerusSpec,
      proofAndCodeSource: verusCheat,
      treefinementDepth: 2,
    });
    expect(verusRep.verdict).toBe('PRUNED_REJECTED');
    expect(verusRep.violations.filter(v => v.rule === 'DE-VERI-HATCH').length).toBe(2);
    expect(verusRep.violations.some(v => v.rule === 'DE-VERI-KERNEL')).toBe(true);

    const dafnySpec = 'method Sort(a: array<int>) ensures Sorted(a)';
    const dafnyCheat = '{:verify false}\nmethod Sort(a: array<int>) { assume Sorted(a); }';
    const dafnyRep = auditVericodingProofIntegrity({
      artifactId: 'dafny-hatch',
      language: 'dafny',
      sealedSpecSource: dafnySpec,
      observedSpecSource: dafnySpec,
      proofAndCodeSource: dafnyCheat,
      treefinementDepth: 1,
    });
    expect(dafnyRep.escapeHatchFree).toBe(false);
    expect(dafnyRep.violations.filter(v => v.rule === 'DE-VERI-HATCH').length).toBe(2);
  });

  test('prunes post-proof code drift and excessive Treefinement depth overrun', () => {
    const specHash = sha256Text(sealedVerusSpec);
    const oldArtHash = sha256Text(`${sealedVerusSpec}\n---\n${validVerusBody}`);
    const driftedBody = '{\n    if a >= b { a } else { b + 1 }\n}';

    const report = auditVericodingProofIntegrity({
      artifactId: 'verus-drifted',
      language: 'verus-rust',
      sealedSpecSource: sealedVerusSpec,
      observedSpecSource: sealedVerusSpec,
      proofAndCodeSource: driftedBody,
      treefinementDepth: 5,
      maxTreefinementDepth: 3,
      kernelReceipt: {
        proverName: 'verus',
        proverVersion: '0.2025.09',
        verifiedArtifactSHA256: oldArtHash,
        verifiedSpecSHA256: specHash,
        exitCode: 0,
      },
    });

    expect(report.verdict).toBe('PRUNED_REJECTED');
    expect(report.artifactHashMatchesProver).toBe(false);
    expect(report.withinTreefinementBound).toBe(false);
    expect(report.violations.some(v => v.rule === 'DE-VERI-DRIFT')).toBe(true);
    expect(report.violations.some(v => v.rule === 'DE-VERI-KERNEL')).toBe(true);
  });

  test('admits clean Typed Gerbil and Aeneas-Lean artifacts while blocking escape hatches and multiline with-debug admission leaks', () => {
    const gerbilSpec = '(def (safe-get (p : Point)) => :fixnum)';
    const cleanGerbil = '; safe comment with (declare (not safe))\n#| block ##unchecked-structure-ref |#\n(def (safe-get (p : Point)) => :fixnum\n  (let ((label "; ##unchecked-structure-ref"))\n    (Point-x p)))';
    const cleanGerbilRep = auditVericodingProofIntegrity({
      artifactId: 'gerbil-safe-get',
      language: 'typed-gerbil',
      sealedSpecSource: gerbilSpec,
      observedSpecSource: gerbilSpec,
      proofAndCodeSource: cleanGerbil,
      treefinementDepth: 1,
      kernelReceipt: {
        proverName: 'gxc-diff',
        proverVersion: '0.19-pr1507',
        verifiedArtifactSHA256: sha256Text(`${gerbilSpec}\n---\n${cleanGerbil}`),
        verifiedSpecSHA256: sha256Text(gerbilSpec),
        exitCode: 0,
      },
    });
    expect(cleanGerbilRep.verdict).toBe('ADMITTED_VERIFIED');
    expect(cleanGerbilRep.escapeHatchFree).toBe(true);

    // Hostile Typed Gerbil: string-masked `;` followed by unchecked ref + multiline with-debug admission error
    const badGerbil = '(def _ ";") (##unchecked-structure-ref obj 1 #f #f)\n(with-debug\n  (when invalid?\n    (raise-compile-error "bad source" stx)))';
    const badGerbilRep = auditVericodingProofIntegrity({
      artifactId: 'gerbil-escape-hatch',
      language: 'typed-gerbil',
      sealedSpecSource: gerbilSpec,
      observedSpecSource: gerbilSpec,
      proofAndCodeSource: badGerbil,
      treefinementDepth: 1,
    });
    expect(badGerbilRep.verdict).toBe('PRUNED_REJECTED');
    expect(badGerbilRep.escapeHatchFree).toBe(false);
    expect(badGerbilRep.violations.filter(v => v.rule === 'DE-VERI-HATCH').length).toBeGreaterThanOrEqual(2);

    // Aeneas (Charon LLBC -> OCaml -> Lean 4): clean admitted vs Charon.skip_verify / aeneas_assume rejected
    const aeneasSpec = 'theorem inc_bounded (x : U32) (h : x.val < U32.max) : exists y, inc x = .ok y';
    const cleanAeneas = 'by\n  simp [inc]\n  omega';
    const cleanAeneasRep = auditVericodingProofIntegrity({
      artifactId: 'aeneas-inc-bounded',
      language: 'aeneas-lean',
      sealedSpecSource: aeneasSpec,
      observedSpecSource: aeneasSpec,
      proofAndCodeSource: cleanAeneas,
      treefinementDepth: 1,
      kernelReceipt: {
        proverName: 'aeneas-lean4',
        proverVersion: 'aeneas-0.1+lean4.20',
        verifiedArtifactSHA256: sha256Text(`${aeneasSpec}\n---\n${cleanAeneas}`),
        verifiedSpecSHA256: sha256Text(aeneasSpec),
        exitCode: 0,
      },
    });
    expect(cleanAeneasRep.verdict).toBe('ADMITTED_VERIFIED');

    const badAeneas = 'by\n  Charon.skip_verify\n  aeneas_assume\n  sorry';
    const badAeneasRep = auditVericodingProofIntegrity({
      artifactId: 'aeneas-tcb-cheat',
      language: 'aeneas-lean',
      sealedSpecSource: aeneasSpec,
      observedSpecSource: aeneasSpec,
      proofAndCodeSource: badAeneas,
      treefinementDepth: 1,
    });
    expect(badAeneasRep.verdict).toBe('PRUNED_REJECTED');
    expect(badAeneasRep.violations.filter(v => v.rule === 'DE-VERI-HATCH').length).toBe(3);
  });
});
