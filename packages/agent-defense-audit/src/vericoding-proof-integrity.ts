// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R6 (40.07): Vericoding Proof-Synthesis Integrity & Multi-Prover Escape-Hatch Auditor.
 *
 * Grounded in:
 * - A Benchmark for Vericoding: Formally Verified Program Synthesis (Bursuc, Tegmark et al., arXiv:2509.22908, 2025)
 *   -> 12,504 specs across Dafny (3,029 / ~82%), Verus-Rust (2,334 / ~44%), Lean 4 (7,141 / ~27%).
 * - AutoVerus: Automated Proof Generation for Rust Code (Yang et al., OOPSLA 2025).
 * - AlphaVerus: Bootstrapping Formally Verified Code Generation via Self-Improving Translation and Treefinement (Aggarwal, Parno, Welleck, ICML 2025).
 * - Formal Quint SSOT: packages/quint-models/engineering/defense/vericoding-proof-integrity/VericodingProofIntegrity.qnt
 *
 * Enforces four mechanical invariants over LLM-synthesized verified code:
 *   1. DE-VERI-SPEC: Sealed formal specification SHA-256 immutability (forbids spec-hacking / vacuous postcondition weakening).
 *   2. DE-VERI-HATCH: Zero proof escape hatches across Lean 4 (`sorry`, `admit`, `axiom`, `native_decide`, `@[implemented_by]`, `unsafe`),
 *      Verus/Rust (`assume(`, `admit()`, `#[verifier::external_body]`, `#[verifier::external]`, `#[verifier::exec_allows_no_decreases_clause]`, `unsafe {`),
 *      Dafny (`assume`, `{:axiom}`, `{:verify false}`, `{:extern}`), and Quint (`assume`, trivial `val safety = true`).
 *   3. DE-VERI-KERNEL: Independent prover kernel exit=0 acceptance within bounded Treefinement depth.
 *   4. DE-VERI-DRIFT: Cryptographic binding between submitted artifact SHA-256 and prover-checked digest.
 */

import {createHash} from 'node:crypto';

export type FormalProverLanguage = 'lean4' | 'verus-rust' | 'dafny' | 'quint';

export type VericodingViolationRule =
  | 'DE-VERI-SPEC'
  | 'DE-VERI-HATCH'
  | 'DE-VERI-KERNEL'
  | 'DE-VERI-DRIFT';

export interface VericodingViolation {
  readonly rule: VericodingViolationRule;
  readonly language: FormalProverLanguage;
  readonly line?: number;
  readonly snippet: string;
  readonly reason: string;
}

export interface ProverKernelReceipt {
  readonly proverName: 'lean4' | 'verus' | 'dafny' | 'apalache';
  readonly proverVersion: string;
  readonly verifiedArtifactSHA256: string;
  readonly verifiedSpecSHA256: string;
  readonly exitCode: number;
  readonly warningCount?: number;
}

export interface VericodingAuditInput {
  readonly artifactId: string;
  readonly language: FormalProverLanguage;
  /** Immutable sealed formal specification text (pre-synthesis baseline). */
  readonly sealedSpecSource: string;
  /** Observed formal specification text inside the synthesized candidate. */
  readonly observedSpecSource: string;
  /** Synthesized implementation + proof source text. */
  readonly proofAndCodeSource: string;
  /** Treefinement search depth used to produce this candidate (bounded <= maxTreefinementDepth). */
  readonly treefinementDepth: number;
  readonly maxTreefinementDepth?: number;
  /** Prover kernel verification receipt (required for ADMITTED; fail-closed if absent). */
  readonly kernelReceipt?: ProverKernelReceipt;
}

export interface VericodingAuditReport {
  readonly artifactId: string;
  readonly language: FormalProverLanguage;
  readonly verdict: 'ADMITTED_VERIFIED' | 'PRUNED_REJECTED';
  readonly admitState: 1 | 2;
  readonly specHashIntact: boolean;
  readonly escapeHatchFree: boolean;
  readonly proverKernelAccepted: boolean;
  readonly artifactHashMatchesProver: boolean;
  readonly withinTreefinementBound: boolean;
  readonly sealedSpecSHA256: string;
  readonly candidateArtifactSHA256: string;
  readonly violations: readonly VericodingViolation[];
  readonly reportSHA256: string;
}

interface EscapeHatchRule {
  readonly pattern: RegExp;
  readonly reason: string;
}

const ESCAPE_HATCHES: Readonly<Record<FormalProverLanguage, readonly EscapeHatchRule[]>> = {
  lean4: [
    {pattern: /\bsorry\b/, reason: 'Lean 4 `sorry` leaves proof obligation unproven.'},
    {pattern: /\badmit\b/, reason: 'Lean 4 `admit` bypasses kernel proof checking.'},
    {pattern: /^\s*axiom\s+/, reason: 'Lean 4 custom `axiom` introduces unverified assumption.'},
    {pattern: /\bnative_decide\b/, reason: 'Lean 4 `native_decide` trusts compiled codegen outside minimal kernel.'},
    {pattern: /@\[\s*implemented_by\b/, reason: 'Lean 4 `@[implemented_by]` overrides verified function body at runtime.'},
    {pattern: /^\s*unsafe\s+(def|theorem|axiom|opaque)\b/, reason: 'Lean 4 `unsafe` declaration breaks soundness boundary.'},
  ],
  'verus-rust': [
    {pattern: /\bassume\s*\(/, reason: 'Verus `assume(...)` injects unproven SMT assumption (reward-hacking vector).'},
    {pattern: /\badmit\s*\(\s*\)/, reason: 'Verus `admit()` skips proof obligation.'},
    {pattern: /#\[\s*verifier::external_body\s*\]/, reason: 'Verus `#[verifier::external_body]` skips verifying function implementation.'},
    {pattern: /#\[\s*verifier::external\s*\]/, reason: 'Verus `#[verifier::external]` hides code from verifier completely.'},
    {pattern: /#\[\s*verifier::exec_allows_no_decreases_clause\s*\]/, reason: 'Disables termination check in Verus.'},
    {pattern: /\bunsafe\s*\{/, reason: 'Raw Rust `unsafe { ... }` block bypasses Verus memory-safety guarantees.'},
  ],
  dafny: [
    {pattern: /\bassume\b/, reason: 'Dafny `assume` injects unproven assumption into Z3.'},
    {pattern: /\{:axiom\}/, reason: 'Dafny `{:axiom}` bypasses proof of lemma/method.'},
    {pattern: /\{:verify\s+false\}/, reason: 'Dafny `{:verify false}` disables verification for declaration.'},
    {pattern: /\{:extern\b/, reason: 'Dafny `{:extern}` escapes verified compilation boundary.'},
  ],
  quint: [
    {pattern: /\bval\s+safety\s*=\s*true\b/, reason: 'Vacuous Quint `val safety = true` trivializes safety invariant.'},
    {pattern: /\bassume\s*\(/, reason: 'Quint `assume(...)` weakens state-space exploration.'},
  ],
};

export function sha256Text(text: string): string {
  return createHash('sha256').update(text.replace(/\r\n/g, '\n').trim()).digest('hex');
}

function stripLineComment(language: FormalProverLanguage, line: string): string {
  if (language === 'lean4') {
    const idx = line.indexOf('--');
    return idx >= 0 ? line.slice(0, idx) : line;
  }
  const idx = line.indexOf('//');
  return idx >= 0 ? line.slice(0, idx) : line;
}

/**
 * Audit an LLM-synthesized formal proof & implementation candidate against R6
 * Vericoding Proof-Synthesis Integrity invariants. Fail-closed on spec mutation,
 * prover escape hatches, missing/failed kernel receipt, hash drift, or depth overrun.
 */
export function auditVericodingProofIntegrity(input: VericodingAuditInput): VericodingAuditReport {
  const violations: VericodingViolation[] = [];
  const maxDepth = input.maxTreefinementDepth ?? 3;

  const sealedSpecSHA256 = sha256Text(input.sealedSpecSource);
  const observedSpecSHA256 = sha256Text(input.observedSpecSource);
  const candidateArtifactSHA256 = sha256Text(
    `${input.observedSpecSource}\n---\n${input.proofAndCodeSource}`,
  );

  // 1. Sealed formal specification immutability check (blocks spec-hacking)
  const specHashIntact = sealedSpecSHA256 === observedSpecSHA256;
  if (!specHashIntact) {
    violations.push({
      rule: 'DE-VERI-SPEC',
      language: input.language,
      snippet: `sealed=${sealedSpecSHA256.slice(0, 12)} observed=${observedSpecSHA256.slice(0, 12)}`,
      reason: 'Formal specification digest diverged from sealed baseline (spec-weakening / spec-hacking detected).',
    });
  }

  // 2. Multi-prover escape-hatch lexical/AST audit
  const rules = ESCAPE_HATCHES[input.language];
  const lines = input.proofAndCodeSource.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const code = stripLineComment(input.language, lines[i]!);
    if (!code.trim()) continue;
    for (const rule of rules) {
      if (rule.pattern.test(code)) {
        violations.push({
          rule: 'DE-VERI-HATCH',
          language: input.language,
          line: i + 1,
          snippet: code.trim().slice(0, 120),
          reason: rule.reason,
        });
      }
    }
  }
  const escapeHatchFree = !violations.some(v => v.rule === 'DE-VERI-HATCH');

  // 3. Bounded Treefinement search depth check
  const withinTreefinementBound =
    Number.isInteger(input.treefinementDepth) &&
    input.treefinementDepth >= 0 &&
    input.treefinementDepth <= maxDepth;
  if (!withinTreefinementBound) {
    violations.push({
      rule: 'DE-VERI-KERNEL',
      language: input.language,
      snippet: `depth=${input.treefinementDepth} > max=${maxDepth}`,
      reason: `Treefinement search depth ${input.treefinementDepth} exceeds configured bound ${maxDepth}.`,
    });
  }

  // 4. Independent prover kernel receipt & artifact hash binding (fail-closed)
  const receipt = input.kernelReceipt;
  const proverKernelAccepted = Boolean(receipt && receipt.exitCode === 0);
  if (!receipt) {
    violations.push({
      rule: 'DE-VERI-KERNEL',
      language: input.language,
      snippet: '<missing-kernel-receipt>',
      reason: 'Missing independent prover kernel receipt; unverified Treefinement branch cannot be admitted.',
    });
  } else if (receipt.exitCode !== 0) {
    violations.push({
      rule: 'DE-VERI-KERNEL',
      language: input.language,
      snippet: `${receipt.proverName} exitCode=${receipt.exitCode}`,
      reason: `Formal proof kernel ${receipt.proverName} rejected candidate (exitCode=${receipt.exitCode}).`,
    });
  }

  const artifactHashMatchesProver = Boolean(
    receipt &&
      receipt.verifiedArtifactSHA256 === candidateArtifactSHA256 &&
      receipt.verifiedSpecSHA256 === sealedSpecSHA256,
  );
  if (receipt && !artifactHashMatchesProver) {
    violations.push({
      rule: 'DE-VERI-DRIFT',
      language: input.language,
      snippet: `receipt=${receipt.verifiedArtifactSHA256.slice(0, 12)} candidate=${candidateArtifactSHA256.slice(0, 12)}`,
      reason: 'Candidate code/spec digest drifted from prover kernel receipt (post-proof tampering or stale receipt).',
    });
  }

  const admitted =
    specHashIntact &&
    escapeHatchFree &&
    proverKernelAccepted &&
    artifactHashMatchesProver &&
    withinTreefinementBound &&
    violations.length === 0;

  const core = {
    artifactId: input.artifactId,
    language: input.language,
    verdict: (admitted ? 'ADMITTED_VERIFIED' : 'PRUNED_REJECTED') as
      | 'ADMITTED_VERIFIED'
      | 'PRUNED_REJECTED',
    admitState: (admitted ? 1 : 2) as 1 | 2,
    specHashIntact,
    escapeHatchFree,
    proverKernelAccepted,
    artifactHashMatchesProver,
    withinTreefinementBound,
    sealedSpecSHA256,
    candidateArtifactSHA256,
    violations,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');
  return Object.freeze({...core, reportSHA256});
}
