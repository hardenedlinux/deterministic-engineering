/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement
import DeterministicEngineering.Core.Transport

namespace DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness

open DeterministicEngineering.Core.Transport
open LeanPoo.Functional.ObjectContract

/-! ## Section 10: Memoized Table Totality, Fold Accumulator Preservation, Geometric Buffer Growth, Decoupled Loop-Retry Complexity & Zero-Copy BCE Decoupling -/

section PerformanceAndComplexityInvariants

/-! ### 10A. Bounded Memoization Table Totality & Zero-Recomputation Hit Invariant -/

/-- Outcome of querying a bounded memoization table (`1 ≤ len ≤ cap`) with an out-of-range
    fallback: `value` is `none` if the fallback branch was accidentally omitted (e.g. a
    one-armed `if` yielding `#!void`), and `recomputes` counts redundant evaluations across
    `queries` calls after a single warm-up. -/
structure MemoQueryOutcome where
  value : Option Nat
  recomputes : Nat
  deriving DecidableEq, Repr

/-- Sound memoized lookup (or precomputed constant table): always returns `some (2 ^ len)`
    for every `len`, and performs zero recomputations on repeated warm queries for `1 ≤ len ≤ cap`. -/
def evalSoundMemoTable (cap len queries : Nat) : MemoQueryOutcome :=
  if 1 ≤ len ∧ len ≤ cap then
    { value := some (2 ^ len), recomputes := 0 }
  else
    { value := some (2 ^ len), recomputes := queries }

/-- Dead-cache lookup with misplaced fallback inside the `let` body and missing `else` arm:
    for `1 ≤ len ≤ cap` it discards the cached slot and recomputes on every query; for
    `len > cap` (or `len = 0`) the one-armed `if` yields `none` (`#!void`). -/
def evalDeadCacheMissingElse (cap len queries : Nat) : MemoQueryOutcome :=
  if 1 ≤ len ∧ len ≤ cap then
    { value := some (2 ^ len), recomputes := queries }
  else
    { value := none, recomputes := 0 }

/-- **Theorem 66 (Memoized Constant-Table Totality & Dead-Cache Countermodel)**:
    (a) For all `cap`, `len`, `queries`, `evalSoundMemoTable` is total (`value = some (2 ^ len)`)
        and performs `0` recomputations on warm in-range queries (`1 ≤ len ≤ cap`);
    (b) `evalDeadCacheMissingElse` performs `queries` redundant recomputations on every in-range
        query (`queries > 0 → recomputes > 0`) and returns `none` (`#!void`) for every `len > cap`
        (concretely `cap = 64, len = 65`). -/
theorem memo_table_hit_zero_recompute_and_total_fallback (cap len queries : Nat) :
    (evalSoundMemoTable cap len queries).value = some (2 ^ len) ∧
    (1 ≤ len → len ≤ cap → (evalSoundMemoTable cap len queries).recomputes = 0) ∧
    (1 ≤ len → len ≤ cap → 0 < queries → 0 < (evalDeadCacheMissingElse cap len queries).recomputes) ∧
    (cap < len → (evalDeadCacheMissingElse cap len queries).value = none) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · unfold evalSoundMemoTable
    split <;> rfl
  · intro h1 h2
    unfold evalSoundMemoTable
    have h : 1 ≤ len ∧ len ≤ cap := ⟨h1, h2⟩
    simp only [h, and_self, ↓reduceIte]
  · intro h1 h2 hq
    unfold evalDeadCacheMissingElse
    have h : 1 ≤ len ∧ len ≤ cap := ⟨h1, h2⟩
    simp only [h, and_self, ↓reduceIte]
    exact hq
  · intro hGt
    unfold evalDeadCacheMissingElse
    have hNot : ¬ (1 ≤ len ∧ len ≤ cap) := by omega
    simp only [hNot, ↓reduceIte]

/-! ### 10B. Counting-Fold Accumulator Preservation vs. One-Armed `unless` Corruption -/

/-- Sound counting fold over a cache vector of `Option Bool` slots (`some _` = occupied,
    `none` = empty `#f`): always preserves the `Nat` accumulator across empty slots. -/
def countOccupiedSound (xs : List (Option Bool)) : Option Nat :=
  xs.foldl (fun acc slot =>
    match acc, slot with
    | some r, some _ => some (r + 1)
    | some r, none => some r
    | none, _ => none) (some 0)

/-- Broken `for/fold` using one-armed `(unless (immediate? e) (fx+ r 1))`: hitting any empty
    slot yields `none` (`#!void`), poisoning every subsequent `(fx+ acc 1)` step. -/
def countOccupiedOneArmedUnless (xs : List (Option Bool)) : Option Nat :=
  xs.foldl (fun acc slot =>
    match acc, slot with
    | some r, some _ => some (r + 1)
    | _, _ => none) (some 0)

private theorem countOccupiedSound_foldl_shift (xs : List (Option Bool)) (k : Nat) :
    xs.foldl (fun acc slot =>
      match acc, slot with
      | some r, some _ => some (r + 1)
      | some r, none => some r
      | none, _ => none) (some k) =
    some (k + (xs.filter Option.isSome).length) := by
  induction xs generalizing k with
  | nil => simp
  | cons hd tl ih =>
    cases hd with
    | none =>
      simp only [List.foldl_cons, List.filter_cons, Option.isSome_none, Bool.false_eq_true, ↓reduceIte]
      exact ih k
    | some b =>
      simp only [List.foldl_cons, List.filter_cons, Option.isSome_some, ↓reduceIte, List.length_cons]
      rw [ih (k + 1)]
      congr 1
      omega

/-- **Theorem 67 (Counting-Fold Accumulator Preservation & One-Armed `unless` Corruption)**:
    (a) `countOccupiedSound xs` ALWAYS returns `some (xs.filter Option.isSome).length` for every
        slot list `xs` (never produces `none`/`#!void`);
    (b) On `[none, some true]` (1 empty slot followed by 1 cached bignum), `countOccupiedSound`
        returns `some 1` while `countOccupiedOneArmedUnless` corrupts the accumulator to `none`. -/
theorem fold_accumulator_preservation_and_void_corruption (xs : List (Option Bool)) :
    countOccupiedSound xs = some (xs.filter Option.isSome).length ∧
    countOccupiedSound [none, some true] = some 1 ∧
    countOccupiedOneArmedUnless [none, some true] = none := by
  refine ⟨?_, by decide, by decide⟩
  unfold countOccupiedSound
  simpa using countOccupiedSound_foldl_shift xs 0

/-! ### 10C. Geometric vs. Linear Page-Growth Allocation Bounds & Pool Conservation -/

/-- Cumulative bytes allocated across `k` linear `+P` reallocations starting from capacity `P`:
    `2P + 3P + ... + (k+1)P = P * (k * (k + 3) / 2)`. -/
def linearPageGrowAlloc (pageSize k : Nat) : Nat :=
  match k with
  | 0 => 0
  | n + 1 => linearPageGrowAlloc pageSize n + pageSize * (n + 2)

/-- Cumulative bytes allocated across `m` geometric `2×` doublings starting from capacity `P`:
    `2P + 4P + ... + 2^m * P = P * (2^(m + 1) - 2)`. -/
def geometricDoubleAlloc (pageSize m : Nat) : Nat :=
  match m with
  | 0 => 0
  | n + 1 => geometricDoubleAlloc pageSize n + pageSize * (2 ^ (n + 1))

private theorem linearPageGrowAlloc_closed (P k : Nat) :
    2 * linearPageGrowAlloc P k = P * (k * (k + 3)) := by
  induction k with
  | zero => simp [linearPageGrowAlloc]
  | succ n ih =>
    simp only [linearPageGrowAlloc]
    have h1 : 2 * (linearPageGrowAlloc P n + P * (n + 2)) =
              2 * linearPageGrowAlloc P n + 2 * (P * (n + 2)) := by omega
    rw [h1, ih]
    have hAlg : n * (n + 3) + 2 * (n + 2) = (n + 1) * (n + 1 + 3) := by
      have hL : n * (n + 3) = n * n + n * 3 := Nat.mul_add n n 3
      have hR : (n + 1) * (n + 1 + 3) = n * n + n * 4 + (n + 4) := by
        calc (n + 1) * (n + 1 + 3)
            = n * (n + 4) + 1 * (n + 4) := Nat.add_mul n 1 (n + 4)
          _ = (n * n + n * 4) + (n + 4) := by rw [Nat.mul_add, Nat.one_mul]
      rw [hL, hR]
      omega
    calc P * (n * (n + 3)) + 2 * (P * (n + 2))
        = P * (n * (n + 3)) + P * (2 * (n + 2)) := by
            congr 1; rw [← Nat.mul_assoc, Nat.mul_comm 2 P, Nat.mul_assoc]
      _ = P * (n * (n + 3) + 2 * (n + 2)) := by rw [← Nat.mul_add]
      _ = P * ((n + 1) * (n + 1 + 3)) := by rw [hAlg]

private theorem geometricDoubleAlloc_closed (P m : Nat) :
    geometricDoubleAlloc P m + 2 * P = P * (2 ^ (m + 1)) := by
  induction m with
  | zero =>
    simp [geometricDoubleAlloc]
    omega
  | succ n ih =>
    simp only [geometricDoubleAlloc]
    have hPow : 2 ^ (n + 2) = 2 ^ (n + 1) + 2 ^ (n + 1) := by
      rw [Nat.pow_succ]; omega
    calc geometricDoubleAlloc P n + P * 2 ^ (n + 1) + 2 * P
        = (geometricDoubleAlloc P n + 2 * P) + P * 2 ^ (n + 1) := by omega
      _ = P * 2 ^ (n + 1) + P * 2 ^ (n + 1) := by rw [ih]
      _ = P * (2 ^ (n + 1) + 2 ^ (n + 1)) := by rw [← Nat.mul_add]
      _ = P * 2 ^ (n + 2) := by rw [← hPow]

/-- **Theorem 68 (Quadratic Linear-Grow Allocation vs. Linear-Amortized Geometric Doubling)**:
    (a) For all `P, k`, `2 * linearPageGrowAlloc P k = P * (k * (k + 3))` (`= Θ(P · k²)`),
        whereas `geometricDoubleAlloc P m + 2 * P = P * 2^(m + 1)` (`< 2×` final capacity);
    (b) Concretely at `P = 4096` growing to `512 KB` (`k = 127` linear vs `m = 7` doublings),
        linear growth allocates `33,812,480` bytes vs geometric `1,040,384` bytes (>32× bloat). -/
theorem geometric_vs_linear_growth_allocation_bounds (P k m : Nat) :
    2 * linearPageGrowAlloc P k = P * (k * (k + 3)) ∧
    geometricDoubleAlloc P m + 2 * P = P * (2 ^ (m + 1)) ∧
    linearPageGrowAlloc 4096 127 = 33812480 ∧
    geometricDoubleAlloc 4096 7 = 1040384 := by
  have hLin : 2 * linearPageGrowAlloc 4096 127 = 2 * 33812480 := by
    rw [linearPageGrowAlloc_closed 4096 127]
  have hGeo : geometricDoubleAlloc 4096 7 + 2 * 4096 = 1040384 + 2 * 4096 := by
    rw [geometricDoubleAlloc_closed 4096 7]
  exact ⟨linearPageGrowAlloc_closed P k, geometricDoubleAlloc_closed P m,
    Nat.eq_of_mul_eq_mul_left (by decide : 0 < 2) hLin,
    Nat.add_right_cancel hGeo⟩

/-! ### 10D. Nested Speculative Loop Retry Exponential Explosion vs. Decoupled Convergence -/

/-- Recursive speculative-retry transform work for `K`-deep nested loops, each performing `r`
    retries by re-transforming the entire unoptimized inner body. -/
def nestedRetryWork (r K : Nat) : Nat := r ^ K

/-- Decoupled fixed-point analysis + single-pass transform work for `K`-deep nested loops. -/
def decoupledLoopWork (r K : Nat) : Nat := r * K

private theorem mul_lt_pow_of_ge_three (r : Nat) (hr : 2 ≤ r) : ∀ K, 3 ≤ K → r * K < r ^ K := by
  intro K
  induction K with
  | zero => intro h; omega
  | succ n ih =>
    intro hK
    by_cases hn3 : 3 ≤ n
    · have ih' := ih hn3
      have hStep : r * (n + 1) ≤ 2 * (r * n) := by
        rw [Nat.mul_add, Nat.mul_one]
        have hle : r ≤ r * n := Nat.le_mul_of_pos_right r (by omega)
        omega
      have hPow : r ^ (n + 1) = r ^ n * r := Nat.pow_succ r n
      have h2 : 2 * (r * n) < r ^ n * r := by
        have hMul : 2 * (r * n) < 2 * r ^ n := Nat.mul_lt_mul_of_pos_left ih' (by omega)
        have hR : 2 * r ^ n ≤ r * r ^ n := Nat.mul_le_mul_right (r ^ n) hr
        rw [Nat.mul_comm (r ^ n) r]
        omega
      rw [hPow]
      omega
    · have hn : n = 2 := by omega
      subst hn
      have hrr : 4 ≤ r * r := Nat.mul_le_mul hr hr
      have h3 : 3 < r * r := by omega
      have h1 : r * 3 < r * (r * r) := Nat.mul_lt_mul_of_pos_left h3 (by omega)
      have hPow3 : r ^ 3 = r * (r * r) := by
        simp [Nat.pow_succ, Nat.pow_zero, Nat.mul_comm]
      rw [hPow3]
      exact h1

/-- **Theorem 69 (Nested Loop Retry Exponential Blowup vs. Decoupled Linear Convergence)**:
    For every retry factor `r ≥ 2` and nesting depth `K ≥ 3`, decoupled fixed-point analysis
    (`r * K`) does strictly less work than recursive speculative body re-transformation (`r ^ K`),
    with concrete depth-7 witness `decoupledLoopWork 3 7 = 21 < 2187 = nestedRetryWork 3 7`. -/
theorem nested_retry_exponential_vs_decoupled_linear_work (r K : Nat) (hr : 2 ≤ r) (hK : 3 ≤ K) :
    decoupledLoopWork r K < nestedRetryWork r K ∧
    decoupledLoopWork 3 7 = 21 ∧
    nestedRetryWork 3 7 = 2187 := by
  exact ⟨mul_lt_pow_of_ge_three r hr K hK, by decide, by decide⟩

/-! ### 10E. Zero-Copy In-Place Loop BCE Decoupling & Memoized Specializer Selection -/

structure LoopBodyFeatures where
  hasLocalLet : Bool
  hasTypeAnnotation : Bool
  hasInductiveIndex : Bool
  deriving DecidableEq, Repr

/-- Coupled barrier (`apply-loop-copy-barrier` gating all of `specialize-loop-body`): rejects
    both peeling AND zero-copy in-place BCE whenever a local `let` or `@type` annotation appears. -/
def coupledBarrierEliminatesBounds (f : LoopBodyFeatures) : Bool :=
  f.hasInductiveIndex && !f.hasLocalLet && !f.hasTypeAnnotation

/-- Decoupled zero-copy in-place inductive BCE: requires only `hasInductiveIndex` (zero body
    duplication; local `let` and transparent `@type` annotations remain intact). -/
def decoupledInPlaceBceEliminatesBounds (f : LoopBodyFeatures) : Bool :=
  f.hasInductiveIndex

/-- **Theorem 70 (Zero-Copy Loop BCE Strictly Dominates Copy-Barrier-Coupled BCE)**:
    (a) For every loop body `f`, `coupledBarrierEliminatesBounds f = true → decoupledInPlaceBceEliminatesBounds f = true`;
    (b) On loops with a local `let` or `@type` annotation, coupled gating drops BCE to `false`
        while decoupled in-place BCE achieves `true` with zero code duplication. -/
theorem loop_copy_barrier_decouples_inplace_bce_from_peeling (f : LoopBodyFeatures) :
    (coupledBarrierEliminatesBounds f = true → decoupledInPlaceBceEliminatesBounds f = true) ∧
    coupledBarrierEliminatesBounds { hasLocalLet := true, hasTypeAnnotation := false, hasInductiveIndex := true } = false ∧
    decoupledInPlaceBceEliminatesBounds { hasLocalLet := true, hasTypeAnnotation := false, hasInductiveIndex := true } = true ∧
    coupledBarrierEliminatesBounds { hasLocalLet := false, hasTypeAnnotation := true, hasInductiveIndex := true } = false ∧
    decoupledInPlaceBceEliminatesBounds { hasLocalLet := false, hasTypeAnnotation := true, hasInductiveIndex := true } = true := by
  refine ⟨?_, by decide, by decide, by decide, by decide⟩
  cases f with
  | mk l t idx => cases l <;> cases t <;> cases idx <;> decide

/-- **Theorem 71 (Memoized Specializer Selection Strictly Reduces Per-Call Quadratic Cost)**:
    For `C ≥ 2` call sites and `m ≥ 4` visible specializers (or `C ≥ 3, m ≥ 3`), caching the
    call-site-invariant pairwise `prefer?` matrix (`m * (m - 1) + C * m`) performs strictly fewer
    domain comparisons than uncached per-call pairwise comparison (`C * (m * (m - 1))`). -/
theorem specializer_memo_reduces_quadratic_per_call_to_linear
    (C m : Nat) (hCm : (2 ≤ C ∧ 4 ≤ m) ∨ (3 ≤ C ∧ 3 ≤ m)) :
    m * (m - 1) + C * m < C * (m * (m - 1)) := by
  have hSplit : C * (m * (m - 1)) = m * (m - 1) + (C - 1) * (m * (m - 1)) := by
    have hCeq : C = 1 + (C - 1) := by omega
    calc C * (m * (m - 1))
        = (1 + (C - 1)) * (m * (m - 1)) := by rw [← hCeq]
      _ = 1 * (m * (m - 1)) + (C - 1) * (m * (m - 1)) := Nat.add_mul 1 (C - 1) (m * (m - 1))
      _ = m * (m - 1) + (C - 1) * (m * (m - 1)) := by rw [Nat.one_mul]
  rw [hSplit]
  have hStrict : C * m < (C - 1) * (m * (m - 1)) := by
    rcases hCm with ⟨hC, hm⟩ | ⟨hC, hm⟩
    · have hm1 : 3 ≤ m - 1 := by omega
      have hC3 : C < (C - 1) * 3 := by omega
      have h1 : C * m < ((C - 1) * 3) * m := Nat.mul_lt_mul_of_pos_right hC3 (by omega)
      have h2 : ((C - 1) * 3) * m ≤ (C - 1) * (m * (m - 1)) := by
        rw [Nat.mul_assoc, Nat.mul_comm m (m - 1)]
        exact Nat.mul_le_mul_left (C - 1) (Nat.mul_le_mul_right m hm1)
      omega
    · have hm1 : 2 ≤ m - 1 := by omega
      have hC2 : C < (C - 1) * 2 := by omega
      have h1 : C * m < ((C - 1) * 2) * m := Nat.mul_lt_mul_of_pos_right hC2 (by omega)
      have h2 : ((C - 1) * 2) * m ≤ (C - 1) * (m * (m - 1)) := by
        rw [Nat.mul_assoc, Nat.mul_comm m (m - 1)]
        exact Nat.mul_le_mul_left (C - 1) (Nat.mul_le_mul_right m hm1)
      omega
  omega

/-! ### 10F. `LeanPoo` Two-Step Contract Refinement Over Performance & Complexity Gates -/

structure PerfComplexityConfig where
  memoTableTotalAndNonDead : Bool
  foldAccumPreserved : Bool
  bufferGrowGeometricAndPoolSafe : Bool
  loopRetryDecoupled : Bool
  inPlaceBceDecoupled : Bool
  specializerPreferMemoized : Bool
  deriving DecidableEq, Repr

inductive PerfComplexityKey where
  | memoTableTotalAndNonDead
  | foldAccumPreserved
  | bufferGrowGeometricAndPoolSafe
  | loopRetryDecoupled
  | inPlaceBceDecoupled
  | specializerPreferMemoized
  deriving DecidableEq, Repr

inductive PerfComplexityIssue where
  | deadMemoOrMissingElseFallback
  | foldAccumulatorVoidCorruption
  | linearGrowOrPoolBufferLeak
  | exponentialNestedLoopRetry
  | copyBarrierBlocksInPlaceBce
  | quadraticUncachedSpecializerScan
  deriving DecidableEq, Repr

private def perfComplexityView : View PerfComplexityConfig PerfComplexityKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def basePerfComplexityContract :
    Contract PerfComplexityConfig PerfComplexityKey Unit PerfComplexityIssue where
  view := perfComplexityView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    (if cfg.memoTableTotalAndNonDead then [] else [.rejected path .deadMemoOrMissingElseFallback]) ++
    (if cfg.foldAccumPreserved then [] else [.rejected path .foldAccumulatorVoidCorruption]) ++
    (if cfg.bufferGrowGeometricAndPoolSafe then [] else [.rejected path .linearGrowOrPoolBufferLeak])
  validInventory := Or.inl rfl

def perfComplexityExtendedGates (cfg : PerfComplexityConfig) (path : List PerfComplexityKey) :
    List (Issue PerfComplexityKey PerfComplexityIssue) :=
  (if cfg.loopRetryDecoupled then [] else [.rejected path .exponentialNestedLoopRetry]) ++
  (if cfg.inPlaceBceDecoupled then [] else [.rejected path .copyBarrierBlocksInPlaceBce]) ++
  (if cfg.specializerPreferMemoized then [] else [.rejected path .quadraticUncachedSpecializerScan])

/-- **Theorem 72 (`LeanPoo` 2-Step Refinement Preserves All Performance & Complexity Rejections)**:
    Layering compiler complexity gates (`perfComplexityExtendedGates`) and any downstream host
    extension monotonically preserves every rejection from `basePerfComplexityContract`. -/
theorem performanceComplexityContract_preserves_rejection
    (hostAuditExt : PerfComplexityConfig → List PerfComplexityKey →
      List (Issue PerfComplexityKey PerfComplexityIssue))
    (cfg : PerfComplexityConfig) (path : List PerfComplexityKey)
    (hRej : diagnose basePerfComplexityContract cfg path ≠ []) :
    diagnose (refine (refine basePerfComplexityContract perfComplexityExtendedGates) hostAuditExt) cfg path ≠ [] :=
  refine_two_step_preserves_rejection basePerfComplexityContract perfComplexityExtendedGates hostAuditExt cfg path hRej

end PerformanceAndComplexityInvariants

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
