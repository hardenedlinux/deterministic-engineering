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

/-! ## Section 8: Cross-Entry Negative-Cache Poisoning, Allocator System-Class Rejection, Single-Fetch Reflective Lookup & Overflow/Complexity Bounds -/

section RuntimeBoundaryAndComplexityInvariants

/-! ### 8.1 Cross-Entry-Point Negative-Cache Poisoning (`predicate` / `try-cast` → `strict-cast`) -/

structure SharedNegativeCacheState where
  poisonedByNonStrict : Bool
  cacheStoresReason : Bool
  strictRecomputesOnSentinel : Bool
  deriving DecidableEq, Repr

/-- Even a *first-ever* strict `cast` preserves missing-method diagnostics after a
    non-strict `predicate` or `try-cast` populates a shared negative cache iff either
    the cache stores structured failure reasons OR strict `cast` recomputes on sentinel hit. -/
def strictCastAfterNonStrictPreservesDiagnostic (s : SharedNegativeCacheState) : Bool :=
  !s.poisonedByNonStrict || s.cacheStoresReason || s.strictRecomputesOnSentinel

/-- **Theorem 41 (Cross-Entry Negative-Cache Diagnostic Parity)**:
    Exact sound and complete characterization for shared negative caches across
    non-strict (`predicate`/`try-cast`) and strict (`cast`) entry points. -/
theorem cross_entry_negative_cache_sound_iff (s : SharedNegativeCacheState) :
    strictCastAfterNonStrictPreservesDiagnostic s = true ↔
      (s.poisonedByNonStrict = true →
        s.cacheStoresReason = true ∨ s.strictRecomputesOnSentinel = true) := by
  cases s with
  | mk pois stored recomp =>
    cases pois <;> cases stored <;> cases recomp <;>
      simp [strictCastAfterNonStrictPreservesDiagnostic]

/-- **Theorem 42 (Countermodel — Predicate Poisoning of First Strict Cast)**:
    A non-strict predicate writing bare `#!void` (`cacheStoresReason = false`) poisons
    a subsequent first-ever strict `cast` when `strictRecomputesOnSentinel = false`. -/
theorem predicate_poisoning_drops_first_strict_cast_diagnostic :
    strictCastAfterNonStrictPreservesDiagnostic
      { poisonedByNonStrict := true, cacheStoresReason := false, strictRecomputesOnSentinel := false } = false := by
  rfl

/-! ### 8.2 Safe/Unsafe Allocator Split, System-Class Rejection & Static Fixed-Layout Lowering -/

structure AllocatorBoundary where
  isPublicApi : Bool
  isInstantiableClass : Bool
  hasFixedStaticLayout : Bool
  runtimeChecksEnforced : Bool
  deriving DecidableEq, Repr

/-- Public allocator (`new-instance`) must reject non-instantiable system classes and
    either lower statically via fixed layout (`-O1` `##structure`) or retain runtime checks;
    explicitly unchecked internal primitives (`__make-object`, `isPublicApi = false`) shift
    the layout proof obligation to verified internal callers. -/
def allocatorBoundarySound (a : AllocatorBoundary) : Bool :=
  !a.isPublicApi || (a.isInstantiableClass && (a.hasFixedStaticLayout || a.runtimeChecksEnforced))

/-- **Theorem 43 (Safe/Unsafe Allocator Boundary & System-Class Rejection)**:
    Exact characterization of zero-cost public/internal allocator soundness. -/
theorem allocator_boundary_sound_iff (a : AllocatorBoundary) :
    allocatorBoundarySound a = true ↔
      (a.isPublicApi = true →
        a.isInstantiableClass = true ∧
        (a.hasFixedStaticLayout = true ∨ a.runtimeChecksEnforced = true)) := by
  cases a with
  | mk pub inst fixed chk =>
    cases pub <;> cases inst <;> cases fixed <;> cases chk <;>
      simp [allocatorBoundarySound]

/-- **Theorem 44 (Countermodels — System-Class Instantiation & Unchecked Dynamic Public Alloc)**:
    Both (a) instantiating a non-instantiable system class and (b) omitting runtime checks
    on a dynamic public allocation violate allocator boundary soundness. -/
theorem system_class_or_unchecked_dynamic_public_alloc_unsound :
    allocatorBoundarySound { isPublicApi := true, isInstantiableClass := false, hasFixedStaticLayout := true, runtimeChecksEnforced := true } = false ∧
    allocatorBoundarySound { isPublicApi := true, isInstantiableClass := true, hasFixedStaticLayout := false, runtimeChecksEnforced := false } = false := by
  exact ⟨rfl, rfl⟩

/-! ### 8.3 Single-Read Descriptor Reuse & Actual-Runtime-Class Reflective Slot Lookup -/

structure ReflectiveLookupState where
  receiverValid : Bool
  singleDescriptorFetch : Bool
  resolvedOnActualClass : Bool
  slotOffsetFound : Bool
  deriving DecidableEq, Repr

def reflectiveLookupSound (r : ReflectiveLookupState) : Bool :=
  r.receiverValid && r.singleDescriptorFetch && r.resolvedOnActualClass && r.slotOffsetFound

/-- **Theorem 45 (Single-Fetch Actual-Class Reflective Lookup Soundness)**:
    Reflective slot lookup/mutation (`class-slot-ref`/`class-slot-set!`) prevents
    descriptor-mismatch double-reads, preserves subclass-only slot visibility via base-class
    calls, and blocks `#f`-offset OOB access iff all four invariants hold. -/
theorem reflective_single_fetch_actual_class_iff (r : ReflectiveLookupState) :
    reflectiveLookupSound r = true ↔
      r.receiverValid = true ∧
      r.singleDescriptorFetch = true ∧
      r.resolvedOnActualClass = true ∧
      r.slotOffsetFound = true := by
  cases r with
  | mk rv sf ac ofd =>
    cases rv <;> cases sf <;> cases ac <;> cases ofd <;>
      simp [reflectiveLookupSound]

/-! ### 8.4 Overflow-Bounded Container Growth & $O(N)$ vs $O(N^2)$ Hash-Collision Complexity Oracle -/

/-- Overflow-safe container growth: guarantees strict progress (`sz1 < cap`) and checks
    against `maxFixnum` so capacity doubling/1.5x growth cannot wrap around. -/
def checkedGrowCapacity (len sz1 maxFixnum : Nat) : Option Nat :=
  let target := max (sz1 + 1) (len + len / 2)
  if target ≤ maxFixnum then some target else none

/-- **Theorem 46 (Universal Strict Growth Progress & Fixnum Overflow Bound)**:
    Whenever `checkedGrowCapacity len sz1 maxFixnum = some cap`, BOTH strict progress
    (`sz1 < cap`) AND overflow safety (`cap ≤ maxFixnum`) hold for all `len, sz1, maxFixnum`. -/
theorem checked_grow_capacity_progress_and_no_overflow
    (len sz1 maxFixnum cap : Nat)
    (hGrow : checkedGrowCapacity len sz1 maxFixnum = some cap) :
    sz1 < cap ∧ cap ≤ maxFixnum := by
  unfold checkedGrowCapacity at hGrow
  dsimp only at hGrow
  split at hGrow
  · rename_i hLe
    injection hGrow with hEq
    subst hEq
    exact ⟨by omega, hLe⟩
  · contradiction

/-- Exact number of key equality comparisons for `n` distinct lookups in a 100%-colliding
    hash bucket (`1 + 2 + ... + n = n * (n + 1) / 2`). -/
def triangleSum : Nat → Nat
  | 0 => 0
  | n + 1 => triangleSum n + (n + 1)

private theorem two_mul_triangleSum (n : Nat) :
    2 * triangleSum n = n * (n + 1) := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [triangleSum]
    have h1 : 2 * (triangleSum k + (k + 1)) = 2 * triangleSum k + 2 * (k + 1) := by omega
    rw [h1, ih]
    have h2 : (k + 1) * (k + 1 + 1) = k * (k + 1) + 2 * (k + 1) := by
      rw [Nat.add_mul, Nat.mul_add, Nat.mul_add]
      omega
    omega

/-- **Theorem 47 (Universal Quadratic Collision Excess & 512-Key Empirical Witness)**:
    (a) For every `n ≥ 2`, 100% hash collision strictly exceeds linear `O(n)` lookup cost (`n < triangleSum n`);
    (b) For `n = 512`, `triangleSum 512 = 131328` (256x+ worse than 512 linear comparisons). -/
theorem collision_quadratic_exceeds_linear_bound :
    (∀ n : Nat, 2 ≤ n → n < triangleSum n) ∧
    triangleSum 512 = 131328 := by
  refine ⟨?_, ?_⟩
  · intro n hGe
    induction n with
    | zero => omega
    | succ k ih =>
      cases k with
      | zero => omega
      | succ m =>
        cases m with
        | zero => decide
        | succ p =>
          have hPrev : p + 2 < triangleSum (p + 2) := ih (by omega)
          simp only [triangleSum]
          omega
  · have h512 := two_mul_triangleSum 512
    omega

/-! ### 8.5 Unified `LeanPoo.Functional.ObjectContract` 2-Step Refinement Over Runtime Boundary Invariants -/

structure RuntimeBoundaryConfig where
  crossEntryNegativeCacheSafe : Bool
  allocatorBoundarySafe : Bool
  reflectiveSingleFetchSafe : Bool
  growthOverflowAndHashLinearSafe : Bool
  deriving DecidableEq, Repr

inductive RuntimeBoundaryKey where
  | crossEntryNegativeCacheSafe
  | allocatorBoundarySafe
  | reflectiveSingleFetchSafe
  | growthOverflowAndHashLinearSafe
  deriving DecidableEq, Repr

inductive RuntimeBoundaryIssue where
  | crossEntryNegativeCachePoisoned
  | unsafePublicAllocatorOrSystemClass
  | reflectiveLookupDescriptorOrOffsetUnsafe
  | containerGrowthOverflowOrQuadraticHash
  deriving DecidableEq, Repr

private def runtimeBoundaryView : View RuntimeBoundaryConfig RuntimeBoundaryKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def baseRuntimeBoundaryContract :
    Contract RuntimeBoundaryConfig RuntimeBoundaryKey Unit RuntimeBoundaryIssue where
  view := runtimeBoundaryView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    (if cfg.crossEntryNegativeCacheSafe then [] else [.rejected path .crossEntryNegativeCachePoisoned]) ++
    (if cfg.allocatorBoundarySafe then [] else [.rejected path .unsafePublicAllocatorOrSystemClass])
  validInventory := Or.inl rfl

def runtimeBoundaryExtendedGates (cfg : RuntimeBoundaryConfig) (path : List RuntimeBoundaryKey) :
    List (Issue RuntimeBoundaryKey RuntimeBoundaryIssue) :=
  (if cfg.reflectiveSingleFetchSafe then [] else [.rejected path .reflectiveLookupDescriptorOrOffsetUnsafe]) ++
  (if cfg.growthOverflowAndHashLinearSafe then [] else [.rejected path .containerGrowthOverflowOrQuadraticHash])

/-- **Theorem 48 (`LeanPoo` 2-Step Refinement Preserves All Runtime Boundary Rejections)**:
    Layering reflective single-fetch + overflow/complexity bounds AND any downstream
    Aitia/Marlin host policy extension monotonically preserves every rejection from
    `baseRuntimeBoundaryContract`. -/
theorem runtimeBoundaryContract_preserves_rejection
    (hostAuditExt : RuntimeBoundaryConfig → List RuntimeBoundaryKey →
      List (Issue RuntimeBoundaryKey RuntimeBoundaryIssue))
    (cfg : RuntimeBoundaryConfig) (path : List RuntimeBoundaryKey)
    (hRej : diagnose baseRuntimeBoundaryContract cfg path ≠ []) :
    diagnose (refine (refine baseRuntimeBoundaryContract runtimeBoundaryExtendedGates) hostAuditExt) cfg path ≠ [] :=
  refine_two_step_preserves_rejection baseRuntimeBoundaryContract runtimeBoundaryExtendedGates hostAuditExt cfg path hRej

end RuntimeBoundaryAndComplexityInvariants

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
