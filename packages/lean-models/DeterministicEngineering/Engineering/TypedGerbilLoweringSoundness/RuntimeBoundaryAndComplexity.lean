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
  bufferCacheMinCapAndFixnumSafe : Bool
  deriving DecidableEq, Repr

inductive RuntimeBoundaryKey where
  | crossEntryNegativeCacheSafe
  | allocatorBoundarySafe
  | reflectiveSingleFetchSafe
  | growthOverflowAndHashLinearSafe
  | bufferCacheMinCapAndFixnumSafe
  deriving DecidableEq, Repr

inductive RuntimeBoundaryIssue where
  | crossEntryNegativeCachePoisoned
  | unsafePublicAllocatorOrSystemClass
  | reflectiveLookupDescriptorOrOffsetUnsafe
  | containerGrowthOverflowOrQuadraticHash
  | bufferCacheBucketMismatchOrFixnumOverflow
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
  (if cfg.growthOverflowAndHashLinearSafe then [] else [.rejected path .containerGrowthOverflowOrQuadraticHash]) ++
  (if cfg.bufferCacheMinCapAndFixnumSafe then [] else [.rejected path .bufferCacheBucketMismatchOrFixnumOverflow])

/-- **Theorem 48 (`LeanPoo` 2-Step Refinement Preserves All Runtime Boundary Rejections)**:
    Layering reflective single-fetch + overflow/complexity + buffer-cache bucket bounds AND
    any downstream Aitia/Marlin host policy extension monotonically preserves every rejection
    from `baseRuntimeBoundaryContract`. -/
theorem runtimeBoundaryContract_preserves_rejection
    (hostAuditExt : RuntimeBoundaryConfig → List RuntimeBoundaryKey →
      List (Issue RuntimeBoundaryKey RuntimeBoundaryIssue))
    (cfg : RuntimeBoundaryConfig) (path : List RuntimeBoundaryKey)
    (hRej : diagnose baseRuntimeBoundaryContract cfg path ≠ []) :
    diagnose (refine (refine baseRuntimeBoundaryContract runtimeBoundaryExtendedGates) hostAuditExt) cfg path ≠ [] :=
  refine_two_step_preserves_rejection baseRuntimeBoundaryContract runtimeBoundaryExtendedGates hostAuditExt cfg path hRej

/-! ### 8.6 Power-of-Two Buffer Cache Ceiling/Floor Bucket Fixed-Point & Fixnum-Boundary Safety -/

/-- Exact Scheme `integer-length` on nonnegative integers: `0 ↦ 0`, `(n > 0) ↦ ⌊log₂ n⌋ + 1`. -/
def natBitLen (n : Nat) : Nat :=
  if n = 0 then 0 else Nat.log2 n + 1

/-- Ceiling power-of-two bucket queried by `buffer-cache.get`: `⌈log₂ n⌉ = integer-length (n - 1)`. -/
def ceilPow2Bucket (n : Nat) : Nat :=
  natBitLen (n - 1)

/-- Floor power-of-two bucket populated by `buffer-cache.put!`: `⌊log₂ L⌋ = integer-length L - 1`. -/
def floorPow2Bucket (L : Nat) : Nat :=
  natBitLen L - 1

/-- Architecture-independent cold-miss allocation size for positive fixnum width `W`
    (`maxPow2Bucket = W - 1`, e.g. `59` on 64-bit Gambit and `28` on 32-bit Gambit):
    rounds up to `2 ^ ceilPow2Bucket n` iff representable without fixnum shift overflow,
    otherwise falls back to `n`. -/
def bufferCacheAllocSize (maxPow2Bucket n : Nat) : Nat :=
  if n = 0 then 0
  else
    let b := ceilPow2Bucket n
    if b ≤ maxPow2Bucket then 2 ^ b else n

private theorem natBitLen_pow2 (k : Nat) : natBitLen (2 ^ k) = k + 1 := by
  have hPos : 2 ^ k ≠ 0 := Nat.ne_of_gt (Nat.two_pow_pos k)
  unfold natBitLen
  simp only [hPos, ↓reduceIte]
  have hGe : k ≤ Nat.log2 (2 ^ k) := (Nat.le_log2 hPos).2 (Nat.le_refl _)
  have hLt : Nat.log2 (2 ^ k) < k + 1 :=
    (Nat.log2_lt hPos).2 (by rw [Nat.pow_succ]; have := Nat.two_pow_pos k; omega)
  omega

private theorem le_two_pow_ceilPow2Bucket (n : Nat) (hPos : 1 ≤ n) :
    n ≤ 2 ^ ceilPow2Bucket n := by
  unfold ceilPow2Bucket natBitLen
  by_cases h1 : n - 1 = 0
  · simp only [h1, ↓reduceIte]; omega
  · simp only [h1, ↓reduceIte]
    have hLt : n - 1 < 2 ^ (Nat.log2 (n - 1) + 1) := (Nat.log2_lt h1).1 (Nat.lt_succ_self _)
    omega

private theorem two_pow_ceilPow2Bucket_lt_two_mul (n : Nat) (hPos : 1 ≤ n) :
    2 ^ ceilPow2Bucket n < 2 * n := by
  unfold ceilPow2Bucket natBitLen
  by_cases h1 : n - 1 = 0
  · simp only [h1, ↓reduceIte]; omega
  · simp only [h1, ↓reduceIte]
    have hLe : 2 ^ Nat.log2 (n - 1) ≤ n - 1 := (Nat.le_log2 h1).1 (Nat.le_refl _)
    rw [Nat.pow_succ]
    omega

private theorem ceilPow2Bucket_le_of_le_pow2 (n k : Nat) (hLe : n ≤ 2 ^ k) :
    ceilPow2Bucket n ≤ k := by
  unfold ceilPow2Bucket natBitLen
  by_cases h1 : n - 1 = 0
  · simp only [h1, ↓reduceIte]; exact Nat.zero_le k
  · simp only [h1, ↓reduceIte]
    have hLt : n - 1 < 2 ^ k := by omega
    have hLogLt : Nat.log2 (n - 1) < k := (Nat.log2_lt h1).2 hLt
    omega

/-- **Theorem 63 (Minimum-Capacity Contract, `< 2×` Overhead & Zero Fixnum Overflow)**:
    For every fixnum bit-width `W ≥ 2` (covering 32-bit `W = 29`, 64-bit `W = 60`, and arbitrary `W`)
    and every positive fixnum `1 ≤ n < 2 ^ W`:
    (a) `n ≤ bufferCacheAllocSize (W - 1) n` (never undersized);
    (b) `bufferCacheAllocSize (W - 1) n < 2 ^ W` (never overflows fixnum);
    (c) whenever `n ≤ 2 ^ (W - 1)`, `bufferCacheAllocSize (W - 1) n = 2 ^ ceilPow2Bucket n < 2 * n`. -/
theorem buffer_cache_alloc_min_cap_and_no_overflow
    (W n : Nat) (hW : 2 ≤ W) (hPos : 1 ≤ n) (hFix : n < 2 ^ W) :
    n ≤ bufferCacheAllocSize (W - 1) n ∧
    bufferCacheAllocSize (W - 1) n < 2 ^ W ∧
    (n ≤ 2 ^ (W - 1) →
      bufferCacheAllocSize (W - 1) n = 2 ^ ceilPow2Bucket n ∧
      bufferCacheAllocSize (W - 1) n < 2 * n) := by
  have hNz : n ≠ 0 := by omega
  unfold bufferCacheAllocSize
  simp only [hNz, ↓reduceIte]
  refine ⟨?_, ?_, ?_⟩
  · split
    · exact le_two_pow_ceilPow2Bucket n hPos
    · exact Nat.le_refl n
  · split
    · rename_i hB
      have hPowLe : 2 ^ ceilPow2Bucket n ≤ 2 ^ (W - 1) := Nat.pow_le_pow_right (by decide) hB
      have hPowLt : 2 ^ (W - 1) < 2 ^ W := Nat.pow_lt_pow_right (by decide) (by omega)
      omega
    · exact hFix
  · intro hLePow
    have hB : ceilPow2Bucket n ≤ W - 1 := ceilPow2Bucket_le_of_le_pow2 n (W - 1) hLePow
    refine ⟨?_, ?_⟩
    · simp only [hB, ↓reduceIte]
    · simp only [hB, ↓reduceIte]
      exact two_pow_ceilPow2Bucket_lt_two_mul n hPos

/-- **Theorem 64 (Cold-Miss Round-Trip Fixed Point & Zero-Shrink Reuse)**:
    For every representable request `1 ≤ n ≤ 2 ^ (W - 1)`, allocating `L = bufferCacheAllocSize (W - 1) n`
    on a cold miss guarantees:
    (a) `floorPow2Bucket L = ceilPow2Bucket n` (returning `L` unchanged hits the exact bucket queried by `get n`);
    (b) `L = 2 ^ floorPow2Bucket L` (zero `u8vector-shrink!` on `put!`).
    Conversely, exact-size allocation on `n = 13` misses its own bucket (`floor = 3 ≠ 4 = ceil`) and shrinks to `8`. -/
theorem buffer_cache_cold_miss_roundtrip_fixed_point
    (W n : Nat) (hPos : 1 ≤ n) (hLePow : n ≤ 2 ^ (W - 1)) :
    let L := bufferCacheAllocSize (W - 1) n
    floorPow2Bucket L = ceilPow2Bucket n ∧
    L = 2 ^ floorPow2Bucket L ∧
    (floorPow2Bucket 13 = 3 ∧ ceilPow2Bucket 13 = 4 ∧ 2 ^ floorPow2Bucket 13 = 8) := by
  have hNz : n ≠ 0 := by omega
  have hB : ceilPow2Bucket n ≤ W - 1 := ceilPow2Bucket_le_of_le_pow2 n (W - 1) hLePow
  have hL : bufferCacheAllocSize (W - 1) n = 2 ^ ceilPow2Bucket n := by
    unfold bufferCacheAllocSize
    simp only [hNz, hB, ↓reduceIte]
  have hFloor : floorPow2Bucket (2 ^ ceilPow2Bucket n) = ceilPow2Bucket n := by
    unfold floorPow2Bucket
    rw [natBitLen_pow2]
    omega
  refine ⟨?_, ?_, by decide⟩
  · show floorPow2Bucket (bufferCacheAllocSize (W - 1) n) = ceilPow2Bucket n
    rw [hL, hFloor]
  · show bufferCacheAllocSize (W - 1) n = 2 ^ floorPow2Bucket (bufferCacheAllocSize (W - 1) n)
    rw [hL, hFloor]

/-- **Theorem 65 (Odd External Buffer Safety & Architecture-Independent Fixnum-Boundary Fallback)**:
    (a) Returning any external buffer of length `m ≥ 1` into floor bucket `b = floorPow2Bucket m`
        shrinks it to `2 ^ b ≤ m`, and if `get n` hits bucket `b` (`ceilPow2Bucket n = b`), then
        `n ≤ 2 ^ b` (never hands out an undersized buffer);
    (b) At both 64-bit (`W = 60`) and 32-bit (`W = 29`) boundaries, requests above `2 ^ (W - 1)`
        satisfy `ceilPow2Bucket n = W > W - 1` and fall back to exact `n` without shift overflow. -/
theorem buffer_cache_odd_external_safe_and_boundary_fallback
    (m n : Nat) (hm : 1 ≤ m) (hn : 1 ≤ n) :
    (2 ^ floorPow2Bucket m ≤ m) ∧
    (ceilPow2Bucket n = floorPow2Bucket m → n ≤ 2 ^ floorPow2Bucket m) ∧
    (bufferCacheAllocSize 59 (2 ^ 59 + 1) = 2 ^ 59 + 1 ∧
     bufferCacheAllocSize 59 (2 ^ 60 - 1) = 2 ^ 60 - 1 ∧
     bufferCacheAllocSize 28 (2 ^ 28 + 1) = 2 ^ 28 + 1 ∧
     bufferCacheAllocSize 28 (2 ^ 29 - 1) = 2 ^ 29 - 1) := by
  refine ⟨?_, ?_, ?_⟩
  · unfold floorPow2Bucket natBitLen
    have hmNz : m ≠ 0 := by omega
    simp only [hmNz, ↓reduceIte, Nat.add_sub_cancel]
    exact (Nat.le_log2 hmNz).1 (Nat.le_refl _)
  · intro hEq
    rw [← hEq]
    exact le_two_pow_ceilPow2Bucket n hn
  · have h64a : ¬ (ceilPow2Bucket (2 ^ 59 + 1) ≤ 59) := by
      unfold ceilPow2Bucket natBitLen
      have hSub : 2 ^ 59 + 1 - 1 = 2 ^ 59 := by omega
      rw [hSub]
      have hLen := natBitLen_pow2 59
      unfold natBitLen at hLen
      have hNz : 2 ^ 59 ≠ 0 := Nat.ne_of_gt (Nat.two_pow_pos 59)
      simp only [hNz, ↓reduceIte] at hLen ⊢
      omega
    have h64b : ¬ (ceilPow2Bucket (2 ^ 60 - 1) ≤ 59) := by
      unfold ceilPow2Bucket natBitLen
      have hSub : 2 ^ 60 - 1 - 1 ≠ 0 := by omega
      simp only [hSub, ↓reduceIte]
      have hGe : 59 ≤ Nat.log2 (2 ^ 60 - 1 - 1) :=
        (Nat.le_log2 hSub).2 (by decide)
      omega
    have h32a : ¬ (ceilPow2Bucket (2 ^ 28 + 1) ≤ 28) := by
      unfold ceilPow2Bucket natBitLen
      have hSub : 2 ^ 28 + 1 - 1 = 2 ^ 28 := by omega
      rw [hSub]
      have hLen := natBitLen_pow2 28
      unfold natBitLen at hLen
      have hNz : 2 ^ 28 ≠ 0 := Nat.ne_of_gt (Nat.two_pow_pos 28)
      simp only [hNz, ↓reduceIte] at hLen ⊢
      omega
    have h32b : ¬ (ceilPow2Bucket (2 ^ 29 - 1) ≤ 28) := by
      unfold ceilPow2Bucket natBitLen
      have hSub : 2 ^ 29 - 1 - 1 ≠ 0 := by omega
      simp only [hSub, ↓reduceIte]
      have hGe : 28 ≤ Nat.log2 (2 ^ 29 - 1 - 1) :=
        (Nat.le_log2 hSub).2 (by decide)
      omega
    unfold bufferCacheAllocSize
    refine ⟨?_, ?_, ?_, ?_⟩
    · have hNz : 2 ^ 59 + 1 ≠ 0 := by omega
      simp only [hNz, h64a, ↓reduceIte]
    · have hNz : 2 ^ 60 - 1 ≠ 0 := by decide
      simp only [hNz, h64b, ↓reduceIte]
    · have hNz : 2 ^ 28 + 1 ≠ 0 := by omega
      simp only [hNz, h32a, ↓reduceIte]
    · have hNz : 2 ^ 29 - 1 ≠ 0 := by decide
      simp only [hNz, h32b, ↓reduceIte]

end RuntimeBoundaryAndComplexityInvariants

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
