/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

namespace DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness

/-! ## Section 6: Negative-Cache Diagnostics, SSXI Sentinels, Nested Method Collection & Dual-Catalog Coherence -/

section RoundFourSoundness

/-- Models negative-lookup memoization for runtime interface casts.
    On a cold miss, strict `cast` reports the structured missing-method diagnostic; on a cached
    negative hit, diagnostic parity holds iff non-strict `try-cast` needs no diagnostic, OR the
    negative cache stores the structured failure cause, OR strict `cast` invokes the diagnostic path. -/
structure NegativeCachePolicy where
  isStrictCast : Bool
  cacheStoresReason : Bool
  recomputesOnStrictHit : Bool
  deriving DecidableEq, Repr

def negativeCachePreservesDiagnostic (p : NegativeCachePolicy) : Bool :=
  !p.isStrictCast || p.cacheStoresReason || p.recomputesOnStrictHit

/-- **Theorem 21 (Negative-Cache Diagnostic Parity)**:
    A negative-lookup cache preserves first-miss failure diagnostics iff either the caller
    is non-strict (`try-cast`), the cache retains structured failure metadata, or strict
    `cast` recomputes/recovers the failure diagnostic on hit. -/
theorem negative_cache_preserves_diagnostic_iff (p : NegativeCachePolicy) :
    negativeCachePreservesDiagnostic p = true ↔
      (p.isStrictCast = true →
        p.cacheStoresReason = true ∨ p.recomputesOnStrictHit = true) := by
  cases p with
  | mk strict stored recomp =>
    cases strict <;> cases stored <;> cases recomp <;>
      simp [negativeCachePreservesDiagnostic]

/-- **Theorem 22 (Countermodel — Bare `#!void` Sentinel Erasure)**:
    Caching only an opaque sentinel (`cacheStoresReason = false`) while bypassing
    `do-prototype` on strict `cast` (`recomputesOnStrictHit = false`) ALWAYS violates
    diagnostic parity. -/
theorem sentinel_negative_cache_drops_diagnostic_on_strict_cast :
    negativeCachePreservesDiagnostic
      { isStrictCast := true, cacheStoresReason := false, recomputesOnStrictHit := false } = false := by
  rfl

/-- Models SSXI builtin return-type soundness:
    a primitive whose runtime semantics may yield `#f` or `#!eof` may only have its
    result predicate folded away at `-O1` when the SSXI contract widens to `nullable`/`t::t`. -/
structure SsxiReturnContract where
  runtimeMayReturnSentinel : Bool
  ssxiIncludesSentinel : Bool
  deriving DecidableEq, Repr

def ssxiReturnSound (c : SsxiReturnContract) : Bool :=
  !c.runtimeMayReturnSentinel || c.ssxiIncludesSentinel

/-- **Theorem 23 (SSXI Sentinel Return-Type Soundness)**:
    Optimizing `-O1` predicate elimination on a builtin call preserves `-O0` semantics
    iff every runtime `#f`/`#!eof` sentinel is admitted by the SSXI return declaration. -/
theorem ssxi_return_sound_iff (c : SsxiReturnContract) :
    ssxiReturnSound c = true ↔
      (c.runtimeMayReturnSentinel = true → c.ssxiIncludesSentinel = true) := by
  cases c with
  | mk maySent inclSent =>
    cases maySent <;> cases inclSent <;> simp [ssxiReturnSound]

/-- **Theorem 24 (Countermodel — Non-Nullable Sentinel Return Declaration)**:
    Declaring a strictly non-nullable return (`ssxiIncludesSentinel = false`) on a
    `#f`/`#!eof`-returning primitive ALWAYS breaks `-O1` predicate folding soundness. -/
theorem non_nullable_ssxi_sentinel_countermodel :
    ssxiReturnSound { runtimeMayReturnSentinel := true, ssxiIncludesSentinel := false } = false := by
  rfl

/-- Models module-level vs. nested `bind-method!` / `bind-class-initializer!` collection
    and two-pass collector idempotency. -/
structure MethodCollectionPolicy where
  hasNestedRegistration : Bool
  nestedMarksRebindable : Bool
  twoPassPreservesName : Bool
  deriving DecidableEq, Repr

def devirtualizationSafe (p : MethodCollectionPolicy) : Bool :=
  (!p.hasNestedRegistration || p.nestedMarksRebindable) && p.twoPassPreservesName

/-- **Theorem 25 (Nested Method Registration Invalidation & Idempotency)**:
    Constructor/method devirtualization across the two-pass collector is sound and free
    of spurious duplicate-method errors iff every nested `bind-method!`/`bind-class-initializer!`
    inside `let`/`when`/`lambda` poisons `(owner, selector)` as rebindable (`[name]`) AND
    re-running top-level collection preserves the recorded implementation name. -/
theorem nested_method_devirt_sound_iff (p : MethodCollectionPolicy) :
    devirtualizationSafe p = true ↔
      ((p.hasNestedRegistration = true → p.nestedMarksRebindable = true) ∧
       p.twoPassPreservesName = true) := by
  cases p with
  | mk hasN marksR presN =>
    cases hasN <;> cases marksR <;> cases presN <;> simp [devirtualizationSafe]

/-- **Theorem 26 (Countermodel — `default: ignore` Stale Devirtualization)**:
    Ignoring nested registrations (`nestedMarksRebindable = false`) when a `let`/`when`/`def`
    calls `bind-method!` ALWAYS allows `-O1` to devirtualize to a stale initializer. -/
theorem default_ignore_nested_bind_method_countermodel :
    devirtualizationSafe
      { hasNestedRegistration := true, nestedMarksRebindable := false, twoPassPreservesName := true } = false := by
  rfl

/-- Models dual-catalog predicate coherence:
    the expander contract guard must be at least as strong as the optimizer's
    type-descriptor predicate, and the emitted guard predicate must be bound at runtime. -/
structure DualCatalogEntry where
  predicateBoundAtRuntime : Bool
  expanderAdmits : Bool
  optimizerPredicateHolds : Bool
  deriving DecidableEq, Repr

def dualCatalogCoherent (e : DualCatalogEntry) : Bool :=
  e.predicateBoundAtRuntime && (!e.expanderAdmits || e.optimizerPredicateHolds)

/-- **Theorem 27 (Split-Brain System Class Catalog Coherence)**:
    Constant-folding the optimizer's predicate after an entry check is sound iff
    the entry predicate is bound at runtime and every value it admits satisfies the
    optimizer predicate (`expanderAdmits → optimizerPredicateHolds`). -/
theorem dual_catalog_coherent_iff (e : DualCatalogEntry) :
    dualCatalogCoherent e = true ↔
      e.predicateBoundAtRuntime = true ∧
      (e.expanderAdmits = true → e.optimizerPredicateHolds = true) := by
  cases e with
  | mk bound exp opt =>
    cases bound <;> cases exp <;> cases opt <;> simp [dualCatalogCoherent]

/-- **Theorem 28 (Countermodels — Broader Entry Predicate & Unbound Predicate)**:
    (a) `expanderAdmits = true` with `optimizerPredicateHolds = false` violates coherence;
    (b) an unbound entry predicate (`predicateBoundAtRuntime = false`) violates coherence unconditionally. -/
theorem sequence_box_and_unbound_dssl_countermodels :
    dualCatalogCoherent { predicateBoundAtRuntime := true, expanderAdmits := true, optimizerPredicateHolds := false } = false ∧
    dualCatalogCoherent { predicateBoundAtRuntime := false, expanderAdmits := false, optimizerPredicateHolds := false } = false := by
  exact ⟨rfl, rfl⟩

end RoundFourSoundness

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
