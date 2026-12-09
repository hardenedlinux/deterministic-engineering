/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement
import LeanPoo.Proof.Reuse
import DeterministicEngineering.Core.Transport

/-!
# Typed Gerbil Unchecked Lowering, Footprint Transport & Aeneas TCB Soundness

Built strictly on **Lean 4 core + `LeanPoo`** (ZERO Mathlib, ZERO Cedar dependency).
Formalizes the structural isomorphism between:
- **Aeneas** (`rustc MIR -> Charon LLBC -> OCaml -> Lean 4`), where compiler-checked
  ownership/borrowing invariants form the TCB for pure functional Lean 4 verification, and
- **Typed Gerbil** (`v0.19`), where `IRConstruction`, `IRLazyFlow`,
  `IRFootprints`, `ir-guards`, `IRSSXICodec`, and `gambit.ss` discharge proof obligations
  before emitting C-level unsafe Gambit primitives (`##unchecked-structure-ref/set!`,
  `IRCallUnchecked`, `(declare (not safe))`).

Machine-checked theorems (40):
1. `unchecked_lowering_soundness_iff` — exact sound & complete characterization of safe unchecked lowering
2. `unsealed_object_blocks_unchecked_lowering` — unsealed receiver or uninitialized `#f` slot blocks lowering
3. `stale_offset_or_rebind_blocks_specialization` — C3 child offset drift or `rebind: #t` blocks static specialization
4. `alias_mutation_or_continuation_blocks_hoist` — alias write or `call/cc` reentry blocks O1 guard hoisting
5. `stale_ssxi_epoch_or_dirty_worker_blocks_lowering` — cross-module SSXI digest drift or poisoned `IRSession` fails closed
6. `aeneas_and_gerbil_tcb_requires_isolation_and_zero_hatches` — unified Aeneas/Gerbil TCB isolation (`M3`) & zero hatches (`T6`)
7. `pass_dag_requires_no_dangling_or_invalidated_premises` — unbounded `∀ N` `ir-pass-sequence` premise closure
8. `pr1507CompilerContract_preserves_rejection` — 2-step `LeanPoo` refinement (+ Aitia/Marlin release host)
9. `baselineTypedIrCertified` — baseline typed IR certification witness
10. `disjoint_footprint_call_transports_type_certificate` — 1-line `Core.Transport` Frame Rule proof reuse
11. `intersecting_alias_write_invalidates_type_certificate` — 1-line `Core.Transport` negative control
12. `all_passes_require_admitted_identity_for_unnamespaced_safety` — bare-name intrinsic confusion across `N` compiler passes
13. `paired_lowering_refines_runtime_allocator_bounds` — paired runtime/optimizer allocator layout bounds
14. `reflective_slot_op_requires_offset_and_contract` — reflective MOP `#f`-offset and slot contract enforcement
15. `binding_form_lazy_flow_preserves_sibling_init` — mutual `letrec`/`letrec*` lazy write-once flow ordering
16. `custom_ctor_annotation_and_rebind_sound_iff` — custom `constructor:`/`metaclass:` `@type` widening & protected initializer rebind identity
17. `early_specializer_erasure_breaks_downstream_checker` — pre-check method specializer reflective write erasure
18. `pqueue_old_resize_stalls_at_len_one` — `(3 * 1) / 2 < 2` zero-growth resize stall counterexample
19. `pqueue_strict_growth_in_bounds` — strict container growth bound `sz1 < max (sz1 + 1) (len + len / 2)`
20. `bogus_fixnum_cast_breaks_real_priority_order` — unsound narrowing `:fixnum` cast on non-fixnum real values
21. `negative_cache_preserves_diagnostic_iff` — negative-cache strict-cast diagnostic preservation
22. `sentinel_negative_cache_drops_diagnostic_on_strict_cast` — bare `#!void` negative-cache countermodel
23. `ssxi_return_sound_iff` — SSXI builtin return-type soundness for `#f`/`#!eof`-returning primitives
24. `non_nullable_ssxi_sentinel_countermodel` — non-nullable SSXI return countermodel
25. `nested_method_devirt_sound_iff` — nested method registration invalidation & two-pass collector idempotency
26. `default_ignore_nested_bind_method_countermodel` — top-level-only `default: ignore` stale devirtualization countermodel
27. `dual_catalog_coherent_iff` — dual system-class catalog predicate coherence
28. `sequence_box_and_unbound_dssl_countermodels` — split-brain catalog predicate & unbound predicate countermodels
29. `ssxi_predicate_folding_sound_of_semantic_subtyping` — operational denotational soundness of `-O1` predicate & `eof-object?` folding
30. `non_nullable_ssxi_folds_eof_and_pred_unsoundly` — concrete operational countermodels for `#f` & `#!eof` sentinel miscompilation
31. `union_sentinel_ssxi_blocks_unsound_folding` — union-widened SSXI types block unsound folding and admit runtime sentinels
32. `hoisted_lowering_is_valid_r7rs_permutation` — `∀ ops st` proof that non-`%#ref` hoisting is a valid R7RS §4.1.3/4.2.2 sequential permutation (and equals strict LTR when writes are disjoint)
33. `reordered_unchecked_call_violates_r7rs_soundness` — exact R7RS soundness boundary: safe reordering is permitted, whereas clobbering a pre-proved operator under `(declare (not safe))` causes UB
34. `eval_order_leanpoo_frame_transport_and_invalidation` — `LeanPoo.Proof.ProofObject` + `Core.Transport` Frame Rule for unchecked-call operator-proof preservation across reordered operands
35. `counter_eq_hash_distinct_for_distinct_allocs` — `∀ s` distinctness & range-invariance of counter-based identity hashing
36. `table_tag_eq_hash_universal_collision` — `∀ s` universal 100% collision proof when table object bits are masked instead of counter
37. `paired_accessor_mutator_lowering_exact_symmetry` — exact accessor/mutator lowering guard symmetry
38. `buggy_slot_guard_breaks_unchecked_mutator_parity` — exact direction proof: checked mutator stays safe while unchecked mutator loses unchecked lowering
39. `typedCompilerFeatureContract_preserves_rejection` — `LeanPoo.Functional.ObjectContract` 2-step refinement over all 4 feature soundness gates
40. `typedCompilerFeatureContract_rejects_each_feature_defect` — concrete `LeanPoo` `diagnose` rejection witnesses for each feature defect class
-/

namespace DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness

open DeterministicEngineering.Core.Transport
open LeanPoo.Functional.ObjectContract

/-! ## Section 1: Unchecked Lowering & Cross-Module SSXI Soundness -/

section UncheckedLoweringSoundness

structure SsxiEpochKey where
  moduleDigest : Nat
  layoutDigest : Nat
  rebindPolicyTag : Nat
  abiEpoch : Nat
  deriving DecidableEq, Repr

def SsxiEpochKey.matches (stored current : SsxiEpochKey) : Bool :=
  decide (stored = current)

structure LoweringObligationState where
  allocated : Bool
  slotWritten : Bool
  sealed : Bool
  childC3OffsetValid : Bool
  rebindableInitializer : Bool
  guardZeroTripSafe : Bool
  footprintDisjoint : Bool
  aliasMutated : Bool
  continuationReentered : Bool
  workerSessionClean : Bool
  storedSsxi : SsxiEpochKey
  currentSsxi : SsxiEpochKey
  deriving DecidableEq, Repr

/-- Exact admission predicate authorizing Gambit backend unchecked lowering
    (`##unchecked-structure-ref/set!`, `IRCallUnchecked`, or inherited initializer
    offset specialization). -/
def safeUncheckedLowering (s : LoweringObligationState) : Bool :=
  s.allocated &&
  s.slotWritten &&
  s.sealed &&
  s.childC3OffsetValid &&
  !s.rebindableInitializer &&
  s.guardZeroTripSafe &&
  s.footprintDisjoint &&
  !s.aliasMutated &&
  !s.continuationReentered &&
  s.workerSessionClean &&
  SsxiEpochKey.matches s.storedSsxi s.currentSsxi

/-- **Theorem 1**: Exact sound & complete characterization of safe unchecked lowering. -/
theorem unchecked_lowering_soundness_iff (s : LoweringObligationState) :
    safeUncheckedLowering s = true ↔
      s.allocated = true ∧
      s.slotWritten = true ∧
      s.sealed = true ∧
      s.childC3OffsetValid = true ∧
      s.rebindableInitializer = false ∧
      s.guardZeroTripSafe = true ∧
      s.footprintDisjoint = true ∧
      s.aliasMutated = false ∧
      s.continuationReentered = false ∧
      s.workerSessionClean = true ∧
      s.storedSsxi = s.currentSsxi := by
  simp [safeUncheckedLowering, SsxiEpochKey.matches, and_assoc]

/-- **Theorem 2 (`T1`/`T2`)**: Any unallocated, unwritten (`#f` default), or unsealed
    receiver blocks unchecked lowering fail-closed. -/
theorem unsealed_object_blocks_unchecked_lowering (s : LoweringObligationState)
    (hBad : s.allocated = false ∨ s.slotWritten = false ∨ s.sealed = false) :
    safeUncheckedLowering s = false := by
  rcases hBad with h | h | h <;> simp [safeUncheckedLowering, h]

/-- **Theorem 3 (`T2`/`T5`)**: A shifted child C3 mixin slot offset or a `rebind: #t`
    initializer blocks static offset specialization fail-closed. -/
theorem stale_offset_or_rebind_blocks_specialization (s : LoweringObligationState)
    (hBad : s.childC3OffsetValid = false ∨ s.rebindableInitializer = true) :
    safeUncheckedLowering s = false := by
  rcases hBad with h | h <;> simp [safeUncheckedLowering, h]

/-- **Theorem 4 (`T3`)**: Intersecting write footprint, mutable alias write, unsafe
    0-trip guard, or `call/cc` continuation reentry blocks O1 guard hoisting. -/
theorem alias_mutation_or_continuation_blocks_hoist (s : LoweringObligationState)
    (hBad : s.guardZeroTripSafe = false ∨ s.footprintDisjoint = false ∨
            s.aliasMutated = true ∨ s.continuationReentered = true) :
    safeUncheckedLowering s = false := by
  rcases hBad with h | h | h | h <;> simp [safeUncheckedLowering, h]

/-- **Theorem 5 (`T4`/`T6`)**: Any cross-module SSXI key drift (`moduleDigest`,
    `layoutDigest`, `rebindPolicyTag`, `abiEpoch`) or poisoned worker `IRSession`
    blocks unchecked lowering fail-closed. -/
theorem stale_ssxi_epoch_or_dirty_worker_blocks_lowering (s : LoweringObligationState)
    (hBad : s.workerSessionClean = false ∨
            s.storedSsxi.moduleDigest ≠ s.currentSsxi.moduleDigest ∨
            s.storedSsxi.layoutDigest ≠ s.currentSsxi.layoutDigest ∨
            s.storedSsxi.rebindPolicyTag ≠ s.currentSsxi.rebindPolicyTag ∨
            s.storedSsxi.abiEpoch ≠ s.currentSsxi.abiEpoch) :
    safeUncheckedLowering s = false := by
  rcases hBad with hW | hM | hL | hR | hA
  · simp [safeUncheckedLowering, hW]
  · have hNe : s.storedSsxi ≠ s.currentSsxi := fun hEq => hM (congrArg SsxiEpochKey.moduleDigest hEq)
    simp [safeUncheckedLowering, SsxiEpochKey.matches, hNe]
  · have hNe : s.storedSsxi ≠ s.currentSsxi := fun hEq => hL (congrArg SsxiEpochKey.layoutDigest hEq)
    simp [safeUncheckedLowering, SsxiEpochKey.matches, hNe]
  · have hNe : s.storedSsxi ≠ s.currentSsxi := fun hEq => hR (congrArg SsxiEpochKey.rebindPolicyTag hEq)
    simp [safeUncheckedLowering, SsxiEpochKey.matches, hNe]
  · have hNe : s.storedSsxi ≠ s.currentSsxi := fun hEq => hA (congrArg SsxiEpochKey.abiEpoch hEq)
    simp [safeUncheckedLowering, SsxiEpochKey.matches, hNe]

end UncheckedLoweringSoundness

/-! ## Section 2: Unified Aeneas (Charon LLBC) <-> Typed Gerbil TCB & Pass-DAG Closure -/

section DualToolchainTcbAndPassDag

structure DualToolchainTcb where
  hostOracleIsolatedFromSut : Bool
  bootstrapNoiseFiltered : Bool
  zeroUnverifiedEscapeHatches : Bool
  zeroDebugOnlyAdmissionGuards : Bool
  differentialO0O1AndAsanClean : Bool
  deriving DecidableEq, Repr

def dualToolchainTcbSound (t : DualToolchainTcb) : Bool :=
  t.hostOracleIsolatedFromSut &&
  t.bootstrapNoiseFiltered &&
  t.zeroUnverifiedEscapeHatches &&
  t.zeroDebugOnlyAdmissionGuards &&
  t.differentialO0O1AndAsanClean

/-- **Theorem 6 (`M1`/`M3`/`M5`/`T6` + Aeneas TCB)**: Unified Aeneas (`Charon LLBC -> Lean 4`)
    and Typed Gerbil (`IRSSXICodec -> LeanPoo/Quint`) TCB soundness holds iff host oracle
    isolation, bootstrap filtering, zero escape hatches, zero `with-debug`-only admission
    guards, and O0/O1+ASan differential checks all hold simultaneously. -/
theorem aeneas_and_gerbil_tcb_requires_isolation_and_zero_hatches (t : DualToolchainTcb) :
    dualToolchainTcbSound t = true ↔
      t.hostOracleIsolatedFromSut = true ∧
      t.bootstrapNoiseFiltered = true ∧
      t.zeroUnverifiedEscapeHatches = true ∧
      t.zeroDebugOnlyAdmissionGuards = true ∧
      t.differentialO0O1AndAsanClean = true := by
  simp [dualToolchainTcbSound, and_assoc]

structure CompilerPassStep where
  requiresSatisfied : Bool
  consumesInvalidated : Bool
  preservesIrVerify : Bool
  deriving DecidableEq, Repr

def passStepSound (p : CompilerPassStep) : Bool :=
  p.requiresSatisfied && !p.consumesInvalidated && p.preservesIrVerify

/-- **Theorem 7 (Unbounded `∀ N` Compiler Pass-Sequence Soundness)**: For ANY finite
    `ir-pass-sequence` pipeline of `N` passes, whole-pipeline soundness holds iff every
    individual pass has its `requires` satisfied, consumes no `invalidated` fact, and
    preserves `ir-verify`. -/
theorem pass_dag_requires_no_dangling_or_invalidated_premises (passes : List CompilerPassStep) :
    passes.all passStepSound = true ↔
      ∀ p ∈ passes, p.requiresSatisfied = true ∧
                    p.consumesInvalidated = false ∧
                    p.preservesIrVerify = true := by
  constructor
  · intro hAll p hp
    have hStep := List.all_eq_true.mp hAll p hp
    simpa [passStepSound, and_assoc] using hStep
  · intro hAll
    apply List.all_eq_true.mpr
    intro p hp
    have ⟨h1, h2, h3⟩ := hAll p hp
    simp [passStepSound, h1, h2, h3]

end DualToolchainTcbAndPassDag

/-! ## Section 3: LeanPoo 2-Step Refinement & `Core.Transport` Footprint Frame Rule -/

section LeanPooCompilerRefinementAndTransport

structure Pr1507AuditConfig where
  uncheckedLoweringProven : Bool
  ssxiEpochFenced : Bool
  zeroDebugAdmissionLeaks : Bool
  o0O1AsanDifferentialClean : Bool
  funcSecAt1O1Preserved : Bool
  deriving DecidableEq, Repr

inductive Pr1507AuditKey where
  | uncheckedLoweringProven
  | ssxiEpochFenced
  | zeroDebugAdmissionLeaks
  | o0O1AsanDifferentialClean
  | funcSecAt1O1Preserved
  deriving DecidableEq, Repr

inductive Pr1507AuditIssue where
  | unprovenUncheckedLowering
  | staleSsxiEpoch
  | debugOnlyAdmissionLeak
  | differentialO0O1OrAsanFailure
  | degradedO1FuncSecCheat
  deriving DecidableEq, Repr

private def pr1507AuditView : View Pr1507AuditConfig Pr1507AuditKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def baseCompilerSoundnessContract :
    Contract Pr1507AuditConfig Pr1507AuditKey Unit Pr1507AuditIssue where
  view := pr1507AuditView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    (if cfg.uncheckedLoweringProven then [] else [.rejected path .unprovenUncheckedLowering]) ++
    (if cfg.ssxiEpochFenced then [] else [.rejected path .staleSsxiEpoch]) ++
    (if cfg.zeroDebugAdmissionLeaks then [] else [.rejected path .debugOnlyAdmissionLeak])
  validInventory := Or.inl rfl

def pr1507DifferentialOracleExt (cfg : Pr1507AuditConfig) (path : List Pr1507AuditKey) :
    List (Issue Pr1507AuditKey Pr1507AuditIssue) :=
  (if cfg.o0O1AsanDifferentialClean then [] else [.rejected path .differentialO0O1OrAsanFailure]) ++
  (if cfg.funcSecAt1O1Preserved then [] else [.rejected path .degradedO1FuncSecCheat])

/-- **Theorem 8 (`LeanPoo` Two-Step Refinement + Aitia/Marlin Host Gate)**:
    Layering O0/O1+ASan differential + `R4 func-sec@1` checks AND ANY downstream
    Aitia/Marlin host policy extension monotonically preserves every compiler soundness rejection. -/
theorem pr1507CompilerContract_preserves_rejection
    (hostAuditExt : Pr1507AuditConfig → List Pr1507AuditKey →
      List (Issue Pr1507AuditKey Pr1507AuditIssue))
    (cfg : Pr1507AuditConfig) (path : List Pr1507AuditKey)
    (hRej : diagnose baseCompilerSoundnessContract cfg path ≠ []) :
    diagnose (refine (refine baseCompilerSoundnessContract pr1507DifferentialOracleExt) hostAuditExt) cfg path ≠ [] :=
  refine_two_step_preserves_rejection baseCompilerSoundnessContract pr1507DifferentialOracleExt hostAuditExt cfg path hRej

/-- Compiler Footprint Frame Rule modeled directly as `LeanPoo.Proof.ProofObject`:
    a cached type/lazy proof on `guardedSlotType` depends ONLY on `guardedSlotType`,
    `sealedState`, and `ssxiEpoch`, never on `unrelatedSlotCounter`. -/
inductive FootprintSlotKey where
  | guardedSlotType
  | sealedState
  | ssxiEpoch
  | unrelatedSlotCounter
  deriving DecidableEq

abbrev FootprintSlotValue : FootprintSlotKey → Type
  | .guardedSlotType => Bool
  | .sealedState => Bool
  | .ssxiEpoch => Nat
  | .unrelatedSlotCounter => Nat

def guardedSlotTypeObligation :
    LeanPoo.Proof.Obligation FootprintSlotKey FootprintSlotValue where
  dependencies := [.guardedSlotType, .sealedState, .ssxiEpoch]
  holds := fun s =>
    s .guardedSlotType = true ∧
    s .sealedState = true ∧
    s .ssxiEpoch = 1
  stable := by
    intro before after same ⟨h1, h2, h3⟩
    exact ⟨(same .guardedSlotType (by simp)).symm.trans h1,
           (same .sealedState (by simp)).symm.trans h2,
           (same .ssxiEpoch (by simp)).symm.trans h3⟩

def baselineTypedIrState :
    LeanPoo.Proof.ProofObject FootprintSlotKey FootprintSlotValue where
  state := fun
    | .guardedSlotType => true
    | .sealedState => true
    | .ssxiEpoch => 1
    | .unrelatedSlotCounter => 0
  obligations := [guardedSlotTypeObligation]

theorem baselineTypedIrCertified :
    LeanPoo.Proof.Certificate baselineTypedIrState := by
  intro ob hMem
  have hEq : ob = guardedSlotTypeObligation := by simpa [baselineTypedIrState] using hMem
  subst ob
  exact ⟨rfl, rfl, rfl⟩

/-- **Theorem 9 (`Core.Transport` = Compiler Footprint Disjointness Frame Rule)**:
    A call whose write footprint touches only `.unrelatedSlotCounter` transports
    the guarded slot's type/sealing certificate in 1 line with zero re-checking. -/
theorem disjoint_footprint_call_transports_type_certificate :
    LeanPoo.Proof.Certificate
      (LeanPoo.Proof.append baselineTypedIrState
        (LeanPoo.Proof.Patch.set .unrelatedSlotCounter 42)) :=
  close_single_set_untouched baselineTypedIrState guardedSlotTypeObligation
    .unrelatedSlotCounter 42 rfl baselineTypedIrCertified
    (by simp [guardedSlotTypeObligation])

/-- **Theorem 10 (Negative Control — Alias Write Invalidation)**:
    An intersecting mutable alias write to `.guardedSlotType` ALWAYS invalidates
    `unaffected`, blocking stale O1 guard reuse. -/
theorem intersecting_alias_write_invalidates_type_certificate :
    ¬ LeanPoo.Proof.unaffected guardedSlotTypeObligation
        (LeanPoo.Proof.Patch.set .guardedSlotType false) :=
  set_dependency_invalidates_unaffected guardedSlotTypeObligation
    .guardedSlotType false (by simp [guardedSlotTypeObligation])

end LeanPooCompilerRefinementAndTransport

/-! ## Section 4: Intrinsic Identity, Paired Lowering Refinement, Reflective Slot Safety & Lazy Flow Order -/

section IntrinsicIdentityPairedLoweringAndReflectiveSafety

/-- Binding origin classification distinguishing emitted Gambit symbol spelling
    from admitted runtime primitive identity. -/
structure AdmittedPrimitiveIdentity where
  emittedSymbolMatches : Bool
  isCompilerRuntimeBinding : Bool
  isExternBinding : Bool
  isExternalModule : Bool
  descriptorMatches : Bool
  deriving DecidableEq, Repr

/-- Sound primitive admission predicate: bare emitted-symbol equality is never
    sufficient in `namespace: #f` modules. -/
def isAdmittedRuntimePrimitive (b : AdmittedPrimitiveIdentity) : Bool :=
  b.emittedSymbolMatches &&
  (b.isCompilerRuntimeBinding ||
   b.isExternBinding ||
   (b.isExternalModule && b.descriptorMatches))

/-- A single compiler pass layer recognizing primitives. -/
structure IntrinsicPassLayer where
  usesAdmittedIdentity : Bool
  deriving DecidableEq, Repr

def passPreventsUnnamespacedHijack (p : IntrinsicPassLayer) (b : AdmittedPrimitiveIdentity) : Bool :=
  if b.emittedSymbolMatches && !b.isCompilerRuntimeBinding && !b.isExternBinding && !b.isExternalModule then
    p.usesAdmittedIdentity
  else
    true

/-- **Theorem 11 (Unbounded `∀ N` Multi-Layer Intrinsic Identity Soundness)**:
    For any un-namespaced user top-level binding whose emitted symbol collides with
    a runtime primitive (`emittedSymbolMatches = true`, not runtime/extern/external),
    `isAdmittedRuntimePrimitive` is strictly `false`, AND a pipeline of `N` compiler
    passes prevents hijacking iff EVERY single pass layer checks admitted identity
    (patching only `k < N` layers leaves the remaining layers vulnerable). -/
theorem all_passes_require_admitted_identity_for_unnamespaced_safety
    (passes : List IntrinsicPassLayer)
    (b : AdmittedPrimitiveIdentity)
    (hCollide : b.emittedSymbolMatches = true)
    (hLocal : b.isCompilerRuntimeBinding = false ∧
              b.isExternBinding = false ∧
              b.isExternalModule = false) :
    isAdmittedRuntimePrimitive b = false ∧
    (passes.all (fun p => passPreventsUnnamespacedHijack p b) = true ↔
      ∀ p ∈ passes, p.usesAdmittedIdentity = true) := by
  rcases hLocal with ⟨hR, hE, hM⟩
  refine ⟨by simp [isAdmittedRuntimePrimitive, hCollide, hR, hE, hM], ?_⟩
  constructor
  · intro hAll p hp
    have hP := List.all_eq_true.mp hAll p hp
    simpa [passPreventsUnnamespacedHijack, hCollide, hR, hE, hM] using hP
  · intro hAll
    apply List.all_eq_true.mpr
    intro p hp
    have hP := hAll p hp
    simp [passPreventsUnnamespacedHijack, hCollide, hR, hE, hM, hP]

/-- Paired Runtime + Optimizer Object Allocation State (`mop.ss` + `ir-inline-rules.ss`). -/
structure PairedAllocConfig where
  requestedWords : Nat
  minLayoutWords : Nat
  optimizerLowered : Bool
  optimizerProvedMinWords : Bool
  deriving DecidableEq, Repr

inductive PairedAllocKey where
  | requestedWords
  | optimizerLowered
  deriving DecidableEq, Repr

inductive PairedAllocIssue where
  | runtimeSizeBelowLayout
  | optimizerBypassedLayoutBound
  deriving DecidableEq, Repr

private def pairedAllocView : View PairedAllocConfig PairedAllocKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def runtimeAllocatorContract :
    Contract PairedAllocConfig PairedAllocKey Unit PairedAllocIssue where
  view := pairedAllocView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    if cfg.requestedWords < cfg.minLayoutWords then
      [.rejected path .runtimeSizeBelowLayout]
    else []
  validInventory := Or.inl rfl

def optimizerLoweringExtension (cfg : PairedAllocConfig) (path : List PairedAllocKey) :
    List (Issue PairedAllocKey PairedAllocIssue) :=
  if cfg.optimizerLowered && !cfg.optimizerProvedMinWords then
    [.rejected path .optimizerBypassedLayoutBound]
  else []

/-- **Theorem 12 (`LeanPoo` Paired Lowering Contract Refinement)**:
    Refining the runtime allocator contract (`requestedWords ≥ minLayoutWords`) with
    the `-O1` optimizer lowering guard preserves every layout-bound rejection AND
    rejects any unproved optimizer lowering bypass. -/
theorem paired_lowering_refines_runtime_allocator_bounds
    (cfg : PairedAllocConfig) (path : List PairedAllocKey)
    (hBad : cfg.requestedWords < cfg.minLayoutWords ∨
            (cfg.optimizerLowered = true ∧ cfg.optimizerProvedMinWords = false)) :
    diagnose (refine runtimeAllocatorContract optimizerLoweringExtension) cfg path ≠ [] := by
  simp only [diagnose, refine, runtimeAllocatorContract, optimizerLoweringExtension,
             pairedAllocView, required, extras, LeanPoo.Functional.ObjectDiagnostics.andThen,
             LeanPoo.Functional.ObjectDiagnostics.all, List.filterMap_nil]
  by_cases hSmall : cfg.requestedWords < cfg.minLayoutWords
  · simp [hSmall]
  · rcases hBad with h | ⟨hLow, hUnproved⟩
    · exact absurd h hSmall
    · simp [hSmall, hLow, hUnproved]

/-- Reflective MOP slot access / mutation safety (`class-slot-ref/set!`,
    `make-struct-subclass-slot-accessor`, `slot-set!`, `object-fill!`, `struct-instance-init!`). -/
structure ReflectiveSlotOp where
  offsetPresent : Bool
  isMutation : Bool
  targetSlotTypedOrConst : Bool
  writePolicyPermits : Bool
  valueMatchesSlotContract : Bool
  deriving DecidableEq, Repr

def safeReflectiveUncheckedSlotOp (op : ReflectiveSlotOp) : Bool :=
  op.offsetPresent &&
  (!op.isMutation || !op.targetSlotTypedOrConst ||
    (op.writePolicyPermits && op.valueMatchesSlotContract))

/-- **Theorem 13 (Reflective MOP Unchecked Slot Safety)**:
    An unchecked VM slot access/mutation is sound iff the resolved offset is present
    (`off ≠ #f`) AND any mutation to a typed or `const:`/`lazy:` slot satisfies both
    write-policy and value-contract checks. -/
theorem reflective_slot_op_requires_offset_and_contract (op : ReflectiveSlotOp) :
    safeReflectiveUncheckedSlotOp op = true ↔
      op.offsetPresent = true ∧
      (op.isMutation = true → op.targetSlotTypedOrConst = true →
        op.writePolicyPermits = true ∧ op.valueMatchesSlotContract = true) := by
  cases op with
  | mk off isMut tc wp vc =>
    cases off <;> cases isMut <;> cases tc <;> cases wp <;> cases vc <;> simp [safeReflectiveUncheckedSlotOp]

/-- Binding-form lazy-flow ordering (`ir-lazy.ss:230-245`). -/
inductive BindingFormKind where
  | letValues
  | letrecValues
  | letrecStarValues
  deriving DecidableEq, Repr

inductive LazySlotState where
  | empty
  | initialized
  | unknown
  deriving DecidableEq, Repr

/-- Models the body-entry lazy state after a sibling initializer writes a `letrec`
    lazy slot (unconditionally → `initialized`, conditionally → `unknown`). -/
def bodyLazyStateAfterSiblingInit
    (kind : BindingFormKind) (preBindLetrec : Bool) (postBindLetrec : Bool)
    (afterSiblingInit : LazySlotState) : LazySlotState :=
  match kind with
  | .letValues => .empty
  | .letrecStarValues => afterSiblingInit
  | .letrecValues =>
    if postBindLetrec then .empty
    else if preBindLetrec then afterSiblingInit
    else afterSiblingInit

/-- **Theorem 14 (Mutual `letrec` Lazy-Flow Preservation)**:
    When a sibling initializer leaves a `letrec` write-once slot in a non-empty state
    (`initialized` or `unknown`), body-entry preserves that non-empty fact (never
    clobbering back to `empty`) iff `postBindLetrec = false`. -/
theorem binding_form_lazy_flow_preserves_sibling_init
    (preBind postBind : Bool) (st : LazySlotState)
    (hNonEmpty : st ≠ .empty) :
    bodyLazyStateAfterSiblingInit .letrecValues preBind postBind st ≠ .empty ↔
      postBind = false := by
  cases postBind <;> cases preBind <;> simp [bodyLazyStateAfterSiblingInit, hNonEmpty]

end IntrinsicIdentityPairedLoweringAndReflectiveSafety

/-! ## Section 5: Custom-Constructor Annotations, Pre-Check Erasure & Strict Container Growth -/

section RoundThreeSoundness

/-- Custom-constructor / metaclass dotted slot read and protected constructor rebinding. -/
structure CustomCtorSlotPolicy where
  hasCustomCtorOrMetaclass : Bool
  hasVerifiedSlotObligations : Bool
  widenedToNullable : Bool
  protectedInitializerInstalled : Bool
  rebindHasVerifiedIdentity : Bool
  deriving DecidableEq, Repr

def safeCustomCtorAnnotationAndRebind (p : CustomCtorSlotPolicy) : Bool :=
  (!p.hasCustomCtorOrMetaclass || p.hasVerifiedSlotObligations || p.widenedToNullable) &&
  (!p.protectedInitializerInstalled || p.rebindHasVerifiedIdentity)

/-- **Theorem 15 (Unproved Custom-Constructor Annotation & Protected Rebind)**:
    A dotted `(@type T)` slot read and initializer rebind are sound iff:
    (1) any custom-`constructor:`/`metaclass:` class either has verified `IRConstruction`
        slot obligations or widens the slot read to `nullable`, AND
    (2) any rebind of a protected constructor carries verified compiled declaration identity. -/
theorem custom_ctor_annotation_and_rebind_sound_iff (p : CustomCtorSlotPolicy) :
    safeCustomCtorAnnotationAndRebind p = true ↔
      (p.hasCustomCtorOrMetaclass = true →
        p.hasVerifiedSlotObligations = true ∨ p.widenedToNullable = true) ∧
      (p.protectedInitializerInstalled = true →
        p.rebindHasVerifiedIdentity = true) := by
  cases p with
  | mk hc hv wn hp hr =>
    cases hc <;> cases hv <;> cases wn <;> cases hp <;> cases hr <;>
      simp [safeCustomCtorAnnotationAndRebind]

/-- Pass-ordering model for early method specialization versus downstream access checking. -/
structure SpecializerPassOrder where
  earlyPassStage : Nat
  accessCheckStage : Nat
  earlyPassRewritesReflectiveWrite : Bool
  targetMayBeContractedOrSubclassed : Bool
  downstreamCheckerSound : Bool
  deriving DecidableEq, Repr

def reflectiveWritePreservedForAccessCheck (o : SpecializerPassOrder) : Bool :=
  !(o.earlyPassRewritesReflectiveWrite &&
    o.targetMayBeContractedOrSubclassed &&
    decide (o.earlyPassStage < o.accessCheckStage))

/-- **Theorem 16 (Pre-Check Specializer Write Erasure)**:
    Whenever an early specialization pass (`earlyPassStage < accessCheckStage`) rewrites a
    reflective write on a potentially contracted or subclassed slot into an unchecked store,
    pass-DAG soundness is violated *independently of* `downstreamCheckerSound = true`. -/
theorem early_specializer_erasure_breaks_downstream_checker
    (o : SpecializerPassOrder)
    (hStage : o.earlyPassStage < o.accessCheckStage)
    (hRew : o.earlyPassRewritesReflectiveWrite = true)
    (hSub : o.targetMayBeContractedOrSubclassed = true) :
    reflectiveWritePreservedForAccessCheck o = false := by
  simp [reflectiveWritePreservedForAccessCheck, hRew, hSub, hStage]

/-- **Theorem 17 (Unbounded Strict Container Growth & Narrowing Cast)**:
    The `(3 * len) / 2` resize formula stalls at `1 < 2` for `len = 1`,
    whereas the overflow-safe formula `max (sz1 + 1) (len + len / 2)` strictly exceeds
    every index `sz1 : Nat`, ensuring `(vector-set! new sz1 ...)` is universally in bounds. -/
theorem pqueue_old_resize_stalls_at_len_one : (3 * 1) / 2 < 2 := by
  decide

theorem pqueue_strict_growth_in_bounds (len sz1 : Nat) :
    sz1 < max (sz1 + 1) (len + len / 2) := by
  omega

/-- Unsound narrowing cast (`real -> fixnum`) on a non-fixnum priority violates `-O1`
    comparison soundness even when the container buffer itself is in bounds. -/
def safePriorityComparison (inBounds : Bool) (hasBogusFixnumCast : Bool) (isRealNonFixnum : Bool) : Bool :=
  inBounds && !(hasBogusFixnumCast && isRealNonFixnum)

theorem bogus_fixnum_cast_breaks_real_priority_order
    (inBounds : Bool) :
    safePriorityComparison inBounds true true = false := by
  cases inBounds <;> rfl

end RoundThreeSoundness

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

/-! ## Section 7: Operational Semantics & LeanPoo Proofs for Sentinel Folding, Unchecked-Call Evaluation Order, Identity-Hash Counter Allocation & Paired Mutator Guard Symmetry -/

section TypedCompilerFeatureSoundness

/-! ### 7.1 Operational Denotational Semantics of SSXI Sentinel Predicate & `eof-object?` Folding -/

inductive RuntimeVal where
  | num (n : Int)
  | fix (k : Int)
  | str (s : String)
  | u8v (len : Nat)
  | boolFalse
  | eof
  deriving DecidableEq, Repr

inductive BasePrimType where
  | tNum
  | tFix
  | tStr
  | tU8v
  deriving DecidableEq, Repr

inductive StaticReturnType where
  | exact (b : BasePrimType)
  | unionFalse (b : BasePrimType)
  | unionEof (b : BasePrimType)
  | any
  deriving DecidableEq, Repr

def valMatchesBase : RuntimeVal → BasePrimType → Bool
  | .num _, .tNum => true
  | .fix _, .tNum => true
  | .fix _, .tFix => true
  | .str _, .tStr => true
  | .u8v _, .tU8v => true
  | _, _ => false

def valInStaticType : RuntimeVal → StaticReturnType → Bool
  | v, .exact b => valMatchesBase v b
  | .boolFalse, .unionFalse _ => true
  | v, .unionFalse b => valMatchesBase v b
  | .eof, .unionEof _ => true
  | v, .unionEof b => valMatchesBase v b
  | _, .any => true

def evalIsEof : RuntimeVal → Bool
  | .eof => true
  | _ => false

/-- Optimizer constant-folding of type predicate `(b? x)` given SSXI return type `τ`. -/
def foldBasePred (declared : StaticReturnType) (queried : BasePrimType) : Option Bool :=
  match declared, queried with
  | .exact b, q =>
    if b = q then some true
    else if b = .tFix && q = .tNum then some true
    else if b = .tNum && q = .tFix then none
    else some false
  | _, _ => none

/-- Optimizer constant-folding of `(eof-object? x)` given SSXI return type `τ`:
    any non-`unionEof`, non-`any` type is statically disjoint from `#!eof`, so `-O1`
    folds `(eof-object? x)` to `#f`. -/
def foldIsEof : StaticReturnType → Option Bool
  | .exact _ => some false
  | .unionFalse _ => some false
  | .unionEof _ => none
  | .any => none

/-- **Theorem 29 (Operational Soundness of `-O1` Predicate & `eof-object?` Folding)**:
    For every runtime value `v`, declared SSXI return type `τ`, and queried predicate `q`,
    if the SSXI declaration semantically contains `v` (`valInStaticType v τ = true`), then
    every constant fold emitted by `foldBasePred` and `foldIsEof` agrees with `-O0` execution. -/
theorem ssxi_predicate_folding_sound_of_semantic_subtyping
    (v : RuntimeVal) (τ : StaticReturnType) (q : BasePrimType)
    (hSound : valInStaticType v τ = true) :
    (∀ b, foldBasePred τ q = some b → valMatchesBase v q = b) ∧
    (∀ b, foldIsEof τ = some b → evalIsEof v = b) := by
  constructor
  · intro b hFold
    cases τ with
    | exact d =>
      cases d <;> cases q <;> cases v <;> simp_all [valInStaticType, valMatchesBase, foldBasePred]
    | unionFalse d => simp [foldBasePred] at hFold
    | unionEof d => simp [foldBasePred] at hFold
    | any => simp [foldBasePred] at hFold
  · intro b hFold
    cases τ with
    | exact d =>
      cases v <;> cases d <;> simp_all [valInStaticType, valMatchesBase, foldIsEof, evalIsEof]
    | unionFalse d =>
      cases v <;> cases d <;> simp_all [valInStaticType, valMatchesBase, foldIsEof, evalIsEof]
    | unionEof d => simp [foldIsEof] at hFold
    | any => simp [foldIsEof] at hFold

/-- **Theorem 30 (Operational Countermodels — `#f` & `#!eof` Sentinel Miscompilation)**:
    When a sentinel-returning builtin is declared `.exact b`:
    (a) `#f` sentinels (`string->number`, `digit-value`, `get-environment-variable`) fold
        their type predicates to `true` even though `valMatchesBase .boolFalse b = false`;
    (b) `#!eof` sentinels (`read-bytevector`, `read-bytevector!`, `read-string`) fold
        `eof-object?` to `false` even though `evalIsEof .eof = true`. -/
theorem non_nullable_ssxi_folds_eof_and_pred_unsoundly :
    (foldBasePred (.exact .tNum) .tNum = some true ∧ valMatchesBase .boolFalse .tNum = false) ∧
    (foldBasePred (.exact .tFix) .tFix = some true ∧ valMatchesBase .boolFalse .tFix = false) ∧
    (foldBasePred (.exact .tStr) .tStr = some true ∧ valMatchesBase .boolFalse .tStr = false) ∧
    (foldIsEof (.exact .tU8v) = some false ∧ foldIsEof (.exact .tFix) = some false ∧
     foldIsEof (.exact .tStr) = some false ∧ evalIsEof .eof = true) := by
  decide

/-- **Theorem 31 (Union-Sentinel Widening Restores Soundness)**:
    Widening to `.unionFalse b` or `.unionEof b` admits the runtime sentinel and forces
    `foldBasePred` / `foldIsEof` to return `none` (refusing unsound constant folding). -/
theorem union_sentinel_ssxi_blocks_unsound_folding (b q : BasePrimType) :
    valInStaticType .boolFalse (.unionFalse b) = true ∧
    foldBasePred (.unionFalse b) q = none ∧
    valInStaticType .eof (.unionEof b) = true ∧
    foldBasePred (.unionEof b) q = none ∧
    foldIsEof (.unionEof b) = none := by
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-! ### 7.2 R7RS §4.1.3/§4.2.2 Call Evaluation Order vs. Unchecked-Call Operator-Proof Preservation -/

/-- Explicit language evaluation-order specification so DE differential oracles never
    over-specify R7RS Scheme / C as strict left-to-right. -/
inductive EvalOrderSemantics where
  | strictLTR
  | unspecifiedPermutation
  deriving DecidableEq, Repr

abbrev GlobalStore := Nat → Nat

def GlobalStore.write (st : GlobalStore) (target newVal : Nat) : GlobalStore :=
  fun k => if k = target then newVal else st k

inductive CallOperand where
  | refVar (id : Nat)
  | lit (v : Nat)
  | mutExpr (targetId : Nat) (newVal : Nat) (retVal : Nat)
  deriving DecidableEq, Repr

/-- Exact left-to-right operand evaluation (canonical under `strictLTR`; one valid
    sequential permutation under `unspecifiedPermutation`). -/
def evalOperandsLTR : List CallOperand → GlobalStore → List Nat × GlobalStore
  | [], st => ([], st)
  | .refVar id :: rest, st =>
    let (vs, st') := evalOperandsLTR rest st
    (st id :: vs, st')
  | .lit v :: rest, st =>
    let (vs, st') := evalOperandsLTR rest st
    (v :: vs, st')
  | .mutExpr target newVal retVal :: rest, st =>
    let st1 := st.write target newVal
    let (vs, st') := evalOperandsLTR rest st1
    (retVal :: vs, st')

/-- Phase 1 of `with-primitive-bind+args`: hoist and execute all non-`%#ref` / non-`%#quote`
    operands into `let` bindings BEFORE reading any `%#ref` operand. -/
def hoistNonRefEffects : List CallOperand → GlobalStore → GlobalStore
  | [], st => st
  | .refVar _ :: rest, st => hoistNonRefEffects rest st
  | .lit _ :: rest, st => hoistNonRefEffects rest st
  | .mutExpr target newVal _ :: rest, st =>
    hoistNonRefEffects rest (st.write target newVal)

/-- Phase 2 of `with-primitive-bind+args`: materialize operand values in the `let` body
    where `%#ref` reads the post-hoist store `stAfterHoist`. -/
def readOperandsPostHoist (stAfterHoist : GlobalStore) : List CallOperand → List Nat
  | [] => []
  | .refVar id :: rest => stAfterHoist id :: readOperandsPostHoist stAfterHoist rest
  | .lit v :: rest => v :: readOperandsPostHoist stAfterHoist rest
  | .mutExpr _ _ retVal :: rest => retVal :: readOperandsPostHoist stAfterHoist rest

def evalOperandsHoisted (ops : List CallOperand) (st : GlobalStore) : List Nat × GlobalStore :=
  let st' := hoistNonRefEffects ops st
  (readOperandsPostHoist st' ops, st')

/-- Filter helper: extracts all side-effecting `mutExpr` operands in source order. -/
def mutOperandsOnly : List CallOperand → List CallOperand
  | [] => []
  | op@(.mutExpr _ _ _) :: rest => op :: mutOperandsOnly rest
  | _ :: rest => mutOperandsOnly rest

/-- Filter helper: extracts all pure `%#ref` / `%#quote` operands in source order. -/
def pureOperandsOnly : List CallOperand → List CallOperand
  | [] => []
  | .mutExpr _ _ _ :: rest => pureOperandsOnly rest
  | op :: rest => op :: pureOperandsOnly rest

/-- Side-effect disjointness predicate: no `mutExpr` in `ops` writes to `id`. -/
def idUnwrittenIn (id : Nat) : List CallOperand → Prop
  | [] => True
  | .refVar _ :: rest => idUnwrittenIn id rest
  | .lit _ :: rest => idUnwrittenIn id rest
  | .mutExpr target _ _ :: rest => id ≠ target ∧ idUnwrittenIn id rest

/-- Every `%#ref` operand in `ops` is disjoint from every subsequent `mutExpr` write. -/
def refsDisjointFromLaterWrites : List CallOperand → Prop
  | [] => True
  | .refVar id :: rest => idUnwrittenIn id rest ∧ refsDisjointFromLaterWrites rest
  | .lit _ :: rest => refsDisjointFromLaterWrites rest
  | .mutExpr _ _ _ :: rest => refsDisjointFromLaterWrites rest

private theorem hoist_preserves_unwritten_id
    (id : Nat) (ops : List CallOperand) (st : GlobalStore)
    (hUnw : idUnwrittenIn id ops) :
    hoistNonRefEffects ops st id = st id := by
  induction ops generalizing st with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | refVar _ => exact ih st hUnw
    | lit _ => exact ih st hUnw
    | mutExpr target newVal retVal =>
      rcases hUnw with ⟨hNe, hRest⟩
      have hStep := ih (st.write target newVal) hRest
      simpa [hoistNonRefEffects, GlobalStore.write, hNe] using hStep

private theorem ltr_snd_eq_hoist (ops : List CallOperand) (st : GlobalStore) :
    (evalOperandsLTR ops st).2 = hoistNonRefEffects ops st := by
  induction ops generalizing st with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | refVar _ => simpa [evalOperandsLTR, hoistNonRefEffects] using ih st
    | lit _ => simpa [evalOperandsLTR, hoistNonRefEffects] using ih st
    | mutExpr target newVal retVal =>
      simpa [evalOperandsLTR, hoistNonRefEffects] using ih (st.write target newVal)

private theorem mut_only_snd_eq_hoist (ops : List CallOperand) (st : GlobalStore) :
    (evalOperandsLTR (mutOperandsOnly ops) st).2 = hoistNonRefEffects ops st := by
  induction ops generalizing st with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | refVar _ => simpa [mutOperandsOnly, hoistNonRefEffects] using ih st
    | lit _ => simpa [mutOperandsOnly, hoistNonRefEffects] using ih st
    | mutExpr target newVal retVal =>
      simpa [mutOperandsOnly, evalOperandsLTR, hoistNonRefEffects] using ih (st.write target newVal)

private theorem pure_only_preserves_store (ops : List CallOperand) (st : GlobalStore) :
    (evalOperandsLTR (pureOperandsOnly ops) st).2 = st := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | refVar _ => simpa [pureOperandsOnly, evalOperandsLTR] using ih
    | lit _ => simpa [pureOperandsOnly, evalOperandsLTR] using ih
    | mutExpr _ _ _ => exact ih

private theorem eval_append_snd (xs ys : List CallOperand) (st : GlobalStore) :
    (evalOperandsLTR (xs ++ ys) st).2 = (evalOperandsLTR ys (evalOperandsLTR xs st).2).2 := by
  induction xs generalizing st with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | refVar _ => simpa [evalOperandsLTR] using ih st
    | lit _ => simpa [evalOperandsLTR] using ih st
    | mutExpr target newVal retVal =>
      simpa [evalOperandsLTR] using ih (st.write target newVal)

/-- **Theorem 32 (R7RS §4.1.3/§4.2.2 Permutation Admissibility + `StrictLTR` Equivalence)**:
    (a) Under R7RS `unspecifiedPermutation`, `evalOperandsHoisted ops st` ALWAYS produces the
        exact final store of the valid sequential permutation `mutOperandsOnly ops ++ pureOperandsOnly ops`
        (so safe call reordering is R7RS-permitted, NOT a miscompilation);
    (b) Under `strictLTR` (or whenever `refsDisjointFromLaterWrites ops` holds),
        `evalOperandsHoisted ops st = evalOperandsLTR ops st`. -/
theorem hoisted_lowering_is_valid_r7rs_permutation
    (ops : List CallOperand) (st : GlobalStore) :
    (evalOperandsHoisted ops st).2 =
      (evalOperandsLTR (mutOperandsOnly ops ++ pureOperandsOnly ops) st).2 ∧
    (refsDisjointFromLaterWrites ops → evalOperandsHoisted ops st = evalOperandsLTR ops st) := by
  constructor
  · rw [eval_append_snd, pure_only_preserves_store, mut_only_snd_eq_hoist]
    rfl
  · intro hDisj
    induction ops generalizing st with
    | nil => rfl
    | cons op rest ih =>
      cases op with
      | refVar id =>
        rcases hDisj with ⟨hUnw, hRest⟩
        have hSub := ih st hRest
        have hVal : hoistNonRefEffects rest st id = st id :=
          hoist_preserves_unwritten_id id rest st hUnw
        unfold evalOperandsHoisted evalOperandsLTR
        simp only [hoistNonRefEffects, readOperandsPostHoist]
        rw [hVal]
        have hFst : readOperandsPostHoist (hoistNonRefEffects rest st) rest = (evalOperandsLTR rest st).1 := by
          simpa [evalOperandsHoisted] using congrArg Prod.fst hSub
        have hSnd : hoistNonRefEffects rest st = (evalOperandsLTR rest st).2 :=
          (ltr_snd_eq_hoist rest st).symm
        rw [hFst, hSnd]
      | lit v =>
        have hSub := ih st hDisj
        unfold evalOperandsHoisted evalOperandsLTR
        simp only [hoistNonRefEffects, readOperandsPostHoist]
        have hFst : readOperandsPostHoist (hoistNonRefEffects rest st) rest = (evalOperandsLTR rest st).1 := by
          simpa [evalOperandsHoisted] using congrArg Prod.fst hSub
        have hSnd : hoistNonRefEffects rest st = (evalOperandsLTR rest st).2 :=
          (ltr_snd_eq_hoist rest st).symm
        rw [hFst, hSnd]
      | mutExpr target newVal retVal =>
        have hSub := ih (st.write target newVal) hDisj
        unfold evalOperandsHoisted evalOperandsLTR
        simp only [hoistNonRefEffects, readOperandsPostHoist]
        have hFst :
            readOperandsPostHoist (hoistNonRefEffects rest (st.write target newVal)) rest =
              (evalOperandsLTR rest (st.write target newVal)).1 := by
          simpa [evalOperandsHoisted] using congrArg Prod.fst hSub
        have hSnd :
            hoistNonRefEffects rest (st.write target newVal) =
              (evalOperandsLTR rest (st.write target newVal)).2 :=
          (ltr_snd_eq_hoist rest (st.write target newVal)).symm
        rw [hFst, hSnd]

/-- Models the exact R7RS soundness boundary for call lowering:
    - Safe call (`uncheckedCall = false`): ANY valid sequential permutation is R7RS-sound
      (if the evaluated operator is non-procedure `0`, safe runtime raises a clean type error).
    - Unchecked call (`uncheckedCall = true`, `(declare (not safe))`): R7RS-sound ONLY IF
      the operator value actually read at invocation time is still a valid procedure (`opVal ≠ 0`). -/
def callLoweringR7RSSound (sem : EvalOrderSemantics) (uncheckedCall : Bool)
    (ltrOpVal hoistedOpVal : Nat) : Bool :=
  match sem with
  | .strictLTR =>
    decide (hoistedOpVal = ltrOpVal) && (!uncheckedCall || decide (hoistedOpVal ≠ 0))
  | .unspecifiedPermutation =>
    !uncheckedCall || decide (hoistedOpVal ≠ 0)

/-- **Theorem 33 (Exact R7RS Soundness Boundary — Safe Reordering vs. Unchecked-Call UB)**:
    For `(g-op 1 (begin (set! g-op 0) 2))` with initial `g-op = 7`:
    (a) Under R7RS `unspecifiedPermutation`, a **safe** reordered call is sound (`true`),
        because reading `0` raises a clean `Operator is not a PROCEDURE` error;
    (b) Under R7RS `unspecifiedPermutation`, an **unchecked** `(declare (not safe))` call whose
        operator proof was invalidated by the hoisted mutation violates soundness (`false`, UB);
    (c) Under `strictLTR`, even a safe reordered call violates strict LTR parity (`false`). -/
theorem reordered_unchecked_call_violates_r7rs_soundness :
    let stOp : GlobalStore := fun k => if k = 1 then 7 else 0
    let opsOp : List CallOperand := [.refVar 1, .lit 1, .mutExpr 1 0 2]
    let ltrOp := (evalOperandsLTR opsOp stOp).1.headD 0
    let hoistedOp := (evalOperandsHoisted opsOp stOp).1.headD 0
    ltrOp = 7 ∧ hoistedOp = 0 ∧
    callLoweringR7RSSound .unspecifiedPermutation false ltrOp hoistedOp = true ∧
    callLoweringR7RSSound .unspecifiedPermutation true ltrOp hoistedOp = false ∧
    callLoweringR7RSSound .strictLTR false ltrOp hoistedOp = false := by
  decide

/-- `LeanPoo.Proof.ProofObject` Frame Rule for unchecked-call operator-proof preservation:
    a pre-proved `(declare (not safe))` operator certificate depends ONLY on `.operatorBinding`
    (never on `.disjointVar`). -/
inductive EvalOrderSlotKey where
  | operatorBinding
  | disjointVar
  deriving DecidableEq

abbrev EvalOrderSlotVal : EvalOrderSlotKey → Type
  | .operatorBinding => Nat
  | .disjointVar => Nat

def uncheckedOpProofObligation :
    LeanPoo.Proof.Obligation EvalOrderSlotKey EvalOrderSlotVal where
  dependencies := [.operatorBinding]
  holds := fun s => s .operatorBinding = 7
  stable := by
    intro before after same h
    exact (same .operatorBinding (by simp)).symm.trans h

def baselineCallOrderState :
    LeanPoo.Proof.ProofObject EvalOrderSlotKey EvalOrderSlotVal where
  state := fun
    | .operatorBinding => 7
    | .disjointVar => 0
  obligations := [uncheckedOpProofObligation]

theorem baselineCallOrderCertified :
    LeanPoo.Proof.Certificate baselineCallOrderState := by
  intro ob hMem
  have hEq : ob = uncheckedOpProofObligation := by simpa [baselineCallOrderState] using hMem
  subst ob
  rfl

/-- **Theorem 34 (`LeanPoo` Frame Rule for Unchecked-Call Operator-Proof Preservation)**:
    (a) Mutating `.disjointVar` transports the unchecked operator-is-procedure certificate
        in 1 line via `Core.Transport`;
    (b) Mutating `.operatorBinding` invalidates `LeanPoo.Proof.unaffected`, blocking
        `(declare (not safe))` unchecked call lowering across reordered operands. -/
theorem eval_order_leanpoo_frame_transport_and_invalidation :
    LeanPoo.Proof.Certificate
      (LeanPoo.Proof.append baselineCallOrderState (LeanPoo.Proof.Patch.set .disjointVar 99)) ∧
    ¬ LeanPoo.Proof.unaffected uncheckedOpProofObligation
        (LeanPoo.Proof.Patch.set .operatorBinding 0) :=
  ⟨close_single_set_untouched baselineCallOrderState uncheckedOpProofObligation
      .disjointVar 99 rfl baselineCallOrderCertified (by simp [uncheckedOpProofObligation]),
   set_dependency_invalidates_unaffected uncheckedOpProofObligation
      .operatorBinding 0 (by simp [uncheckedOpProofObligation])⟩

/-! ### 7.3 Identity-Hash Counter Allocation vs. Table-Object Tag Confusion -/

structure EqHashState where
  nextCounter : Nat
  tableTagBits : Nat
  modulus : Nat
  deriving DecidableEq, Repr

/-- Correct eq-hash miss allocation: masks `nextCounter` and increments modulo `modulus`. -/
def allocHashFromCounter (s : EqHashState) : Nat × EqHashState :=
  (s.nextCounter % s.modulus,
   { s with nextCounter := (s.nextCounter + 1) % s.modulus })

/-- Buggy eq-hash miss allocation (`table.ss:698`): masks `tableTagBits` instead of `nextCounter`. -/
def allocHashFromTableTag (s : EqHashState) : Nat × EqHashState :=
  (s.tableTagBits % s.modulus,
   { s with nextCounter := (s.nextCounter + 1) % s.modulus })

/-- **Theorem 35 (Unbounded Counter Distinctness & Range Invariance)**:
    For every `EqHashState` with `modulus ≥ 2`, two consecutive cache-miss allocations via
    `allocHashFromCounter` ALWAYS return distinct hashes (`h1 ≠ h2`), and both hashes
    stay strictly below `modulus`. -/
theorem counter_eq_hash_distinct_for_distinct_allocs
    (s : EqHashState) (hMod : 2 ≤ s.modulus) :
    let (h1, s1) := allocHashFromCounter s
    let (h2, _) := allocHashFromCounter s1
    h1 ≠ h2 ∧ h1 < s.modulus ∧ h2 < s.modulus := by
  simp only [allocHashFromCounter]
  refine ⟨?_, Nat.mod_lt _ (by omega), Nat.mod_lt _ (by omega)⟩
  intro hEq
  have hModEq : ((s.nextCounter + 1) % s.modulus) % s.modulus = (s.nextCounter + 1) % s.modulus :=
    Nat.mod_mod _ _
  rw [hModEq] at hEq
  have h1 : s.nextCounter % s.modulus < s.modulus := Nat.mod_lt _ (by omega)
  by_cases hWrap : s.nextCounter % s.modulus + 1 < s.modulus
  · have hAdd : (s.nextCounter + 1) % s.modulus = s.nextCounter % s.modulus + 1 := by
      rw [Nat.add_mod, Nat.mod_eq_of_lt (by omega : 1 < s.modulus), Nat.mod_eq_of_lt hWrap]
    omega
  · have hTop : s.nextCounter % s.modulus + 1 = s.modulus := by omega
    have hAdd : (s.nextCounter + 1) % s.modulus = 0 := by
      rw [Nat.add_mod, Nat.mod_eq_of_lt (by omega : 1 < s.modulus), hTop, Nat.mod_self]
    omega

/-- **Theorem 36 (Universal 100% Hash Collision under Table-Object Tag Confusion)**:
    For EVERY `EqHashState`, `allocHashFromTableTag` returns the EXACT SAME hash on
    consecutive cache misses regardless of `nextCounter` increments. -/
theorem table_tag_eq_hash_universal_collision (s : EqHashState) :
    let (h1, s1) := allocHashFromTableTag s
    let (h2, _) := allocHashFromTableTag s1
    h1 = h2 := by
  rfl

/-! ### 7.4 Accessor/Mutator Paired Lowering Guard Symmetry & Unified `LeanPoo` Feature Release Contract -/

inductive SlotLoweringKind where
  | uncheckedOp
  | checkedOp
  deriving DecidableEq, Repr

def lowerAccessorGuard (argsOk checked : Bool) : SlotLoweringKind :=
  if argsOk || !checked then .uncheckedOp else .checkedOp

def lowerMutatorGuard (argsOk checked : Bool) : SlotLoweringKind :=
  if argsOk || !checked then .uncheckedOp else .checkedOp

/-- Models `optimize-call.ss:1159`: `(if (or arguments-ok? (not self.slot)) ...)` where
    `self.slot` is a symbol (`slotPresent = true`). -/
def lowerBuggyMutatorGuard (argsOk slotPresent : Bool) : SlotLoweringKind :=
  if argsOk || !slotPresent then .uncheckedOp else .checkedOp

/-- **Theorem 37 (Exact Paired Accessor/Mutator Lowering Symmetry)**:
    When both accessor and mutator test `(or argsOk (not checked))`, lowering choices match identically. -/
theorem paired_accessor_mutator_lowering_exact_symmetry (argsOk checked : Bool) :
    lowerAccessorGuard argsOk checked = lowerMutatorGuard argsOk checked := by
  rfl

/-- **Theorem 38 (Exact Direction Characterization of `(not self.slot)` Typo)**:
    (a) For checked mutators (`checked = true`) with `slotPresent = true`, the typo does NOT
        cause a safety bypass (`lowerBuggyMutatorGuard argsOk true = lowerMutatorGuard argsOk true`);
    (b) For unchecked mutators (`checked = false`) when `argsOk = false`, the typo defeats
        unchecked lowering (`lowerBuggyMutatorGuard false true = .checkedOp ≠ .uncheckedOp`). -/
theorem buggy_slot_guard_breaks_unchecked_mutator_parity :
    (∀ argsOk : Bool, lowerBuggyMutatorGuard argsOk true = lowerMutatorGuard argsOk true) ∧
    (lowerBuggyMutatorGuard false true = .checkedOp ∧ lowerMutatorGuard false false = .uncheckedOp) := by
  refine ⟨?_, rfl, rfl⟩
  intro argsOk
  cases argsOk <;> rfl

/-- Unified `LeanPoo.Functional.ObjectContract` extending compiler soundness with all 4 feature gates:
    SSXI sentinel folding, unchecked-call evaluation order, identity-hash counter allocation,
    and paired accessor/mutator lowering guard symmetry. -/
structure TypedCompilerFeatureConfig where
  base : Pr1507AuditConfig
  ssxiSentinelSound : Bool
  uncheckedCallOpProofPreserved : Bool
  eqHashCounterBound : Bool
  pairedMutatorGuardSymmetric : Bool
  deriving DecidableEq, Repr

inductive TypedCompilerFeatureKey where
  | baseKey (k : Pr1507AuditKey)
  | ssxiSentinelSound
  | uncheckedCallOpProofPreserved
  | eqHashCounterBound
  | pairedMutatorGuardSymmetric
  deriving DecidableEq, Repr

inductive TypedCompilerFeatureIssue where
  | baseIssue (i : Pr1507AuditIssue)
  | unsoundSsxiSentinelFolding
  | uncheckedCallOpProofInvalidated
  | eqHashTableTagCollision
  | pairedMutatorGuardAsymmetry
  deriving DecidableEq, Repr

private def typedCompilerFeatureView : View TypedCompilerFeatureConfig TypedCompilerFeatureKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def baseTypedCompilerContract :
    Contract TypedCompilerFeatureConfig TypedCompilerFeatureKey Unit TypedCompilerFeatureIssue where
  view := typedCompilerFeatureView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    (if cfg.base.uncheckedLoweringProven then [] else [.rejected path (.baseIssue .unprovenUncheckedLowering)]) ++
    (if cfg.base.ssxiEpochFenced then [] else [.rejected path (.baseIssue .staleSsxiEpoch)]) ++
    (if cfg.base.zeroDebugAdmissionLeaks then [] else [.rejected path (.baseIssue .debugOnlyAdmissionLeak)])
  validInventory := Or.inl rfl

def typedCompilerFeatureGatesExt (cfg : TypedCompilerFeatureConfig) (path : List TypedCompilerFeatureKey) :
    List (Issue TypedCompilerFeatureKey TypedCompilerFeatureIssue) :=
  (if cfg.ssxiSentinelSound then [] else [.rejected path .unsoundSsxiSentinelFolding]) ++
  (if cfg.uncheckedCallOpProofPreserved then [] else [.rejected path .uncheckedCallOpProofInvalidated]) ++
  (if cfg.eqHashCounterBound then [] else [.rejected path .eqHashTableTagCollision]) ++
  (if cfg.pairedMutatorGuardSymmetric then [] else [.rejected path .pairedMutatorGuardAsymmetry])

/-- **Theorem 39 (`LeanPoo` 2-Step Refinement Preserves All Feature Soundness Rejections)**:
    Layering the 4 feature soundness gates AND any downstream Aitia/Marlin host policy extension
    monotonically preserves every rejection from `baseTypedCompilerContract`. -/
theorem typedCompilerFeatureContract_preserves_rejection
    (hostAuditExt : TypedCompilerFeatureConfig → List TypedCompilerFeatureKey →
      List (Issue TypedCompilerFeatureKey TypedCompilerFeatureIssue))
    (cfg : TypedCompilerFeatureConfig) (path : List TypedCompilerFeatureKey)
    (hRej : diagnose baseTypedCompilerContract cfg path ≠ []) :
    diagnose (refine (refine baseTypedCompilerContract typedCompilerFeatureGatesExt) hostAuditExt) cfg path ≠ [] :=
  refine_two_step_preserves_rejection baseTypedCompilerContract typedCompilerFeatureGatesExt hostAuditExt cfg path hRej

/-- **Theorem 40 (`LeanPoo` Feature-Specific Rejection Witnesses)**:
    Violating ANY ONE of the 4 feature soundness gates (`ssxiSentinelSound`,
    `uncheckedCallOpProofPreserved`, `eqHashCounterBound`, `pairedMutatorGuardSymmetric`)
    causes `diagnose (refine baseTypedCompilerContract typedCompilerFeatureGatesExt)` to reject (`≠ []`). -/
theorem typedCompilerFeatureContract_rejects_each_feature_defect :
    let okBase : Pr1507AuditConfig := {
      uncheckedLoweringProven := true
      ssxiEpochFenced := true
      zeroDebugAdmissionLeaks := true
      o0O1AsanDifferentialClean := true
      funcSecAt1O1Preserved := true
    }
    let c := refine baseTypedCompilerContract typedCompilerFeatureGatesExt
    diagnose c { base := okBase, ssxiSentinelSound := false, uncheckedCallOpProofPreserved := true, eqHashCounterBound := true, pairedMutatorGuardSymmetric := true } [] ≠ [] ∧
    diagnose c { base := okBase, ssxiSentinelSound := true, uncheckedCallOpProofPreserved := false, eqHashCounterBound := true, pairedMutatorGuardSymmetric := true } [] ≠ [] ∧
    diagnose c { base := okBase, ssxiSentinelSound := true, uncheckedCallOpProofPreserved := true, eqHashCounterBound := false, pairedMutatorGuardSymmetric := true } [] ≠ [] ∧
    diagnose c { base := okBase, ssxiSentinelSound := true, uncheckedCallOpProofPreserved := true, eqHashCounterBound := true, pairedMutatorGuardSymmetric := false } [] ≠ [] := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> simp [refine, diagnose, baseTypedCompilerContract, typedCompilerFeatureGatesExt,
    typedCompilerFeatureView, required, extras, LeanPoo.Functional.ObjectDiagnostics.andThen,
    LeanPoo.Functional.ObjectDiagnostics.all, List.filterMap_nil]

end TypedCompilerFeatureSoundness

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
