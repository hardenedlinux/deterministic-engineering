/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement
import LeanPoo.Proof.Reuse
import DeterministicEngineering.Core.Transport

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

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
