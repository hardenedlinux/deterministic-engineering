/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement
import DeterministicEngineering.Core.Transport
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.FeatureOperationalSoundness

namespace DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness

open DeterministicEngineering.Core.Transport
open LeanPoo.Functional.ObjectContract

/-! ## Section 9: Blank-Allocator Slot Invariants, Non-Boolean Truthy Returns, Buffered Put-Back Cursor/Pool Conservation, Epistemic Conflict Dominance & Bounded Lock Retry -/

section DesignAndEpistemicSoundness

/-! ### 9.1 Blank Allocator (`new-instance`) vs. Non-Nullable Typed Slot Contracts -/

structure BlankAllocatorContract where
  fillsSlotsWithFalse : Bool
  hasNonNullableTypedSlot : Bool
  rejectsNonNullableClasses : Bool
  o1AssumesSlotContractOnRead : Bool
  deriving DecidableEq, Repr

/-- A public `#f`-initializing blank allocator (`new-instance`) preserves `-O1` typed-slot
    soundness iff either it does not write `#f`, the target class has no non-nullable typed
    slots, the allocator rejects classes with non-nullable slots, or `-O1` does not assume
    slot contracts on reads. -/
def blankAllocatorSound (c : BlankAllocatorContract) : Bool :=
  !(c.fillsSlotsWithFalse && c.hasNonNullableTypedSlot &&
    !c.rejectsNonNullableClasses && c.o1AssumesSlotContractOnRead)

/-- **Theorem 49 (Blank-Allocator Typed-Slot Soundness)**:
    Exact sound and complete characterization preventing uninitialized `#f` from escaping
    into `-O1` unchecked primitives (`##string-length`, `##fx+`). -/
theorem blank_allocator_preserves_slot_contracts_iff (c : BlankAllocatorContract) :
    blankAllocatorSound c = true ↔
      (c.fillsSlotsWithFalse = true →
       c.hasNonNullableTypedSlot = true →
       c.o1AssumesSlotContractOnRead = true →
       c.rejectsNonNullableClasses = true) := by
  cases c with
  | mk f nn rej o1 =>
    cases f <;> cases nn <;> cases rej <;> cases o1 <;>
      simp [blankAllocatorSound]

/-- **Theorem 50 (Countermodel — Uninitialized `#f` Escape via Public `new-instance`)**:
    Allowing a `#f`-filling public allocator on a class with a non-nullable `:string`/`:fixnum`
    slot while `-O1` lowers slot reads to unchecked primitives ALWAYS violates type soundness. -/
theorem blank_allocator_on_non_nullable_slot_causes_o1_ub :
    blankAllocatorSound
      { fillsSlotsWithFalse := true
        hasNonNullableTypedSlot := true
        rejectsNonNullableClasses := false
        o1AssumesSlotContractOnRead := true } = false := by
  rfl

/-! ### 9.2 Non-Boolean Truthy Return Contracts (`string-contains`, `every`, `vector-every`) -/

inductive ExtendedReturnType where
  | tBool
  | tMaybeFixnum
  | tAny
  deriving DecidableEq, Repr

def valIsBool : RuntimeVal → Bool
  | .boolFalse => true
  | _ => false

def foldIsBool : ExtendedReturnType → Option Bool
  | .tBool => some true
  | .tMaybeFixnum => none
  | .tAny => none

def foldIsFixnumExt : ExtendedReturnType → Option Bool
  | .tBool => some false
  | .tMaybeFixnum => none
  | .tAny => none

/-- **Theorem 51 (Non-Boolean Truthy Return Folding Soundness)**:
    Widening truthy index/value-returning primitives (`string-contains`, `every`, `vector-every`)
    to `tMaybeFixnum` or `tAny` disables unsound `boolean?`/`fixnum?` constant folding. -/
theorem truthy_non_boolean_ssxi_folding_sound :
    foldIsBool .tMaybeFixnum = none ∧
    foldIsFixnumExt .tMaybeFixnum = none ∧
    foldIsBool .tAny = none ∧
    foldIsFixnumExt .tAny = none := by
  exact ⟨rfl, rfl, rfl, rfl⟩

/-- **Theorem 52 (Countermodel — Declaring `boolean::t` on Index/Truthy Builtins)**:
    Declaring `.tBool` on a primitive that returns fixnum `6` or `42` causes `-O1` to fold
    `boolean?` to `true` and `fixnum?` to `false` on a real fixnum value. -/
theorem declared_bool_on_fixnum_return_miscompiles :
    let v : RuntimeVal := .fix 6
    foldIsBool .tBool = some true ∧ valIsBool v = false ∧
    foldIsFixnumExt .tBool = some false ∧ valMatchesBase v .tFix = true := by
  decide

/-! ### 9.3 Buffered-IO `put-back` Cursor Reset & Buffer-Pool Ownership Conservation -/

/-- Models the logical unread slice `[rlo, rhi)` after growing a buffered reader and
    writing `prev` at offset `0` followed by `unread` at offset `prev.length`. -/
def sliceList (xs : List Nat) (lo hi : Nat) : List Nat :=
  (xs.drop lo).take (hi - lo)

/-- **Theorem 53 (Put-Back Grow Cursor Invariant)**:
    Writing `prev` at `0` and shifting `unread` to `prev.length` preserves the exact logical
    byte stream `prev ++ unread` when `rlo' = 0` and `rhi' = prev.length + unread.length`. -/
theorem put_back_grow_preserves_byte_stream
    (prev unread : List Nat) :
    sliceList (prev ++ unread) 0 (prev.length + unread.length) = prev ++ unread := by
  simp [sliceList, ← List.length_append]

/-- **Theorem 54 (Countermodel — Forgotten `rlo := 0` Drops First `rlo` Put-Back Bytes)**:
    Leaving `rlo = 2` unchanged after placing `[1, 2, 3, 4, 5]` at index `0` and `[12, 13]`
    at index `5` silently drops `[1, 2]` and yields `[3, 4, 5, 12, 13]`. -/
theorem forgotten_rlo_reset_drops_prefix_bytes :
    let prev := [1, 2, 3, 4, 5]
    let unread := [12, 13]
    sliceList (prev ++ unread) 0 7 = [1, 2, 3, 4, 5, 12, 13] ∧
    sliceList (prev ++ unread) 2 7 = [3, 4, 5, 12, 13] := by
  decide

/-! ### 9.4 Epistemic Conflict Dominance in Horn-Clause Saturation (`inference.ss`) -/

inductive EpistemicAnswer where
  | proven
  | refuted
  | unknown
  deriving DecidableEq, Repr

/-- Shipped optimistic resolution: checks `hasGoal` before `hasContrary`, so a contradictory
    fact table (`hasGoal = true ∧ hasContrary = true`) returns `.proven`. -/
def resolveOptimistic (hasGoal hasContrary : Bool) : EpistemicAnswer :=
  if hasGoal then .proven
  else if hasContrary then .refuted
  else .unknown

/-- Conflict-dominated resolution: when both `goal` and `(refutes goal)` hold, fails closed
    (never returns `.proven` to authorize unchecked lowering). -/
def resolveConflictDominated (hasGoal hasContrary : Bool) : EpistemicAnswer :=
  if hasGoal && hasContrary then .unknown
  else if hasGoal then .proven
  else if hasContrary then .refuted
  else .unknown

/-- **Theorem 55 (Epistemic Conflict Dominance)**:
    Under `resolveConflictDominated`, `.proven` is returned iff `hasGoal = true ∧ hasContrary = false`,
    guaranteeing no inconsistent fact table authorizes unchecked lowering. -/
theorem epistemic_conflict_dominance_iff (hasGoal hasContrary : Bool) :
    resolveConflictDominated hasGoal hasContrary = .proven ↔
      (hasGoal = true ∧ hasContrary = false) := by
  cases hasGoal <;> cases hasContrary <;> simp [resolveConflictDominated]

/-- **Theorem 56 (Countermodel — Optimistic Proven-First Precedence)**:
    Under `resolveOptimistic`, a contradictory state (`hasGoal = true, hasContrary = true`)
    still returns `.proven`, unlike `resolveConflictDominated` which fails closed to `.unknown`. -/
theorem optimistic_saturation_returns_proven_on_contradiction :
    resolveOptimistic true true = .proven ∧
    resolveConflictDominated true true = .unknown := by
  exact ⟨rfl, rfl⟩

/-! ### 9.5 Lock-Acquisition Error Partition, Bounded Retry & Unified `LeanPoo` Design Gate -/

inductive LockCreateError where
  | eexist
  | eacces
  | erofs
  | enospc
  deriving DecidableEq, Repr

inductive LockRetryAction where
  | retryWithBackoff
  | failClosed
  deriving DecidableEq, Repr

/-- Sound lock-acquisition policy: retries ONLY on benign `eexist` while `attemptsLeft > 0`;
    immediately fails closed on fatal filesystem errors (`eacces`, `erofs`, `enospc`) or budget exhaustion. -/
def classifyLockError (err : LockCreateError) (attemptsLeft : Nat) : LockRetryAction :=
  match err with
  | .eexist => if 0 < attemptsLeft then .retryWithBackoff else .failClosed
  | .eacces | .erofs | .enospc => .failClosed

/-- **Theorem 57 (Bounded Lock Retry & Zero Fatal-Error Masking)**:
    (a) Fatal filesystem errors (`eacces`, `erofs`, `enospc`) ALWAYS fail closed for every `attemptsLeft`;
    (b) Exhausting `attemptsLeft = 0` ALWAYS fails closed even on `eexist` (preventing stale-lock hang). -/
theorem lock_retry_preserves_fatal_errors_and_bounds_eexist (attemptsLeft : Nat) :
    classifyLockError .eacces attemptsLeft = .failClosed ∧
    classifyLockError .erofs attemptsLeft = .failClosed ∧
    classifyLockError .enospc attemptsLeft = .failClosed ∧
    classifyLockError .eexist 0 = .failClosed := by
  exact ⟨rfl, rfl, rfl, rfl⟩

/-- Unified `LeanPoo.Functional.ObjectContract` 2-step refinement gate over Section 9 design invariants. -/
structure DesignEpistemicConfig where
  blankAllocatorSlotSafe : Bool
  nonBooleanTruthySsxiSafe : Bool
  bufferedPutBackCursorSafe : Bool
  epistemicConflictDominated : Bool
  lockRetryBoundedAndFailClosed : Bool
  deriving DecidableEq, Repr

inductive DesignEpistemicKey where
  | blankAllocatorSlotSafe
  | nonBooleanTruthySsxiSafe
  | bufferedPutBackCursorSafe
  | epistemicConflictDominated
  | lockRetryBoundedAndFailClosed
  deriving DecidableEq, Repr

inductive DesignEpistemicIssue where
  | blankAllocatorNonNullableEscape
  | truthyBuiltinDeclaredBoolean
  | putBackCursorOrPoolCorrupted
  | optimisticContradictionProven
  | unboundedOrFatalMaskingLockRetry
  deriving DecidableEq, Repr

private def designEpistemicView : View DesignEpistemicConfig DesignEpistemicKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def baseDesignEpistemicContract :
    Contract DesignEpistemicConfig DesignEpistemicKey Unit DesignEpistemicIssue where
  view := designEpistemicView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    (if cfg.blankAllocatorSlotSafe then [] else [.rejected path .blankAllocatorNonNullableEscape]) ++
    (if cfg.nonBooleanTruthySsxiSafe then [] else [.rejected path .truthyBuiltinDeclaredBoolean]) ++
    (if cfg.bufferedPutBackCursorSafe then [] else [.rejected path .putBackCursorOrPoolCorrupted])
  validInventory := Or.inl rfl

def designEpistemicExtendedGates (cfg : DesignEpistemicConfig) (path : List DesignEpistemicKey) :
    List (Issue DesignEpistemicKey DesignEpistemicIssue) :=
  (if cfg.epistemicConflictDominated then [] else [.rejected path .optimisticContradictionProven]) ++
  (if cfg.lockRetryBoundedAndFailClosed then [] else [.rejected path .unboundedOrFatalMaskingLockRetry])

/-- **Theorem 58 (`LeanPoo` 2-Step Refinement Preserves All Design & Epistemic Rejections)**:
    Layering epistemic conflict dominance + bounded lock-retry checks AND any downstream
    host policy extension monotonically preserves every rejection from `baseDesignEpistemicContract`. -/
theorem designEpistemicContract_preserves_rejection
    (hostAuditExt : DesignEpistemicConfig → List DesignEpistemicKey →
      List (Issue DesignEpistemicKey DesignEpistemicIssue))
    (cfg : DesignEpistemicConfig) (path : List DesignEpistemicKey)
    (hRej : diagnose baseDesignEpistemicContract cfg path ≠ []) :
    diagnose (refine (refine baseDesignEpistemicContract designEpistemicExtendedGates) hostAuditExt) cfg path ≠ [] :=
  refine_two_step_preserves_rejection baseDesignEpistemicContract designEpistemicExtendedGates hostAuditExt cfg path hRej

end DesignAndEpistemicSoundness

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
