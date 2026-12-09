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

/-! ### 9F. Method Specializer Cross-Class Accessor/Mutator & Slot-Contract Soundness -/

/-- A receiver-targeted slot operation considered by a method specializer (`optimize-spec`):
    `receiverIsSubclassOfOpClass` holds when the concrete specialized class inherits from the
    accessor/mutator's declaring class; `targetSlotHasContract` holds when the concrete receiver's
    resolved slot enforces a type contract; `opEnforcesSlotContract` holds when the lowered form
    still checks that contract on writes. -/
structure ReceiverSlotOp where
  isMutator : Bool
  receiverIsSubclassOfOpClass : Bool
  targetSlotHasContract : Bool
  opEnforcesSlotContract : Bool
  deriving DecidableEq, Repr

inductive SpecializedSlotOutcome where
  | safeUncheckedOp
  | notAnInstance
  | crossClassSlotLeak
  | typedSlotPoisonedUB
  deriving DecidableEq, Repr

/-- Exact soundness guard for lowering a checked receiver accessor/mutator into `%#struct-unchecked-*`:
    the concrete receiver class MUST inherit from the operation's declaring class, AND mutating a
    contract-bearing slot MUST NOT bypass the slot's type contract. -/
def specializerAllowsUncheckedSlotOp (op : ReceiverSlotOp) : Bool :=
  op.receiverIsSubclassOfOpClass &&
  (!op.isMutator || !op.targetSlotHasContract || op.opEnforcesSlotContract)

/-- Reference checked semantics (e.g. `-O0`): rejects non-subclasses immediately with `.notAnInstance`. -/
def evalCheckedSlotOp (op : ReceiverSlotOp) : SpecializedSlotOutcome :=
  if !op.receiverIsSubclassOfOpClass then .notAnInstance
  else if op.isMutator && op.targetSlotHasContract && !op.opEnforcesSlotContract then .typedSlotPoisonedUB
  else .safeUncheckedOp

/-- Unsound name-only specializer (resolves `(class-slot-offset $klass slot)` without checking
    `subclass? $klass K` or slot contracts). -/
def evalNameOnlySpecializer (op : ReceiverSlotOp) : SpecializedSlotOutcome :=
  if op.isMutator && op.targetSlotHasContract && !op.opEnforcesSlotContract then .typedSlotPoisonedUB
  else if !op.receiverIsSubclassOfOpClass then .crossClassSlotLeak
  else .safeUncheckedOp

/-- **Theorem 59 (Method Specializer Receiver-Class & Slot-Contract Soundness)**:
    Lowering a receiver slot operation to `%#struct-unchecked-ref`/`%#struct-unchecked-set!`
    matches checked semantics with `.safeUncheckedOp` **if and only if** the concrete receiver
    is a subclass of the operation's declaring class AND (for mutators) no target slot contract
    is bypassed. -/
theorem specializer_unchecked_slot_op_sound_iff (op : ReceiverSlotOp) :
    specializerAllowsUncheckedSlotOp op = true ↔
      (op.receiverIsSubclassOfOpClass = true ∧
       (op.isMutator = true → op.targetSlotHasContract = true → op.opEnforcesSlotContract = true)) := by
  cases op with
  | mk m sub tc enf =>
    cases m <;> cases sub <;> cases tc <;> cases enf <;> decide

/-- **Theorem 60 (Cross-Class Accessor/Mutator Specializer Countermodels)**:
    When a method on class `A` (with typed slot `x : :string`) invokes an unrelated class `B`'s
    checked accessor/mutator (`B-x` / `B-x-set!`) on `self`:
    (a) Checked semantics rejects both with `.notAnInstance`;
    (b) A name-only specializer turns `(B-x-set! self v)` into `.typedSlotPoisonedUB` (writing an
        unvalidated value into `A`'s typed slot, crashing `-O1` consumers) and turns `(B-x self)`
        into `.crossClassSlotLeak`;
    (c) `specializerAllowsUncheckedSlotOp` rejects both. -/
theorem cross_class_mutator_specializer_poisons_typed_slot :
    let mutOp : ReceiverSlotOp :=
      { isMutator := true
        receiverIsSubclassOfOpClass := false
        targetSlotHasContract := true
        opEnforcesSlotContract := false }
    let accOp : ReceiverSlotOp :=
      { isMutator := false
        receiverIsSubclassOfOpClass := false
        targetSlotHasContract := true
        opEnforcesSlotContract := false }
    evalCheckedSlotOp mutOp = .notAnInstance ∧
    evalNameOnlySpecializer mutOp = .typedSlotPoisonedUB ∧
    specializerAllowsUncheckedSlotOp mutOp = false ∧
    evalCheckedSlotOp accOp = .notAnInstance ∧
    evalNameOnlySpecializer accOp = .crossClassSlotLeak ∧
    specializerAllowsUncheckedSlotOp accOp = false := by
  decide

/-! ### 9G. Macro Dispatch Fender Binder Coherence (Dead-Clause Soundness) -/

/-- A `syntax-case` dispatch clause whose pattern binds `patternBinder` and whose fender queries
    `fenderQueryId` (e.g. `syntax-local-setf-macro?`). -/
structure MacroDispatchClause where
  patternBinder : String
  fenderQueryId : String
  bodyTargetId : String
  deriving DecidableEq, Repr

inductive MacroDispatchOutcome where
  | appliedRegisteredExpander
  | fellThroughToFallback
  deriving DecidableEq, Repr

def evalMacroDispatch (c : MacroDispatchClause) (expanderRegistered : Bool) : MacroDispatchOutcome :=
  if expanderRegistered && (c.fenderQueryId == c.patternBinder) then
    .appliedRegisteredExpander
  else
    .fellThroughToFallback

/-- **Theorem 61 (Macro Fender Binder Coherence Iff)**:
    When a custom expander is registered, a `syntax-case` dispatch clause invokes it
    **if and only if** the fender queries the exact pattern-bound identifier. -/
theorem macro_fender_binder_coherence_iff (c : MacroDispatchClause) :
    evalMacroDispatch c true = .appliedRegisteredExpander ↔
      c.fenderQueryId = c.patternBinder := by
  unfold evalMacroDispatch
  simp

/-- **Theorem 62 (Unbound Fender Identifier Renders Dispatch Clause Universally Dead)**:
    For ANY `expanderRegistered : Bool`, if `c.fenderQueryId ≠ c.patternBinder` (e.g. `"setfid"`
    vs `"setf-id"`), the clause can NEVER fire and ALWAYS falls through to `.fellThroughToFallback`. -/
theorem unbound_fender_identifier_renders_clause_dead
    (c : MacroDispatchClause) (hNe : c.fenderQueryId ≠ c.patternBinder)
    (expanderRegistered : Bool) :
    evalMacroDispatch c expanderRegistered = .fellThroughToFallback := by
  unfold evalMacroDispatch
  have hBeq : (c.fenderQueryId == c.patternBinder) = false := beq_false_of_ne hNe
  simp [hBeq]

/-- Unified `LeanPoo.Functional.ObjectContract` 2-step refinement gate over Section 9 design invariants. -/
structure DesignEpistemicConfig where
  blankAllocatorSlotSafe : Bool
  nonBooleanTruthySsxiSafe : Bool
  bufferedPutBackCursorSafe : Bool
  epistemicConflictDominated : Bool
  lockRetryBoundedAndFailClosed : Bool
  specializerClassAndContractSafe : Bool
  macroFenderBinderCoherent : Bool
  deriving DecidableEq, Repr

inductive DesignEpistemicKey where
  | blankAllocatorSlotSafe
  | nonBooleanTruthySsxiSafe
  | bufferedPutBackCursorSafe
  | epistemicConflictDominated
  | lockRetryBoundedAndFailClosed
  | specializerClassAndContractSafe
  | macroFenderBinderCoherent
  deriving DecidableEq, Repr

inductive DesignEpistemicIssue where
  | blankAllocatorNonNullableEscape
  | truthyBuiltinDeclaredBoolean
  | putBackCursorOrPoolCorrupted
  | optimisticContradictionProven
  | unboundedOrFatalMaskingLockRetry
  | specializerCrossClassOrContractBypass
  | macroFenderUnboundDeadClause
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
  (if cfg.lockRetryBoundedAndFailClosed then [] else [.rejected path .unboundedOrFatalMaskingLockRetry]) ++
  (if cfg.specializerClassAndContractSafe then [] else [.rejected path .specializerCrossClassOrContractBypass]) ++
  (if cfg.macroFenderBinderCoherent then [] else [.rejected path .macroFenderUnboundDeadClause])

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
