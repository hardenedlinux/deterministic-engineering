/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement
import LeanPoo.Proof.Reuse
import DeterministicEngineering.Core.Transport
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.UncheckedLoweringCore

namespace DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness

open DeterministicEngineering.Core.Transport
open LeanPoo.Functional.ObjectContract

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
