/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement

namespace DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness

open LeanPoo.Functional.ObjectContract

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

end DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness
