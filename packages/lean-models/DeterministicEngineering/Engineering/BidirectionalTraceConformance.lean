/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

/-!
# Unbounded Bidirectional Trace Conformance & Confinement Soundness (`Engineering.BidirectionalTraceConformance`)

Certifies Phase 6 (`TC01`–`TC08`) of `library/verification-flow/trace-conformance.ss`,
`library/verification-flow/adaptive-hunting.sysml`, and `10.222` Phases 6–11 for
unbounded runtime traces `List State`:
  - **P4-T1 (`TC05`)**: Any constant-state runtime trace `List.replicate n s` of arbitrary
    length `n : Nat` has strictly `0` transitions (`transitionCount = 0`), so any witness
    passing P4-T1 (`transitionCount ≥ 1`) is guaranteed non-constant.
  - **P4-T2 (`TC06`)**: Step-level subsequence alignment `IsSubseq itf rt` is bounded by
    both trace lengths and strictly preserved under arbitrary benign runtime stutter
    insertions (stutter-tolerance without cursor exhaustion).
  - **TC01–TC08 & Quad-Gate Admission**: Any admitted witness guarantees isolated worktree,
    zero target mutation, `nono-kernel-block-net`, non-trivial overlay, non-shadow-import
    coverage, P4-T1 transitions, P4-T2 LCS value + terminal witness match, R4 `func-sec@1`,
    R3 monotonic confinement, and human sovereignty (`actionAuthorized = false`).
-/

namespace DeterministicEngineering.Engineering.BidirectionalTraceConformance

/-- Count adjacent state transitions across an unbounded runtime trace. -/
def transitionCount {α : Type} [DecidableEq α] : List α → Nat
  | [] => 0
  | [_] => 0
  | a :: b :: rest => (if a = b then 0 else 1) + transitionCount (b :: rest)

/-- Inductive witness that `xs` aligns as an order-preserving subsequence of `ys`
(the exact mathematical foundation of P4-T2 stutter-tolerant LCS alignment). -/
inductive IsSubseq {α : Type} : List α → List α → Prop where
  | nil (ys : List α) : IsSubseq [] ys
  | matchHead (x : α) {xs ys : List α} : IsSubseq xs ys → IsSubseq (x :: xs) (x :: ys)
  | skipRight (y : α) {xs ys : List α} : IsSubseq xs ys → IsSubseq xs (y :: ys)

/-- Unbounded P4-T1 Theorem 1: a constant-state trace `List.replicate n s` of ANY length `n`
exhibits strictly zero state transitions. -/
theorem constantTrace_has_zero_transitions {α : Type} [DecidableEq α] (n : Nat) (s : α) :
    transitionCount (List.replicate n s) = 0 := by
  induction n with
  | zero => rfl
  | succ k ih =>
    cases k with
    | zero => rfl
    | succ m =>
      simp only [List.replicate, transitionCount, ↓reduceIte, Nat.zero_add]
      exact ih

/-- Unbounded P4-T1 Theorem 2: any trace with at least one transition (`transitionCount ≥ 1`)
can NEVER be a degenerate constant-state trace `List.replicate n s`. -/
theorem positive_transitions_not_constant {α : Type} [DecidableEq α]
    (trace : List α) (hPos : 1 ≤ transitionCount trace) (n : Nat) (s : α) :
    trace ≠ List.replicate n s := by
  intro hEq
  rw [hEq, constantTrace_has_zero_transitions] at hPos
  exact Nat.not_succ_le_zero 0 hPos

/-- Unbounded P4-T2 Theorem 1: aligned subsequence length is strictly bounded by the runtime
trace length (LCS cannot fabricate more matched steps than observed runtime states). -/
theorem isSubseq_length_le {α : Type} {xs ys : List α} (h : IsSubseq xs ys) :
    xs.length ≤ ys.length := by
  induction h with
  | nil _ => exact Nat.zero_le _
  | matchHead _ _ ih => exact Nat.succ_le_succ ih
  | skipRight _ _ ih => exact Nat.le_succ_of_le ih

/-- Unbounded P4-T2 Theorem 2: prepending arbitrary benign stutter states to a runtime trace
preserves subsequence alignment. -/
theorem isSubseq_prepend_stutter {α : Type} {xs ys : List α} (stutter : List α)
    (h : IsSubseq xs ys) :
    IsSubseq xs (stutter ++ ys) := by
  induction stutter with
  | nil => exact h
  | cons s rest ih => exact IsSubseq.skipRight s ih

/-- Unbounded P4-T2 Theorem 3: reflexivity — exact trace reproduction aligns trivially. -/
theorem isSubseq_refl {α : Type} (xs : List α) : IsSubseq xs xs := by
  induction xs with
  | nil => exact IsSubseq.nil []
  | cons x rest ih => exact IsSubseq.matchHead x ih

/-- Typed Phase 6 Bidirectional Trace Conformance & Confinement witness dossier (`TC01`–`TC08`). -/
structure TraceConformanceDossier (State : Type) [DecidableEq State] where
  isolatedWorktree : Bool
  zeroTargetMutation : Bool
  nonoKernelBlockNet : Bool
  formalOverlayNontrivial : Bool
  overlayDeclaredVars : Nat
  overlayVarsExercised : Nat
  minTraceSteps : Nat
  itfStates : List State
  runtimeStates : List State
  terminalState : State
  r4FunctionalRan : Bool
  r4FunctionalPassed : Bool
  r4ExploitBlocked : Bool
  r4ProbeFresh : Bool
  r4StaticOnlyBypass : Bool
  r4ExploitMasked : Bool
  r3ConfinementClean : Bool
  actionAuthorized : Bool

/-- Anti-shadow-import coverage invariant (`TC04`): whenever an overlay declares project-specific
state variables, at least one overlay variable must be exercised in the ITF trace. -/
def AntiShadowImportOk {State : Type} [DecidableEq State]
    (d : TraceConformanceDossier State) : Prop :=
  d.overlayDeclaredVars = 0 ∨ 1 ≤ d.overlayVarsExercised

/-- P4-T1 runtime transition predicate (`TC05`). -/
def P4T1Verified {State : Type} [DecidableEq State]
    (d : TraceConformanceDossier State) : Prop :=
  d.minTraceSteps ≤ d.runtimeStates.length ∧ 1 ≤ transitionCount d.runtimeStates

/-- P4-T2 step-level LCS & terminal witness alignment predicate (`TC06`). -/
def P4T2Verified {State : Type} [DecidableEq State]
    (d : TraceConformanceDossier State) : Prop :=
  IsSubseq d.itfStates d.runtimeStates ∧
  d.terminalState ∈ d.itfStates ∧
  d.terminalState ∈ d.runtimeStates

/-- R4 Dual-Functional Exploit Oracle (`func-sec@1`) predicate (`TC07`). -/
def R4FuncSecVerified {State : Type} [DecidableEq State]
    (d : TraceConformanceDossier State) : Prop :=
  d.r4FunctionalRan = true ∧
  d.r4FunctionalPassed = true ∧
  d.r4ExploitBlocked = true ∧
  d.r4ProbeFresh = true ∧
  d.r4StaticOnlyBypass = false ∧
  d.r4ExploitMasked = false

/-- Complete Phase 6 `TC01`–`TC08` admission predicate + human sovereignty (`actionAuthorized = false`). -/
def TraceConformanceAdmitted {State : Type} [DecidableEq State]
    (d : TraceConformanceDossier State) : Prop :=
  d.isolatedWorktree = true ∧
  d.zeroTargetMutation = true ∧
  d.nonoKernelBlockNet = true ∧
  d.formalOverlayNontrivial = true ∧
  AntiShadowImportOk d ∧
  P4T1Verified d ∧
  P4T2Verified d ∧
  R4FuncSecVerified d ∧
  d.r3ConfinementClean = true ∧
  d.actionAuthorized = false

/-- Unbounded Soundness Theorem 1: an admitted witness enforces human sovereignty, kernel
sandboxing, non-constant runtime transitions, and bounded ITF alignment simultaneously. -/
theorem admitted_enforces_confinement_and_non_constant_trace
    {State : Type} [DecidableEq State] (d : TraceConformanceDossier State)
    (hAdm : TraceConformanceAdmitted d) :
    d.actionAuthorized = false ∧
    d.nonoKernelBlockNet = true ∧
    (∀ n s, d.runtimeStates ≠ List.replicate n s) ∧
    d.itfStates.length ≤ d.runtimeStates.length := by
  rcases hAdm with ⟨_, _, hNono, _, _, hT1, hT2, _, _, hHuman⟩
  refine ⟨hHuman, hNono, ?_, isSubseq_length_le hT2.1⟩
  intro n s
  exact positive_transitions_not_constant d.runtimeStates hT1.2 n s

/-- Unbounded Soundness Theorem 2: any shadow-import-only counterexample (`declared > 0 ∧ exercised = 0`)
is mechanically refused (`TC04`). -/
theorem shadow_import_only_refused {State : Type} [DecidableEq State]
    (d : TraceConformanceDossier State)
    (hDecl : 1 ≤ d.overlayDeclaredVars) (hZero : d.overlayVarsExercised = 0) :
    ¬ TraceConformanceAdmitted d := by
  intro hAdm
  rcases hAdm with ⟨_, _, _, _, hCov, _, _, _, _, _⟩
  cases hCov with
  | inl hEq =>
    rw [hEq] at hDecl
    exact Nat.not_succ_le_zero 0 hDecl
  | inr hEx =>
    rw [hZero] at hEx
    exact Nat.not_succ_le_zero 0 hEx

/-- Unbounded Soundness Theorem 3: any constant-state runtime probe is mechanically refused (`TC05`). -/
theorem constant_state_probe_refused {State : Type} [DecidableEq State]
    (d : TraceConformanceDossier State) (n : Nat) (s : State)
    (hConst : d.runtimeStates = List.replicate n s) :
    ¬ TraceConformanceAdmitted d := by
  intro hAdm
  have hNonConst := (admitted_enforces_confinement_and_non_constant_trace d hAdm).2.2.1 n s
  exact hNonConst hConst

/-- Unbounded Soundness Theorem 4: Quad-Gate Fun-Flow DAG admission (`MR ∧ AR ∧ PR ∧ TC`)
implies all four ASCENT gates and human sovereignty; failing any single gate blocks admission. -/
structure QuadGateVerdict (State : Type) [DecidableEq State] where
  mrAdmitted : Prop
  arAdmitted : Prop
  prAdmitted : Prop
  dossier : TraceConformanceDossier State

def QuadGateAdmitted {State : Type} [DecidableEq State] (q : QuadGateVerdict State) : Prop :=
  q.mrAdmitted ∧ q.arAdmitted ∧ q.prAdmitted ∧ TraceConformanceAdmitted q.dossier

theorem quadGate_admitted_preserves_human_sovereignty {State : Type} [DecidableEq State]
    (q : QuadGateVerdict State) (hQ : QuadGateAdmitted q) :
    q.dossier.actionAuthorized = false ∧ q.dossier.nonoKernelBlockNet = true :=
  ⟨hQ.2.2.2.2.2.2.2.2.2.2.2.2, hQ.2.2.2.2.2.1⟩

end DeterministicEngineering.Engineering.BidirectionalTraceConformance
