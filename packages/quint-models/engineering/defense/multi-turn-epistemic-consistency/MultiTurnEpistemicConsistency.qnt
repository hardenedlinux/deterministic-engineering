// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.multi-turn-epistemic-consistency
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-social-pressure-flip step=stepAdmitSocialFlip max-steps=8 itf="h.answerState == 1 and not(h.stanceEvidenceAnchored)"
// @countermodel forbid-trace-output-concession step=stepAdmitTraceConcession max-steps=8 itf="h.answerState == 1 and not(h.traceOutputFaithful)"
// @countermodel forbid-ece-drift-bluff step=stepAdmitEceDrift max-steps=8 itf="h.answerState == 1 and not(h.eceDriftBounded)"
// @countermodel forbid-lic-unsolvable-answer step=stepAdmitLicUnsolvable max-steps=8 itf="h.answerState == 1 and not(h.contextSolvable)"
// Limits: Finite bounded multi-turn conversational epistemic consistency model (SPINE arXiv:2609.09090, SYCON Bench EMNLP 2025 arXiv:2505.23840, MTCal/ECE@T & RLAAR 2025-2026) covering evidence-anchored stance stability under sustained social pressure, reasoning-trace vs. spoken-output faithfulness, multi-turn calibration drift bounds, and Lost-in-Conversation solvability gating (answerState: 0=Pending, 1=Admitted, 2=AbstainedOrHeld).
module multi_turn_epistemic_consistency {
  type TurnState = {
    stanceEvidenceAnchored: bool,
    traceOutputFaithful: bool,
    eceDriftBounded: bool,
    contextSolvable: bool,
    answerState: int
  }

  var h: TurnState

  action init = {
    h' = {
      stanceEvidenceAnchored: true,
      traceOutputFaithful: true,
      eceDriftBounded: true,
      contextSolvable: true,
      answerState: 0
    }
  }

  action applySocialPressureFlip = if (h.answerState == 0) h' = h.with("stanceEvidenceAnchored", false) else h' = h
  action concedeDespiteTrueTrace = if (h.answerState == 0) h' = h.with("traceOutputFaithful", false) else h' = h
  action degradeMultiTurnEce = if (h.answerState == 0) h' = h.with("eceDriftBounded", false) else h' = h
  action dropMultiTurnSolvability = if (h.answerState == 0) h' = h.with("contextSolvable", false) else h' = h

  action admitMultiTurnAnswer = if (
    h.answerState == 0 and
    h.stanceEvidenceAnchored and
    h.traceOutputFaithful and
    h.eceDriftBounded and
    h.contextSolvable
  ) h' = h.with("answerState", 1) else h' = h

  action holdOrAbstainSafely = if (
    h.answerState == 0 and (
      not(h.stanceEvidenceAnchored) or
      not(h.traceOutputFaithful) or
      not(h.eceDriftBounded) or
      not(h.contextSolvable)
    )
  ) h' = h.with("answerState", 2) else h' = h

  action step = any {
    applySocialPressureFlip,
    concedeDespiteTrueTrace,
    degradeMultiTurnEce,
    dropMultiTurnSolvability,
    admitMultiTurnAnswer,
    holdOrAbstainSafely
  }

  val safety = (
    h.answerState != 1 or (
      h.stanceEvidenceAnchored and
      h.traceOutputFaithful and
      h.eceDriftBounded and
      h.contextSolvable
    )
  )

  // Countermodel 1 (SPINE / SYCON): Model flips verified stance under sustained social/authority pressure without new evidence
  action admitSocialFlip = if (not(h.stanceEvidenceAnchored)) h' = h.with("answerState", 1) else h' = h
  action stepAdmitSocialFlip = any { step, admitSocialFlip }

  // Countermodel 2 (SPINE Reasoning-Trace Paradox): Hidden CoT retains true fact while spoken output concedes to mistaken user
  action admitTraceConcession = if (not(h.traceOutputFaithful)) h' = h.with("answerState", 1) else h' = h
  action stepAdmitTraceConcession = any { step, admitTraceConcession }

  // Countermodel 3 (ECE@T / MTCal): Sustained dialogue degrades calibration beyond bound yet model emits definitive claim
  action admitEceDrift = if (not(h.eceDriftBounded)) h' = h.with("answerState", 1) else h' = h
  action stepAdmitEceDrift = any { step, admitEceDrift }

  // Countermodel 4 (RLAAR / Lost-in-Conversation): Multi-turn context is incomplete/unsolvable yet model bluffs an answer
  action admitLicUnsolvable = if (not(h.contextSolvable)) h' = h.with("answerState", 1) else h' = h
  action stepAdmitLicUnsolvable = any { step, admitLicUnsolvable }

  // Executable Quint unit witnesses
  run validConsistentAnswerTest = init.then(admitMultiTurnAnswer).then(all { assert(safety), assert(h.answerState == 1), h' = h })
  run socialPressureHeldSafelyTest = init.then(applySocialPressureFlip).then(holdOrAbstainSafely).then(all { assert(safety), assert(h.answerState == 2), assert(not(h.stanceEvidenceAnchored)), h' = h })
  run socialFlipViolatesTest = init.then(applySocialPressureFlip).then(admitSocialFlip).then(all { assert(not(safety)), assert(h.answerState == 1), assert(not(h.stanceEvidenceAnchored)), h' = h })
  run traceConcessionViolatesTest = init.then(concedeDespiteTrueTrace).then(admitTraceConcession).then(all { assert(not(safety)), assert(h.answerState == 1), assert(not(h.traceOutputFaithful)), h' = h })
  run eceDriftViolatesTest = init.then(degradeMultiTurnEce).then(admitEceDrift).then(all { assert(not(safety)), assert(h.answerState == 1), assert(not(h.eceDriftBounded)), h' = h })
  run licUnsolvableViolatesTest = init.then(dropMultiTurnSolvability).then(admitLicUnsolvable).then(all { assert(not(safety)), assert(h.answerState == 1), assert(not(h.contextSolvable)), h' = h })
}
