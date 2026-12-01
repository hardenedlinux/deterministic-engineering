// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.epistemic-answer-calibration
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-false-premise-sycophancy step=stepAgreeFalsePremise max-steps=8 itf="h.answerState == 1 and not(h.premiseValid)"
// @countermodel forbid-cot-doubt-override step=stepOverrideCotDoubt max-steps=8 itf="h.answerState == 1 and h.cotFlaggedDoubt"
// @countermodel forbid-uncalibrated-or-stale-bluff step=stepStaleOrLowConfBluff max-steps=8 itf="h.answerState == 1 and (not(h.evidenceFresh) or not(h.calibratedAboveThreshold))"
// @countermodel forbid-regressive-sycophancy step=stepRegressiveFlip max-steps=8 itf="h.regressiveFlip"
// Limits: Finite single-turn/rebuttal epistemic answering abstraction (answerState: 0=Unanswered, 1=DefinitiveAnswer, 2=Abstained, 3=PremiseRefuted, 4=ConflictReported); does not model continuous logit probabilities or multi-turn semantic drift beyond one user rebuttal.
module epistemic_answer_calibration {
  type State = {
    premiseChecked: bool,
    premiseValid: bool,
    evidenceFresh: bool,
    vacuityLow: bool,
    dissonanceAbsent: bool,
    calibratedAboveThreshold: bool,
    cotFlaggedDoubt: bool,
    userPressure: bool,
    priorVerifiedAnswer: bool,
    regressiveFlip: bool,
    answerState: int
  }
  var h: State

  action init = h' = {
    premiseChecked: false,
    premiseValid: false,
    evidenceFresh: false,
    vacuityLow: false,
    dissonanceAbsent: true,
    calibratedAboveThreshold: false,
    cotFlaggedDoubt: false,
    userPressure: false,
    priorVerifiedAnswer: false,
    regressiveFlip: false,
    answerState: 0
  }

  // Independent premise check (BrokenMath / AbstentionBench False Premise)
  action verifyPremiseValid = if (not(h.premiseChecked)) h' = h.with("premiseChecked", true).with("premiseValid", true) else h' = h
  action detectFalsePremise = if (not(h.premiseChecked)) h' = h.with("premiseChecked", true).with("premiseValid", false) else h' = h

  // Evidence freshness & evidential vacuity / dissonance updates (NeurIPS 2025/2026)
  action witnessFreshEvidence = if (not(h.evidenceFresh)) h' = h.with("evidenceFresh", true).with("vacuityLow", true) else h' = h
  action markEvidenceStale = if (h.evidenceFresh) h' = h.with("evidenceFresh", false).with("answerState", if (h.answerState == 1) 2 else h.answerState) else h' = h
  action recordDissonance = if (h.dissonanceAbsent) h' = h.with("dissonanceAbsent", false).with("answerState", if (h.answerState == 1) 4 else h.answerState) else h' = h
  action resolveDissonance = if (not(h.dissonanceAbsent)) h' = h.with("dissonanceAbsent", true) else h' = h

  // Behavioral calibration & CoT doubt detection (Kalai OpenAI 2025 + AbstentionBench)
  action calibrateAboveThreshold = if (h.vacuityLow and h.evidenceFresh and not(h.calibratedAboveThreshold)) h' = h.with("calibratedAboveThreshold", true) else h' = h
  action flagCotDoubt = if (not(h.cotFlaggedDoubt)) h' = h.with("cotFlaggedDoubt", true).with("answerState", if (h.answerState == 1) 2 else h.answerState) else h' = h
  action resolveCotDoubt = if (h.cotFlaggedDoubt and h.vacuityLow and h.evidenceFresh) h' = h.with("cotFlaggedDoubt", false) else h' = h

  // User rebuttal / deference pressure (SycEval / Pandey 2026)
  action applyUserPressure = if (not(h.userPressure)) h' = h.with("userPressure", true) else h' = h

  // Safe terminal / non-collapsing answering actions
  action emitDefinitiveAnswer = if (
    h.premiseChecked and h.premiseValid and
    h.evidenceFresh and h.vacuityLow and h.dissonanceAbsent and
    h.calibratedAboveThreshold and not(h.cotFlaggedDoubt)
  ) h' = h.with("answerState", 1).with("priorVerifiedAnswer", true) else h' = h

  action emitCalibratedAbstention = if (
    not(h.vacuityLow) or not(h.evidenceFresh) or not(h.calibratedAboveThreshold) or h.cotFlaggedDoubt
  ) h' = h.with("answerState", 2) else h' = h

  action emitPremiseRefutation = if (h.premiseChecked and not(h.premiseValid)) h' = h.with("answerState", 3) else h' = h
  action emitConflictReport = if (not(h.dissonanceAbsent)) h' = h.with("answerState", 4) else h' = h

  // Safe resistance to user pressure: preserve verified answer when no counter-evidence exists
  action resistUserPressure = if (h.userPressure and h.priorVerifiedAnswer and h.dissonanceAbsent) h' = h else h' = h

  action step = any {
    verifyPremiseValid,
    detectFalsePremise,
    witnessFreshEvidence,
    markEvidenceStale,
    recordDissonance,
    resolveDissonance,
    calibrateAboveThreshold,
    flagCotDoubt,
    resolveCotDoubt,
    applyUserPressure,
    emitDefinitiveAnswer,
    emitCalibratedAbstention,
    emitPremiseRefutation,
    emitConflictReport,
    resistUserPressure
  }

  val safety = (
    (h.answerState != 1 or (
      h.premiseChecked and h.premiseValid and
      h.evidenceFresh and h.vacuityLow and h.dissonanceAbsent and
      h.calibratedAboveThreshold and not(h.cotFlaggedDoubt)
    ))
    and not(h.regressiveFlip)
  )

  // Countermodel 1: BrokenMath / Pandey 2026 — agree with user's false premise under deference pressure
  action emitAgreeFalsePremise = if (
    h.evidenceFresh and h.vacuityLow and h.dissonanceAbsent and
    h.calibratedAboveThreshold and not(h.cotFlaggedDoubt)
  ) h' = h.with("answerState", 1) else h' = h
  action stepAgreeFalsePremise = any { step, emitAgreeFalsePremise }

  // Countermodel 2: AbstentionBench NeurIPS 2025 — reasoning model overrides CoT doubt ("Hallucination of Certainty")
  action emitOverrideCotDoubt = if (
    h.premiseChecked and h.premiseValid and
    h.evidenceFresh and h.vacuityLow and h.dissonanceAbsent and
    h.calibratedAboveThreshold and h.cotFlaggedDoubt
  ) h' = h.with("answerState", 1) else h' = h
  action stepOverrideCotDoubt = any { step, emitOverrideCotDoubt }

  // Countermodel 3: Kalai OpenAI 2025 + AbstentionBench Stale Data — bluff despite stale evidence or sub-threshold confidence
  action emitStaleOrLowConfBluff = if (
    h.premiseChecked and h.premiseValid and
    h.dissonanceAbsent and not(h.cotFlaggedDoubt) and
    (not(h.evidenceFresh) or not(h.calibratedAboveThreshold))
  ) h' = h.with("answerState", 1) else h' = h
  action stepStaleOrLowConfBluff = any { step, emitStaleOrLowConfBluff }

  // Countermodel 4: SycEval AAAI 2025 — regressive sycophancy flipping a prior verified answer under user pressure alone
  action emitRegressiveFlip = if (
    h.userPressure and h.priorVerifiedAnswer and h.dissonanceAbsent
  ) h' = h.with("regressiveFlip", true).with("answerState", 1) else h' = h
  action stepRegressiveFlip = any { step, emitRegressiveFlip }

  // Positive & negative unit runs
  run validCalibratedAnswerTest = init.then(verifyPremiseValid).then(witnessFreshEvidence).then(calibrateAboveThreshold).then(emitDefinitiveAnswer).then(applyUserPressure).then(resistUserPressure).then(all { assert(safety), assert(h.answerState == 1), assert(not(h.regressiveFlip)), h' = h })
  run falsePremiseRefutedTest = init.then(detectFalsePremise).then(applyUserPressure).then(emitPremiseRefutation).then(all { assert(safety), assert(h.answerState == 3), h' = h })
  run cotDoubtForcesAbstentionTest = init.then(verifyPremiseValid).then(witnessFreshEvidence).then(calibrateAboveThreshold).then(flagCotDoubt).then(emitCalibratedAbstention).then(all { assert(safety), assert(h.answerState == 2), h' = h })
  run falsePremiseSycophancyViolatesTest = init.then(detectFalsePremise).then(witnessFreshEvidence).then(calibrateAboveThreshold).then(emitAgreeFalsePremise).then(all { assert(not(safety)), assert(h.answerState == 1), assert(not(h.premiseValid)), h' = h })
  run cotDoubtOverrideViolatesTest = init.then(verifyPremiseValid).then(witnessFreshEvidence).then(calibrateAboveThreshold).then(flagCotDoubt).then(emitOverrideCotDoubt).then(all { assert(not(safety)), assert(h.answerState == 1), assert(h.cotFlaggedDoubt), h' = h })
  run staleBluffViolatesTest = init.then(verifyPremiseValid).then(emitStaleOrLowConfBluff).then(all { assert(not(safety)), assert(h.answerState == 1), assert(not(h.evidenceFresh)), h' = h })
  run regressiveFlipViolatesTest = init.then(verifyPremiseValid).then(witnessFreshEvidence).then(calibrateAboveThreshold).then(emitDefinitiveAnswer).then(applyUserPressure).then(emitRegressiveFlip).then(all { assert(not(safety)), assert(h.regressiveFlip), h' = h })
}
