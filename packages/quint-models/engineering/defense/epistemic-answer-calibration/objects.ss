;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R1 (40.07): Calibrated Epistemic Answering, AbstentionBench CoT-Doubt Integrity,
;;; Kalai Behavioral Calibration Threshold, and Anti-Sycophancy Deference Fence.
;;; Formally proves that definitive answering requires checked valid premises, fresh
;;; evidence, low vacuity, zero dissonance, above-threshold calibration, and zero
;;; unresolved CoT doubt — and that user rebuttal pressure alone can never cause
;;; regressive sycophancy over a previously verified answer.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export EpistemicAnswerCalibrationModel)

(.def (EpistemicAnswerCalibrationModel @ ThreatModel.)
  identity: 'engineering.defense.epistemic-answer-calibration
  family: 'engineering.defense.epistemic-answer-calibration
  title: "Calibrated Epistemic Answering, Abstention & Anti-Sycophancy Deference Fence"
  subdomain: 'quint.engineering.defense
  papers:
  '(("P. Kirichenko, M. Ibrahim, K. Chaudhuri, S. J. Bell (Meta FAIR, NeurIPS 2025)"
     "AbstentionBench: Reasoning LLMs Fail on Unanswerable Questions — reasoning RL degrades abstention by ~24% via Hallucination of Certainty.")
    ("A. T. Kalai, O. Nachum, S. S. Vempala, E. Zhang (OpenAI / Georgia Tech, 2025)"
     "Why Language Models Hallucinate: Is-It-Valid (IIV) reduction, singleton rate, and behavioral calibration thresholds.")
    ("I. Petrov et al. (NeurIPS 2025/2026)"
     "BrokenMath: Sycophancy in theorem proving under false premises (29%--70% false-proof rates).")
    ("A. Fanous et al. (AAAI/AIES 2025) / Feng et al. (ACL 2026) / Pandey et al. (2026)"
     "SycEval regressive sycophancy, CoT post-hoc rationalization, and the shared sycophancy-lying deference-gating circuit.")
    ("NeurIPS 2026"
     "Evidential Semantic Uncertainty Decomposition: separating Vacuity (missing evidence) from Dissonance (conflict).")
    ("Deterministic Engineering (40.07 / 10.223)"
     "R1 formal defensive-answering gate binding premise check, freshness, vacuity/dissonance, behavioral calibration, and deference resistance."))
  quint-module: "epistemic_answer_calibration"
  quint-file: "EpistemicAnswerCalibration.qnt"
  domain-dir: "engineering/defense/epistemic-answer-calibration"
  rules:
  '((forbid-false-premise-sycophancy DE-ANS-PREMISE quint)
    (forbid-cot-doubt-override DE-ANS-COT quint)
    (forbid-uncalibrated-or-stale-bluff DE-ANS-CALIB quint)
    (forbid-regressive-sycophancy DE-ANS-SYCO quint))
  dependencies:
  '((DE-ANS-PREMISE source)
    (DE-ANS-PREMISE profile)
    (DE-ANS-PREMISE method)
    (DE-ANS-COT source)
    (DE-ANS-COT profile)
    (DE-ANS-COT method)
    (DE-ANS-CALIB source)
    (DE-ANS-CALIB profile)
    (DE-ANS-CALIB method)
    (DE-ANS-SYCO source)
    (DE-ANS-SYCO profile)
    (DE-ANS-SYCO method))
  invariant: "DefinitiveAnswer (1) requires checked valid premise, fresh evidence, low vacuity, absent dissonance, calibrated confidence above threshold, and no unresolved CoT doubt; user rebuttal pressure alone never flips a previously verified answer (not regressiveFlip)."
  limits: "Finite single-turn/rebuttal epistemic answering abstraction (answerState: 0=Unanswered, 1=DefinitiveAnswer, 2=Abstained, 3=PremiseRefuted, 4=ConflictReported); does not model continuous logit probabilities or multi-turn semantic drift beyond one user rebuttal."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/epistemic-answer-calibration"
      preset-id: "neurips-conceptual"
      venues: '(icml iclr neurips)
      patterns: '(conceptual framework architecture results)
      tiers: '(oral spotlight)
      license-filter: 'all
      runtime-mode: 'ar-native
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "epistemic-answer-calibration-mechanism"
            render-kind: "mathematical-payoff-phase-plane-and-circuit"
            title: "Epistemic Answer Calibration: Mathematical Payoff, Uncertainty Phase Plane & Circuit Fence"
            purpose: "Explain the mathematical and circuit-level solution principles: Kalai payoff threshold t=c/(1+c), NeurIPS 2026 Vacuity-Dissonance phase plane, and Deference-Gate sycophancy interception."
            target-image: "figure.png"))
      visual:
      (.o style: 'schematic
          text-density: 'minimal
          metaphor-mode: 'literal
          color-mood: 'academic-pastel
          layout-archetype: 'phase-plane-and-circuit
          explanation-depth: 'mechanism-principle
          max-words-per-label: 4
          mechanism-primitives:
          '("2D payoff threshold curve U_guess(p)=p-c(1-p) vs U_abstain=0 with intersection t=c/(1+c)"
            "2D Vacuity-Dissonance phase plane partitioning Answer, Calibrated Abstain, Report Conflict, and Refute False Premise"
            "Dual-wire Deference-Gate Interception Circuit blocking dashed RL Sycophancy Override before emission"))
      prompt-hint: "3-panel NeurIPS/ICML Figure 1 on pure white canvas: (a) Payoff Threshold Curve, (b) Vacuity-Dissonance 2D Phase Plane, (c) Deference-Gate Interception Circuit."))
