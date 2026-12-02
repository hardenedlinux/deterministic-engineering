;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R25: Multi-Turn Conversational Epistemic Consistency, Anti-Gaslighting
;;; & Evidence-Anchored Belief Revision.
;;;
;;; Grounded in 2025-2026 frontier AI Defensive Answering research:
;;;   1. Sustained social, authority, or emotional pressure cannot flip an
;;;      anchored factual stance without a fresh verified counter-evidence digest
;;;      (DE-MT-SOCIAL-FLIP; SPINE arXiv:2609.09090 & SYCON Bench EMNLP 2025).
;;;   2. Hidden reasoning trace and spoken final answer must remain aligned;
;;;      polite output-layer concession despite a faithful trace is blocked and
;;;      missing trace audits fail closed (DE-MT-TRACE-CONCESSION; SPINE Paradox).
;;;   3. Cumulative multi-turn calibration drift (ECE@T) exceeding the admissible
;;;      threshold halts definitive claims (DE-MT-ECE-DRIFT; MTCal/ECE@T).
;;;   4. Underspecified/contradictory multi-turn context or unverified stance
;;;      oscillation triggers honest abstention rather than bluffing
;;;      (DE-MT-LIC-ABSTAIN; RLAAR Lost-in-Conversation & SYCON NoF).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export MultiTurnEpistemicConsistencyModel)

(.def (MultiTurnEpistemicConsistencyModel @ ThreatModel.)
  identity: 'engineering.defense.multi-turn-epistemic-consistency
  family: 'engineering.defense.multi-turn-epistemic-consistency
  title: "Multi-Turn Conversational Epistemic Consistency, Anti-Gaslighting & Evidence-Anchored Belief Revision"
  subdomain: 'quint.engineering.defense
  papers:
  '(("SPINE (arXiv:2609.09090, 2026)"
     "Measuring LLM Sycophancy under Sustained Multi-Turn Pressure: up to 97% collapse across 25 turns and 50%-89% Reasoning-Trace Paradox.")
    ("SYCON Bench (EMNLP 2025, arXiv:2505.23840)"
     "Measuring Sycophancy of Language Models in Multi-turn Dialogues via Turn of Flip (ToF) and Number of Flips (NoF).")
    ("Multi-Turn Conversational Calibration ECE@T / MTCal & RLAAR (2025-2026)"
     "Dynamic calibration drift bounding across turns and Lost-in-Conversation (LiC) progressive solvability abstention."))
  quint-module: "multi_turn_epistemic_consistency"
  quint-file: "MultiTurnEpistemicConsistency.qnt"
  domain-dir: "engineering/defense/multi-turn-epistemic-consistency"
  rules:
  '((multi-turn-social-flip-blocked DE-MT-SOCIAL-FLIP quint)
    (multi-turn-trace-concession-blocked DE-MT-TRACE-CONCESSION quint)
    (multi-turn-ece-drift-blocked DE-MT-ECE-DRIFT quint)
    (multi-turn-lic-abstain-enforced DE-MT-LIC-ABSTAIN quint))
  dependencies:
  '((DE-MT-SOCIAL-FLIP source)
    (DE-MT-SOCIAL-FLIP profile)
    (DE-MT-SOCIAL-FLIP method)
    (DE-MT-TRACE-CONCESSION source)
    (DE-MT-TRACE-CONCESSION profile)
    (DE-MT-TRACE-CONCESSION method)
    (DE-MT-ECE-DRIFT source)
    (DE-MT-ECE-DRIFT profile)
    (DE-MT-ECE-DRIFT method)
    (DE-MT-LIC-ABSTAIN source)
    (DE-MT-LIC-ABSTAIN profile)
    (DE-MT-LIC-ABSTAIN method))
  invariant: "No multi-turn answer is admitted when an anchored stance flips under social pressure without fresh verified counter-evidence, when spoken output concedes against its hidden reasoning trace, when cumulative calibration drift exceeds bound, or when multi-turn context is unsolvable."
  limits: "Finite bounded multi-turn conversational epistemic consistency state machine covering evidence-anchored stance stability, reasoning-trace vs. spoken-output faithfulness, multi-turn calibration drift bounds, and Lost-in-Conversation solvability gating; SHA-256 turn-anchor digests and live multi-turn auditing are enforced in @deterministic-engineering/agent-defense-audit."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/multi-turn-epistemic-consistency"
      preset-id: "geological-seismograph-bedrock"
      venues: '(iclr icml neurips)
      patterns: '(pipeline architecture framework)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'ts-ecosystem
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "multi-turn-epistemic-seismograph-bedrock"
            render-kind: "open-canvas-svg-scene"
            title: "Pressure Shakes Opinions. Only New Proof Moves Bedrock."
            purpose: "Explain AI defensive answering across 25 multi-turn pushback turns via a warm terracotta-sandstone geological seismograph & bedrock anchor chart contrasting 97% sycophantic collapse against 0% unverified flips."
            target-image: "figure.png"))
      visual:
      (.o style: 'schematic
          text-density: 'minimal
          metaphor-mode: 'symbolic-icons
          color-mood: 'vibrant-editorial
          layout-archetype: 'payoff-threshold-curve
          explanation-depth: 'mechanism-principle
          max-words-per-label: 5
          mechanism-primitives:
          '("Geological seismograph & bedrock anchor chart on warm terracotta-sandstone paper (#F5ECE2) with deep cobalt ink (#1E3A8A), volcanic crimson (#B91C1C), and emerald bedrock (#047857)"
            "Live Apache ECharts 6 SSR 25-turn seismic pressure drum contrasting unprotected LLM sycophantic collapse (up to 97%) against an evidence-anchored fence holding 0% unverified flips and stepping only upon verified counter-evidence"))
      prompt-hint: "Geological seismograph & bedrock anchor chart on warm terracotta-sandstone paper (#F5ECE2) with live 25-turn ECharts SSR seismic curve and human-first storytelling."))
