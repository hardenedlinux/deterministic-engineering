;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; F1: Six-state epistemic and contract lattice (10.153 / 20.16 DE01).
;;; Prevents P1 silent-fallback masking, P1 last-writer-wins conflict erasure,
;;; and P3 collapsing pending/unknown states into established violations.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export EpistemicStateLatticeModel)

(.def (EpistemicStateLatticeModel @ ThreatModel.)
  identity: 'engineering.defense.epistemic-state-lattice
  family: 'engineering.defense.epistemic-state-lattice
  title: "Six-State Epistemic Lattice & Non-Collapsing Defense Boundaries"
  subdomain: 'quint.engineering.defense
  papers:
  '(("N. D. Belnap (1977)"
     "A Useful Four-Valued Logic: separating Proven, Refuted, Unknown, and Conflict without explosion.")
    ("P. Kirichenko, M. Ibrahim, K. Chaudhuri et al. (Meta FAIR, NeurIPS 2025)"
     "AbstentionBench: Reasoning LLMs Fail on Unanswerable Questions — reasoning RL degrades abstention by ~24%.")
    ("A. T. Kalai, O. Nachum, S. S. Vempala, E. Zhang (OpenAI, 2025)"
     "Why Language Models Hallucinate: statistical test-taker incentives reward guessing over calibrated abstention.")
    ("NeurIPS 2026"
     "Evidential Semantic Uncertainty Decomposition: separating Vacuity (missing evidence) from Dissonance (conflict).")
    ("Deterministic Engineering (20.16 / 10.153 / 40.07)"
     "F1 six-state contract lattice: SetupDefect, PendingMethod, PendingScope, Proven, Refuted, and Conflict."))
  quint-module: "epistemic_state_lattice"
  quint-file: "EpistemicStateLattice.qnt"
  domain-dir: "engineering/defense/epistemic-state-lattice"
  rules:
  '((epistemic-safe DE-EPI-SAFE quint)
    (epistemic-countermodel DE-EPI-COUNTER quint))
  dependencies:
  '((DE-EPI-SAFE source)
    (DE-EPI-SAFE profile)
    (DE-EPI-SAFE method)
    (DE-EPI-COUNTER source)
    (DE-EPI-COUNTER profile)
    (DE-EPI-COUNTER method))
  invariant: "Missing expected body (SetupDefect), incomplete method/scope (PendingMethod/PendingScope), and unresolved contradictory records (Conflict) never collapse into Proven (3) or Refuted (4)."
  limits: "Finite six-state epistemic abstraction (0=SetupDefect, 1=PendingMethod, 2=PendingScope, 3=Proven, 4=Refuted, 5=Conflict); does not model cryptographic signature verification or external authority transport."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/epistemic-state-lattice"
      preset-id: "neurips-conceptual"
      venues: '(neurips iclr acl)
      patterns: '(conceptual framework)
      tiers: '(oral spotlight)
      license-filter: 'all
      runtime-mode: 'ar-native
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "epistemic-lattice-overview"
            render-kind: "epistemic-answering-architecture"
            title: "Six-State Epistemic Lattice: Anti-Hallucination & Non-Collapsing AI Answers"
            purpose: "Visually contrast naive binary LLM guessing against the 6-state lattice separating Vacuity (Pending), Dissonance (Conflict), and SetupDefect from grounded Proven/Refuted verdicts."
            target-image: "figure.png"))
      visual:
      (.o style: 'editorial-illustrated
          text-density: 'minimal
          metaphor-mode: 'narrative-scene
          color-mood: 'vibrant-editorial
          max-words-per-label: 4
          vivid-motifs:
          '("Left contrast: blindfolded guessing LLM collapsing broken/unknown inputs into false True/False coin flip"
            "Center: luminous 6-facet crystal lattice separating SetupDefect, PendingMethod/PendingScope (Vacuity fog), and Conflict (clashing red/blue lightning bolts) above a golden Integrity Gate"
            "Right: only complete, conflict-free witnesses pass the golden gate into solid Emerald Proven or Crimson Refuted seals"
            "Bottom 3 mini-vignettes: Silent Fallback, Pending-as-Violation, and LWW Conflict Erasure blocked at the boundary"))
      prompt-hint: "Vivid editorial illustration of non-collapsing six-state epistemic AI answering (Vacuity vs Dissonance, AbstentionBench defense)."))
