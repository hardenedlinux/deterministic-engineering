;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o .get)
        (only-in :deterministic-engineering/types library-image-scope-contract)
        (only-in :deterministic-engineering/library/quint-methods/types EngineeringCatalogConfigContract)
        "objects.ss"
        (only-in :deterministic-engineering/library/quint-profiles/objects
                 QuintModelSlotSpecs
                 QuintModelDefaultSlots
                 QuintModelGovernanceFloor))
(export EpistemicAnswerCalibration)

(.def EpistemicAnswerCalibration
  identity: 'epistemic-answer-calibration
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.epistemic-collapse
          de.layer.defense
          defense.pathology.masking
          defense.pathology.sycophancy
          defense.mutability.immutable
          defense.property.multi-valued
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'epistemic-answer-calibration/scope) value-contract)
    exports:
    (.o entry: EpistemicAnswerCalibrationModel
        config: (.o entry: EpistemicAnswerCalibrationModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.epistemic-answer-calibration
            layout-archetype: 'phase-plane-and-circuit
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("2D payoff threshold curve U_guess(p)=p-c(1-p) vs U_abstain=0 with intersection t=c/(1+c)"
              "2D Vacuity-Dissonance phase plane partitioning Answer, Calibrated Abstain, Report Conflict, and Refute False Premise"
              "Dual-wire Deference-Gate Interception Circuit blocking dashed RL Sycophancy Override before emission")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("icml2023-1610" "iclr2024-2226" "neurips2025-0718" "neurips2025-2836")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'literal
                color-mood: 'academic-pastel
                layout-archetype: 'phase-plane-and-circuit
                explanation-depth: 'mechanism-principle
                max-words-per-label: 4))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
