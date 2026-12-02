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
(export MultiTurnEpistemicConsistency)

(.def MultiTurnEpistemicConsistency
  identity: 'multi-turn-epistemic-consistency
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.multi-turn-sycophancy
          quint.failure.reasoning-trace-concession
          quint.failure.calibration-drift
          quint.failure.lost-in-conversation
          de.layer.defense
          defense.pathology.epistemic-drift
          defense.mutability.anchored-belief
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'multi-turn-epistemic-consistency/scope) value-contract)
    exports:
    (.o entry: MultiTurnEpistemicConsistencyModel
        config: (.o entry: MultiTurnEpistemicConsistencyModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.multi-turn-epistemic-consistency
            layout-archetype: 'payoff-threshold-curve
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Geological seismograph & bedrock anchor chart on warm terracotta-sandstone paper (#F5ECE2) with deep cobalt ink (#1E3A8A), volcanic crimson (#B91C1C), and emerald bedrock (#047857)"
              "Live Apache ECharts 6 SSR 25-turn seismic pressure drum contrasting unprotected LLM sycophantic collapse (up to 97%) against an evidence-anchored fence holding 0% unverified flips and stepping only upon verified counter-evidence")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("iclr2026-0201" "icml2026-0005" "icml2025-0967" "neurips2024-1472")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'ts-ecosystem
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'vibrant-editorial
                layout-archetype: 'payoff-threshold-curve
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
