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
(export DurableMemoryTms)

(.def DurableMemoryTms
  identity: 'durable-memory-tms
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.memory-poisoning
          de.layer.defense
          defense.pathology.misplaced
          defense.mutability.mutable-root
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'durable-memory-tms/scope) value-contract)
    exports:
    (.o entry: DurableMemoryTmsModel
        config: (.o entry: DurableMemoryTmsModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.durable-memory-tms
            layout-archetype: 'contrast-matrix
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Warm Italian editorial courtyard print on soft ivory-blush paper (#F7F2EC) in deep espresso, olive moss, and vermilion rust contrasting a Left Memory Quarantine Airlock (Draft M2 -> Quorum Gate -> Verified M1 + Permanent Tombstone) against a Right Twin-Root Causal Tree (Sole-Root Collapse vs. Dual-Root Survival)"
              "Human-first visual storytelling teaching Doyle/de Kleer ATMS belief revision & poison immunization without raw code syntax")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("neurips2024-0119" "icml2025-1923" "iclr2026-0161" "icml2023-1591")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'ts-ecosystem
            visual:
            (.o style: 'editorial-illustrated
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'vibrant-editorial
                layout-archetype: 'contrast-matrix
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
