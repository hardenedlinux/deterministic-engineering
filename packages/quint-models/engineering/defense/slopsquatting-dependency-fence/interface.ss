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
(export SlopsquattingDependencyFence)

(.def SlopsquattingDependencyFence
  identity: 'slopsquatting-dependency-fence
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.slopsquatting
          de.layer.defense
          defense.pathology.package-hallucination
          defense.pathology.slopsquatting
          defense.pathology.rule-file-injection
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'slopsquatting-dependency-fence/scope) value-contract)
    exports:
    (.o entry: SlopsquattingDependencyFenceModel
        config: (.o entry: SlopsquattingDependencyFenceModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.slopsquatting-dependency-fence
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Full-width 19th-century botanical apothecary lithograph on warm archival paper (#F6F1E4) showcasing three physical assay instruments left-to-right: quarantine bell-jar & iron weight, brass provenance balance & open herbarium folio, and emerald wax-sealed lockfile cabinet"
              "Three direct human-first storytelling folios anchored straight beneath each bench object (zero cramped right sidebar, zero redundant bar chart, zero raw code jargon)")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("icml2025-1070" "icml2026-2151" "icml2026-0026" "neurips2024-27")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'hybrid
            visual:
            (.o style: 'editorial-illustrated
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'vibrant-editorial
                layout-archetype: 'multi-panel-paper
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
