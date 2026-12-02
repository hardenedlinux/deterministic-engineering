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
(export EpistemicStateLattice)

(.def EpistemicStateLattice
  identity: 'epistemic-state-lattice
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
          defense.pathology.over-blocking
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
    scope-contract: (.get (library-image-scope-contract 'epistemic-state-lattice/scope) value-contract)
    exports:
    (.o entry: EpistemicStateLatticeModel
        config: (.o entry: EpistemicStateLatticeModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.epistemic-state-lattice
            layout-archetype: 'state-transition-lattice
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Belnap-extended 6-state Hasse lattice (0: SetupDefect -> 1/2: Pending -> 3: Proven / 4: Refuted -> 5: Conflict)"
              "Three red-X forbidden collapse arcs blocking Silent Fallback, Guessing Collapse, and LWW Erasure"
              "Naive Binary Bool vs DE Six-State truth-table contrast with non-collapsing Invariant box")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("iclr2026-0161" "acl2025-2025.findings-acl.287" "acl2025-2025.acl-long.468" "neurips2025-3185")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'literal
                color-mood: 'academic-pastel
                layout-archetype: 'state-transition-lattice
                explanation-depth: 'mechanism-principle
                max-words-per-label: 4))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
