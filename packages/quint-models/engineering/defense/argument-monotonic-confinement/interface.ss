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
(export ArgumentMonotonicConfinement)

(.def ArgumentMonotonicConfinement
  identity: 'argument-monotonic-confinement
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.privilege-escalation
          de.layer.defense
          defense.pathology.prompt-injection
          defense.pathology.exfiltration
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'argument-monotonic-confinement/scope) value-contract)
    exports:
    (.o entry: ArgumentMonotonicConfinementModel
        config: (.o entry: ArgumentMonotonicConfinementModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.argument-monotonic-confinement
            layout-archetype: 'state-transition-lattice
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Nested Progent monotonic policy contraction tiers P3 -> P2 -> P1 -> P0 with Auto-Narrow vs HITL-blocked Expand"
              "4-node FIDES Integrity x Confidentiality Hasse lattice with Quarantined Typed Parser integrity endorsement preserving Secret"
              "DRIFT-style Argument-Level Sink Evaluation Table mapping Tool Call + IFC Label + Policy Check to ALLOW/BLOCK")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("neurips2025-0408" "acl2025-2025.acl-long.1435" "iclr2026-0160" "neurips2025-0641")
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
