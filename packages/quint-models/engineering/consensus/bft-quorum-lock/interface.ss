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
(export BftQuorumLock)

(.def BftQuorumLock
  identity: 'bft-quorum-lock
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.consensus
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.safety-fork
          defense.mutability.negative-domain
          defense.property.guard-declared)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'bft-quorum-lock/scope) value-contract)
    exports:
    (.o entry: BftQuorumLockModel
        config: (.o entry: BftQuorumLockModel)
        image-profile:
        (.o scope-identity: 'engineering.consensus.bft-quorum-lock
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'formal-proof
            mechanism-primitives:
            '("2-circle Quorum Intersection Venn theorem showing |Q1 intersect Q2| = (2f+1)+(2f+1)-(3f+1) = f+1 >= 1 honest locked node"
              "2-step Fork Impossibility proof establishing invariant not(committed1 and committed2)"
              "4-replica Three-Phase Lock-Before-Commit & View-Change space-time timeline rejecting Byzantine conflicting B2")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("iclr2024-2096" "neurips2024-0619" "icml2026-0175" "iclr2026-0008")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'literal
                color-mood: 'academic-pastel
                layout-archetype: 'multi-panel-paper
                explanation-depth: 'formal-proof
                max-words-per-label: 4))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
