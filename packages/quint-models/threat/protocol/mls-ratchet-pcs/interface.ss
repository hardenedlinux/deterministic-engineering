;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o .get)
        (only-in :deterministic-engineering/types library-image-scope-contract)
        (only-in :deterministic-engineering/library/quint-methods/types ThreatCatalogConfigContract)
        "objects.ss"
        (only-in :deterministic-engineering/library/quint-profiles/objects
                 QuintModelSlotSpecs
                 QuintModelDefaultSlots
                 QuintModelGovernanceFloor))
(export MlsRatchetPcs)

(.def MlsRatchetPcs
  identity: 'mls-ratchet-pcs
  tags: '(quint
          quint.model
          quint.domain.threat
          quint.threat.protocol
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.key-compromise
          defense.mutability.negative-domain
          defense.property.guard-declared)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'mls-ratchet-pcs/scope) value-contract)
    exports:
    (.o entry: MlsRatchetPcsModel
        config: (.o entry: MlsRatchetPcsModel)
        image-profile:
        (.o scope-identity: 'threat.protocol.mls-ratchet-pcs
            layout-archetype: 'state-transition-lattice
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Japanese 3-ink Risograph print on soft sage-celadon washi paper (#EBF0E8) with a dead-center concentric polar epoch-ratchet mandala (E1 Locked -> E2 Breached -> E3 Healed -> E4 Bob Evicted)"
              "Four human-first visual storytelling corner hubs pairing Lucide icon medallions (Burn Old Keys, Single-Epoch Quarantine, Fresh Entropy Heal, Eviction Key Rotation) with plain cause-and-effect takeaways and zero code-jargon walls")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("neurips2024-3537" "icml2026-0025" "neurips2023-1261" "iclr2026-0008")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'ts-ecosystem
            visual:
            (.o style: 'editorial-illustrated
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'vibrant-editorial
                layout-archetype: 'state-transition-lattice
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: ThreatCatalogConfigContract)))
  features: (.o))
