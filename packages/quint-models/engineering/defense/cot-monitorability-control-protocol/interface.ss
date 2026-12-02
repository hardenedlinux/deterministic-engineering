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
(export CotMonitorabilityControlProtocol)

(.def CotMonitorabilityControlProtocol
  identity: 'cot-monitorability-control-protocol
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.monitor-collusion
          de.layer.defense
          defense.pathology.cot-obfuscation
          defense.pathology.untrusted-monitor-collusion
          defense.pathology.passive-self-recognition
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'cot-monitorability-control-protocol/scope) value-contract)
    exports:
    (.o entry: CotMonitorabilityControlProtocolModel
        config: (.o entry: CotMonitorabilityControlProtocolModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.cot-monitorability-control-protocol
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Domain-native ink-and-gouache architectural cutaway diorama of a Double-Blind Behavioral Control Lab: isolated thinking booth with hidden under-desk switch behind a brick one-way observation wall, dual cross-family inspectors with red-team honeypot trap, 3-chamber blind resampling carousel, and a mechanical two-key sovereign deferral drawbridge"
              "Precision free-form Retina vector callouts specifying one-way blindness, anti-collusion calibration, CoT-vs-action faithfulness fallback, and 4/4 Apalache countermodel blocking")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("icml2025-1070" "iclr2023-0646" "iclr2026-0163" "icml2026-0323")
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
