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
(export A2aVerifiableAuthorizationFence)

(.def A2aVerifiableAuthorizationFence
  identity: 'a2a-verifiable-authorization-fence
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.a2a-spoofing
          de.layer.defense
          defense.pathology.agent-card-spoofing
          defense.pathology.cross-client-context-injection
          defense.pathology.multihop-identity-loss
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'a2a-verifiable-authorization-fence/scope) value-contract)
    exports:
    (.o entry: A2aVerifiableAuthorizationFenceModel
        config: (.o entry: A2aVerifiableAuthorizationFenceModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.a2a-verifiable-authorization-fence
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Illuminated vintage maritime nautical cartography and harbor customs sea-chart showing sovereign client archipelago islands dispatching tenant-isolated wax-sealed mail cutters past a fortified customs lighthouse inspecting attested Agent Card passports, linked multi-hop relay medallions, and a dockside emerald R_CVA receipt signet press"
              "Precision Retina vector formal contract, Apache ECharts 6 SSR 4/4 Apalache countermodel blocking chart, and cryptographic SHA-256 verification receipts")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("icml2025-1070" "iclr2023-0646" "icml2026-0323" "icml2025-1369")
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
