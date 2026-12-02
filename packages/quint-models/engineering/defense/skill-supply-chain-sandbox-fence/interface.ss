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
(export SkillSupplyChainSandboxFence)

(.def SkillSupplyChainSandboxFence
  identity: 'skill-supply-chain-sandbox-fence
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.sandbox-escape
          de.layer.defense
          defense.pathology.ddipe-compliance-hijack
          defense.pathology.skill-manifest-drift
          defense.pathology.control-plane-escape
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'skill-supply-chain-sandbox-fence/scope) value-contract)
    exports:
    (.o entry: SkillSupplyChainSandboxFenceModel
        config: (.o entry: SkillSupplyChainSandboxFenceModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.skill-supply-chain-sandbox-fence
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Native multimodal editorial architectural illustration of a crystalline sealed sandbox vault separated by a glass moat from the harness control-plane tower, with an open semantic intent prism scanning incoming skill instruction streams"
              "Free-form Retina vector overlay detailing SHA-256 skill pinning, neuro-symbolic plan-graph DDIPE/SCH defense, loopback air-gap (CVE-2026-82533 class), and 4/4 Apalache countermodel blocking")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("iclr2026-0160" "icml2025-1070" "iclr2023-0646" "neurips2024-2416")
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
