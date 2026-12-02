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
(export MultiAgentDelegationFence)

(.def MultiAgentDelegationFence
  identity: 'multi-agent-delegation-fence
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.confused-deputy
          de.layer.defense
          defense.pathology.delegation-escalation
          defense.pathology.composition-closure-bypass
          defense.pathology.visual-confused-deputy
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'multi-agent-delegation-fence/scope) value-contract)
    exports:
    (.o entry: MultiAgentDelegationFenceModel
        config: (.o entry: MultiAgentDelegationFenceModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.multi-agent-delegation-fence
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Native multimodal architectural editorial illustration of cascading attenuating delegation apertures from root user intent through subagents into a narrow-waist authorization gate"
              "Free-form Retina vector overlay detailing Proof-of-Intent SHA-256 chain, subset attenuation (P_child <= P_parent), composition-closure guard, and pluggable VLM Visual Confused Deputy critic")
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
