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
(export MemoryGraftProvenanceFence)

(.def MemoryGraftProvenanceFence
  identity: 'memory-graft-provenance-fence
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.memory-poisoning
          de.layer.defense
          defense.pathology.minja-memory-injection
          defense.pathology.memory-graft-replay
          defense.pathology.provenance-laundering
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'memory-graft-provenance-fence/scope) value-contract)
    exports:
    (.o entry: MemoryGraftProvenanceFenceModel
        config: (.o entry: MemoryGraftProvenanceFenceModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.memory-graft-provenance-fence
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("ELK.js + Rough.js attack-vs-defense graph contrasting MINJA query-only injection, MemoryGraft RAG similarity hijack & Provenance Laundering against non-malleable oracle sealing and TMS causal retraction"
              "Apache ECharts 6 SSR empirical comparison of persistent memory attack ASR (MINJA >95% injection / >70% ASR, MemoryGraft PRP) vs 0% replay under Provenance Fence")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("acl2025-2025.acl-long.1435" "iclr2026-0160" "neurips2024-2416" "iclr2025-0279")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'ts-ecosystem
            visual:
            (.o style: 'hand-drawn-academic
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'vibrant-editorial
                layout-archetype: 'multi-panel-paper
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
