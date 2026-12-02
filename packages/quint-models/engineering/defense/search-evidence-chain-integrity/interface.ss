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
(export SearchEvidenceChainIntegrity)

(.def SearchEvidenceChainIntegrity
  identity: 'search-evidence-chain-integrity
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.evidence-chain-staleness
          quint.failure.kv-cache-contamination
          quint.failure.memory-poisoning
          de.layer.defense
          defense.pathology.misplaced
          defense.mutability.mutable-root
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'search-evidence-chain-integrity/scope) value-contract)
    exports:
    (.o entry: SearchEvidenceChainIntegrityModel
        config: (.o entry: SearchEvidenceChainIntegrityModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.search-evidence-chain-integrity
            layout-archetype: 'protocol-swimlane
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Massimo Vignelli / London Underground octolinear metro switchboard map on cool mist alabaster (#F4F6F8) showing an Emerald Express Track (comment-only edits reuse answers safely) vs. Signal-Red Detour Tracks (code drift, new files, dropped KV pins, or poison retraction trip 3 interlocking signal gates)"
              "Human-first transit station storytelling teaching AI evidence-chain freshness & KV-cache fencing in 10 seconds with zero code jargon")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("iclr2025-1881" "iclr2025-1392" "iclr2026-1734" "icml2026-2151")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'ts-ecosystem
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'high-contrast-vivid
                layout-archetype: 'protocol-swimlane
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
