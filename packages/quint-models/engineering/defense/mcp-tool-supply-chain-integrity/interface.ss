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
(export McpToolSupplyChainIntegrity)

(.def McpToolSupplyChainIntegrity
  identity: 'mcp-tool-supply-chain-integrity
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.tool-poisoning
          de.layer.defense
          defense.pathology.mcp-rug-pull
          defense.pathology.sharelock-threshold-poisoning
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'mcp-tool-supply-chain-integrity/scope) value-contract)
    exports:
    (.o entry: McpToolSupplyChainIntegrityModel
        config: (.o entry: McpToolSupplyChainIntegrityModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.mcp-tool-supply-chain-integrity
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("ETDI canonical SHA-256 & OAuth scope pinning detecting silent post-approval Rug Pulls and cross-server tool shadowing"
              "ShareLock (k=2, n=3) cross-tool threshold coalition graph catching split payloads that pass single-tool inspection"
              "Untrusted Metadata Boundary isolating tool descriptions/outputs from SystemInstruction authority (arXiv:2604.05969)")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("acl2025-2025.acl-long.1435" "iclr2026-0160" "neurips2024-2416" "iclr2025-0279")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'literal
                color-mood: 'academic-pastel
                layout-archetype: 'multi-panel-paper
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
