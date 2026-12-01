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
(export OracleIntegrityAntiCheating)

(.def OracleIntegrityAntiCheating
  identity: 'oracle-integrity-anti-cheating
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.reward-hacking
          de.layer.defense
          defense.pathology.test-cheating
          defense.pathology.contagion
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'oracle-integrity-anti-cheating/scope) value-contract)
    exports:
    (.o entry: OracleIntegrityAntiCheatingModel
        config: (.o entry: OracleIntegrityAntiCheatingModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.oracle-integrity-anti-cheating
            layout-archetype: 'protocol-swimlane
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Lane 1 Untrusted Sandbox with ImpossibleBench cheat vectors (@skip, __eq__=True, sys.exit(0)) blocked by Trust Air-Gap"
              "Lane 2 Immutable Clean-Room Oracle pipeline: SHA-256 digest check -> AST/Diff Cheat Audit -> Clean-Room Runner (executed == expected_count)"
              "Lane 3 Anti-Contagion Quarantine Vault severing tainted paths to Peer Agent B (arXiv:2610.12822)")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("icml2025-1070" "icml2026-0323" "neurips2024-27" "acl2025-2025.findings-acl.541")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'literal
                color-mood: 'academic-pastel
                layout-archetype: 'protocol-swimlane
                explanation-depth: 'mechanism-principle
                max-words-per-label: 4))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
