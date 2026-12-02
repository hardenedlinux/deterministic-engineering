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
(export VericodingProofIntegrity)

(.def VericodingProofIntegrity
  identity: 'vericoding-proof-integrity
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.spec-hacking
          de.layer.defense
          defense.pathology.proof-escape-hatch
          defense.pathology.spec-weakening
          defense.mutability.immutable
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'vericoding-proof-integrity/scope) value-contract)
    exports:
    (.o entry: VericodingProofIntegrityModel
        config: (.o entry: VericodingProofIntegrityModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.vericoding-proof-integrity
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Bounded AlphaVerus Treefinement search tree rooted at SHA-256 Sealed Formal Spec pruning spec-weakening & escape-hatch branches"
              "Multi-Prover Escape-Hatch Firewall table blocking Lean 4 sorry/axiom, Verus assume/external_body, and Dafny {:verify false}"
              "Vericoding Benchmark horizontal pass-rate bar chart across 12,504 specs (Dafny 82%, Verus/Rust 44%, Lean 4 27%)")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("icml2025-1070" "neurips2024-2813" "iclr2023-0646" "neurips2024-1905")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            visual:
            (.o style: 'schematic
                text-density: 'minimal
                metaphor-mode: 'literal
                color-mood: 'academic-pastel
                layout-archetype: 'multi-panel-paper
                explanation-depth: 'mechanism-principle
                max-words-per-label: 4))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
