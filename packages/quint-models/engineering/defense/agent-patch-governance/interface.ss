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
(export AgentPatchGovernance)

(.def AgentPatchGovernance
  identity: 'agent-patch-governance
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.agent-evasion
          de.layer.defense
          defense.pathology.masking
          defense.mutability.mutable-root
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'agent-patch-governance/scope) value-contract)
    exports:
    (.o entry: AgentPatchGovernanceModel
        config: (.o entry: AgentPatchGovernanceModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.agent-patch-governance
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Bounded C2 Closed-Loop Repair Automaton enforcing repairAttempts <= 2 with ADMIT vs ESCALATE TO HUMAN exits"
              "Independent G2 AST & Diff-Delta Anti-Evasion Audit stack blocking E1 (log-and-swallow), E2 (@ts-ignore/cond-assert), and E3 (obligation deletion)"
              "AG33-AG36 Adversarial Agent Persona Outcomes table contrasting Cooperative C2 ADMIT vs Evasive/Tamper/Self-Certifying refusals")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("acl2026-2026.findings-acl.627" "icml2025-0703" "iclr2025-0198" "iclr2025-1014")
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
