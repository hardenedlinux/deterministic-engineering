;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o)
        "types.ss"
        "objects.ss"
        "func.ss"
        "frontier-ascent.ss")
(export DefensiveGovernance)

(.def DefensiveGovernance
  identity: 'defensive-governance
  tags: '(engineering
          governance
          defense
          de.layer.governance
          defense.property.multi-valued
          defense.property.bounded-revalidation)
  core:
  (.o
    admissions: (.o)
    scope-contract: DefensiveGovernanceScopeType
    exports:
    (.o admit-guard: admit-guard-five-tuple
        audit-submission: audit-agent-defensive-submission
        audit-scheme-datums: audit-scheme-defensive-datums
        assert-m1-persistable: assert-m1-persistable!
        make-m3-capability: make-m3-transient-capability
        hallucination-controls: AgentDefensiveHallucinationControls
        revalidation-program: BoundedRevalidationProgram
        reason-revalidation: reason-bounded-revalidation
        transcript-audit-program: AgentTranscriptAuditProgram
        reason-transcript: reason-agent-transcript
        policy-coevolution-program: HotPolicyCoEvolutionProgram
        reason-policy-coevolution: reason-hot-policy-coevolution
        meta-audit-program: DurableGovernanceMetaAuditProgram
        reason-meta-audit: reason-durable-governance-meta-audit
        frontier-defense-program: FrontierDefenseProgram
        reason-frontier: reason-frontier-defense
        image-profile:
        (.o scope-identity: 'defensive-governance
            layout-archetype: 'multi-panel-paper
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Stratified :gerbil-ascent Datalog fixpoint unifying R1, R2, R3, R4, R6, R11, R13, R15, and R17 EDB fact tables"
              "Derived frontier_violation, peer_memory_quarantined, mcp_tools_quarantined, memory_retracted_quarantined, delegation_handoff_quarantined, and skill_sandbox_quarantined IDB relations"
              "Stratified negation frontier_run_admitted(R) <-- run_subject(R), not(frontier_run_refused(R)) as Scheme-First SSOT")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("icml2025-1070" "neurips2024-2813" "iclr2023-0646" "neurips2025-0408")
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
        contracts: (.o witness-kind: GuardWitnessKindType
                       guard-admission: GuardAdmissionFiveTupleType
                       hallucination-class: AgentHallucinationClassType
                       hallucination-control: AgentHallucinationControlType
                       review-tier: ReviewTierType
                       m3-capability: M3TransientCapabilityType
                       scope: DefensiveGovernanceScopeType)))
  features: (.o))
