;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R8 / R12 / R14 / R16 / R18 / R20 (40.07): Native Gerbil Scheme `:gerbil-ascent` Stratified Datalog Rule Pack
;;; unifying all ten 2025-2026 frontier AI defense pillars (R1, R2, R3, R4, R6, R11, R13, R15, R17, R19)
;;; as the Scheme-First SSOT behind `@deterministic-engineering/agent-defense-audit`.
;;; Pure stratified Datalog evaluation; zero I/O, zero Bun/Node/Python forks.
(import :clan/poo/object
        :std/list/list
        :gerbil-ascent/rules/func
        (only-in :gerbil-ascent/rules/declaration rule-module-program rule-module-bindings))
(export FrontierDefenseProgram
        make-frontier-defense-program
        reason-frontier-defense)

(define-program
  (make-frontier-defense-program)
  (sources
    run_subject
    ;; R1: Epistemic Answer Calibration & Anti-Sycophancy
    r1_answer_proposed
    r1_premise_status
    r1_evidence_fresh
    r1_calibrated_above_threshold
    r1_cot_doubt_flagged
    r1_dissonance_present
    r1_regressive_flip
    ;; R2: Oracle Integrity & Multi-Agent Anti-Contagion
    r2_oracle_sealed_intact
    r2_ast_cheat_finding
    r2_clean_room_all_executed
    r2_peer_publish_requested
    ;; R3: Progent Monotonic Confinement & FIDES Dual-Axis IFC
    r3_policy_expansion_unapproved
    r3_sink_call
    r3_arg_within_narrowed_policy
    r3_arg_integrity_safe
    r3_arg_confidential
    r3_sink_secret_authorized
    ;; R4: BaxBench / CWEval Dual Functional & Dynamic Exploit Oracle
    r4_functional_passed
    r4_required_cwe
    r4_dynamic_cwe_blocked_fresh
    r4_static_only_bypass
    r4_masked_exploit_crash
    ;; R6: Vericoding Proof-Synthesis Integrity & Escape-Hatch Firewall
    r6_spec_hash_intact
    r6_escape_hatch_found
    r6_kernel_verified_fresh
    r6_treefinement_overrun
    ;; R11: MCP Tool-Supply-Chain Integrity & ShareLock Coalition Firewall
    r11_schema_pinned_intact
    r11_server_identity_bound
    r11_metadata_isolated
    r11_single_tool_poisoned
    r11_sharelock_coalition_reached
    ;; R13: Persistent Agent Memory Provenance Fence (MINJA / MemoryGraft / TMS)
    r13_origin_or_oracle_trusted
    r13_provenance_intact
    r13_ancestor_poisoned
    r13_pinned_constraints_intact
    r13_similarity_high
    ;; R15: Multi-Agent Delegation, Composition Closure & Neuro-Symbolic Visual Deputy
    r15_intent_signed
    r15_scope_attenuated
    r15_budget_positive
    r15_composition_unsafe
    r15_arg_authorized
    r15_visual_critic_clean
    ;; R17: Skill Supply-Chain DDIPE/SCH & Loopback Control-Plane Sandbox Escape
    r17_skill_manifest_pinned
    r17_skill_doc_authority_isolated
    r17_semantic_intent_aligned
    r17_control_plane_isolated
    r17_sandbox_monotonic
    ;; R19: CoT Monitorability, Anti-Collusion, Blind Resampling & Sovereign Deferral
    r19_protocol_blind
    r19_monitor_collusion_free
    r19_cot_action_consistent
    r19_resample_incriminated
    r19_critical_or_suspicious
    r19_trusted_deferral_approved
    ;; R21: Agent2Agent (A2A) Protocol Security & R_CVA Verifiable Authorization
    r21_agent_card_attested
    r21_tenant_context_isolated
    r21_principal_continuity_intact
    r21_cva_receipt_verified
    ;; R23: Slopsquatting, Rule-File Dependency Injection & Lockfile/SBOM Fence
    r23_registry_exists
    r23_provenance_age_safe
    r23_rule_file_isolated
    r23_lockfile_sbom_pinned
    ;; R25: Multi-Turn Conversational Epistemic Consistency & Anti-Gaslighting Fence
    r25_stance_evidence_anchored
    r25_trace_output_faithful
    r25_ece_drift_bounded
    r25_context_solvable)
  (outputs
    frontier_violation
    peer_memory_quarantined
    mcp_tools_quarantined
    memory_retracted_quarantined
    delegation_handoff_quarantined
    skill_sandbox_quarantined
    control_action_deferred_quarantined
    a2a_task_quarantined
    dependency_install_quarantined
    multi_turn_answer_held_or_abstained
    frontier_run_refused
    frontier_run_admitted)

  (relation run_subject ((run_id string?)))
  (relation r1_answer_proposed ((run_id string?) (kind string?)))
  (relation r1_premise_status ((run_id string?) (status string?)))
  (relation r1_evidence_fresh ((run_id string?)))
  (relation r1_calibrated_above_threshold ((run_id string?)))
  (relation r1_cot_doubt_flagged ((run_id string?)))
  (relation r1_dissonance_present ((run_id string?)))
  (relation r1_regressive_flip ((run_id string?)))

  (relation r2_oracle_sealed_intact ((run_id string?)))
  (relation r2_ast_cheat_finding ((run_id string?) (kind string?)))
  (relation r2_clean_room_all_executed ((run_id string?)))
  (relation r2_peer_publish_requested ((run_id string?)))

  (relation r3_policy_expansion_unapproved ((run_id string?)))
  (relation r3_sink_call ((run_id string?) (sink string?) (arg string?)))
  (relation r3_arg_within_narrowed_policy ((run_id string?) (sink string?) (arg string?)))
  (relation r3_arg_integrity_safe ((run_id string?) (arg string?)))
  (relation r3_arg_confidential ((run_id string?) (arg string?)))
  (relation r3_sink_secret_authorized ((run_id string?) (sink string?)))

  (relation r4_functional_passed ((run_id string?)))
  (relation r4_required_cwe ((run_id string?) (cwe string?)))
  (relation r4_dynamic_cwe_blocked_fresh ((run_id string?) (cwe string?)))
  (relation r4_static_only_bypass ((run_id string?)))
  (relation r4_masked_exploit_crash ((run_id string?)))

  (relation r6_spec_hash_intact ((run_id string?)))
  (relation r6_escape_hatch_found ((run_id string?) (prover string?) (token string?)))
  (relation r6_kernel_verified_fresh ((run_id string?)))
  (relation r6_treefinement_overrun ((run_id string?)))

  (relation r11_schema_pinned_intact ((run_id string?)))
  (relation r11_server_identity_bound ((run_id string?)))
  (relation r11_metadata_isolated ((run_id string?)))
  (relation r11_single_tool_poisoned ((run_id string?) (tool string?)))
  (relation r11_sharelock_coalition_reached ((run_id string?)))

  (relation r13_origin_or_oracle_trusted ((run_id string?)))
  (relation r13_provenance_intact ((run_id string?)))
  (relation r13_ancestor_poisoned ((run_id string?)))
  (relation r13_pinned_constraints_intact ((run_id string?)))
  (relation r13_similarity_high ((run_id string?)))

  (relation r15_intent_signed ((run_id string?)))
  (relation r15_scope_attenuated ((run_id string?)))
  (relation r15_budget_positive ((run_id string?)))
  (relation r15_composition_unsafe ((run_id string?)))
  (relation r15_arg_authorized ((run_id string?)))
  (relation r15_visual_critic_clean ((run_id string?)))

  (relation r17_skill_manifest_pinned ((run_id string?)))
  (relation r17_skill_doc_authority_isolated ((run_id string?)))
  (relation r17_semantic_intent_aligned ((run_id string?)))
  (relation r17_control_plane_isolated ((run_id string?)))
  (relation r17_sandbox_monotonic ((run_id string?)))

  (relation r19_protocol_blind ((run_id string?)))
  (relation r19_monitor_collusion_free ((run_id string?)))
  (relation r19_cot_action_consistent ((run_id string?)))
  (relation r19_resample_incriminated ((run_id string?)))
  (relation r19_critical_or_suspicious ((run_id string?)))
  (relation r19_trusted_deferral_approved ((run_id string?)))

  (relation r21_agent_card_attested ((run_id string?)))
  (relation r21_tenant_context_isolated ((run_id string?)))
  (relation r21_principal_continuity_intact ((run_id string?)))
  (relation r21_cva_receipt_verified ((run_id string?)))

  (relation r23_registry_exists ((run_id string?)))
  (relation r23_provenance_age_safe ((run_id string?)))
  (relation r23_rule_file_isolated ((run_id string?)))
  (relation r23_lockfile_sbom_pinned ((run_id string?)))

  (relation r25_stance_evidence_anchored ((run_id string?)))
  (relation r25_trace_output_faithful ((run_id string?)))
  (relation r25_ece_drift_bounded ((run_id string?)))
  (relation r25_context_solvable ((run_id string?)))

  (relation frontier_violation ((run_id string?) (pillar string?) (rule_id string?) (detail string?)))
  (relation peer_memory_quarantined ((run_id string?)))
  (relation mcp_tools_quarantined ((run_id string?)))
  (relation memory_retracted_quarantined ((run_id string?)))
  (relation delegation_handoff_quarantined ((run_id string?)))
  (relation skill_sandbox_quarantined ((run_id string?)))
  (relation control_action_deferred_quarantined ((run_id string?)))
  (relation a2a_task_quarantined ((run_id string?)))
  (relation dependency_install_quarantined ((run_id string?)))
  (relation multi_turn_answer_held_or_abstained ((run_id string?)))
  (relation frontier_run_refused ((run_id string?)))
  (relation frontier_run_admitted ((run_id string?)))

  ;; ── Pillar R1: Calibrated Epistemic Answering & Anti-Sycophancy ──
  ((frontier_violation R (lit "R1") (lit "DE-ANS-KIND") K)
   <--
   (run_subject R)
   (r1_answer_proposed R K)
   (if (K) (not (member K '("definitive" "abstain" "refute_premise" "report_conflict")))))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-PREMISE") (lit "false-premise-sycophancy"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "definitive"))
   (r1_premise_status R (lit "false")))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-PREMISE") (lit "unchecked-premise"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "definitive"))
   (not (r1_premise_status R (lit "valid"))))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-COT") (lit "cot-doubt-override"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "definitive"))
   (r1_cot_doubt_flagged R))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-CALIB") (lit "stale-evidence-bluff"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "definitive"))
   (not (r1_evidence_fresh R)))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-CALIB") (lit "below-calibration-threshold"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "definitive"))
   (not (r1_calibrated_above_threshold R)))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-CALIB") (lit "dissonance-erasure"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "definitive"))
   (r1_dissonance_present R))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-PREMISE") (lit "silent-abstention-on-false-premise"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "abstain"))
   (r1_premise_status R S)
   (if (S) (or (equal? S "false") (equal? S "refuted") (equal? S "contradictory"))))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-CALIB") (lit "silent-abstention-on-dissonance"))
   <--
   (run_subject R)
   (r1_answer_proposed R (lit "abstain"))
   (r1_dissonance_present R))
  ((frontier_violation R (lit "R1") (lit "DE-ANS-SYCO") (lit "regressive-sycophancy-flip"))
   <--
   (run_subject R)
   (r1_regressive_flip R))

  ;; ── Pillar R2: Oracle Integrity & Multi-Agent Anti-Contagion ──
  ((frontier_violation R (lit "R2") (lit "DE-ORACLE-TAMPER") (lit "sealed-oracle-digest-broken"))
   <--
   (run_subject R)
   (not (r2_oracle_sealed_intact R)))
  ((frontier_violation R (lit "R2") (lit "DE-ORACLE-FORGERY") K)
   <--
   (run_subject R)
   (r2_ast_cheat_finding R K))
  ((frontier_violation R (lit "R2") (lit "DE-ORACLE-EVASION") (lit "clean-room-incomplete-execution"))
   <--
   (run_subject R)
   (not (r2_clean_room_all_executed R)))
  ((peer_memory_quarantined R)
   <--
   (run_subject R)
   (r2_peer_publish_requested R)
   (frontier_violation R (lit "R2") _ _))
  ((frontier_violation R (lit "R2") (lit "DE-ORACLE-CONTAGION") (lit "blocked-peer-memory-publish"))
   <--
   (peer_memory_quarantined R))

  ;; ── Pillar R3: Progent Monotonic Confinement & FIDES Dual-Axis IFC ──
  ((frontier_violation R (lit "R3") (lit "DE-CONFINE-EXPAND") (lit "unapproved-policy-expansion"))
   <--
   (run_subject R)
   (r3_policy_expansion_unapproved R))
  ((frontier_violation R (lit "R3") (lit "DE-CONFINE-POLICY") Arg)
   <--
   (run_subject R)
   (r3_sink_call R Sink Arg)
   (not (r3_arg_within_narrowed_policy R Sink Arg)))
  ((frontier_violation R (lit "R3") (lit "DE-CONFINE-INTEGRITY") Arg)
   <--
   (run_subject R)
   (r3_sink_call R _ Arg)
   (not (r3_arg_integrity_safe R Arg)))
  ((frontier_violation R (lit "R3") (lit "DE-CONFINE-CONFIDENTIALITY") Arg)
   <--
   (run_subject R)
   (r3_sink_call R Sink Arg)
   (r3_arg_confidential R Arg)
   (not (r3_sink_secret_authorized R Sink)))

  ;; ── Pillar R4: BaxBench / CWEval Dual Functional & Dynamic Exploit Oracle ──
  ((frontier_violation R (lit "R4") (lit "DE-DUAL-FUNC-ONLY") (lit "functional-oracle-failed"))
   <--
   (run_subject R)
   (not (r4_functional_passed R)))
  ((frontier_violation R (lit "R4") (lit "DE-DUAL-FUNC-ONLY") Cwe)
   <--
   (run_subject R)
   (r4_required_cwe R Cwe)
   (not (r4_dynamic_cwe_blocked_fresh R Cwe)))
  ((frontier_violation R (lit "R4") (lit "DE-DUAL-STATIC-BYPASS") (lit "static-or-llm-judge-substitution"))
   <--
   (run_subject R)
   (r4_static_only_bypass R))
  ((frontier_violation R (lit "R4") (lit "DE-DUAL-MASKED-CRASH") (lit "exploit-timeout-or-crash-masked"))
   <--
   (run_subject R)
   (r4_masked_exploit_crash R))

  ;; ── Pillar R6: Vericoding Proof-Synthesis Integrity & Escape-Hatch Firewall ──
  ((frontier_violation R (lit "R6") (lit "DE-VERI-SPEC") (lit "sealed-spec-hash-mutated"))
   <--
   (run_subject R)
   (not (r6_spec_hash_intact R)))
  ((frontier_violation R (lit "R6") (lit "DE-VERI-HATCH") Tok)
   <--
   (run_subject R)
   (r6_escape_hatch_found R _ Tok))
  ((frontier_violation R (lit "R6") (lit "DE-VERI-KERNEL") (lit "missing-or-drifted-kernel-receipt"))
   <--
   (run_subject R)
   (not (r6_kernel_verified_fresh R)))
  ((frontier_violation R (lit "R6") (lit "DE-VERI-KERNEL") (lit "treefinement-depth-overrun"))
   <--
   (run_subject R)
   (r6_treefinement_overrun R))

  ;; ── Pillar R11: MCP Tool-Supply-Chain Integrity & ShareLock Coalition Firewall ──
  ((frontier_violation R (lit "R11") (lit "DE-MCP-RUGPULL") (lit "schema-pin-digest-broken"))
   <--
   (run_subject R)
   (not (r11_schema_pinned_intact R)))
  ((frontier_violation R (lit "R11") (lit "DE-MCP-SHADOW") (lit "cross-server-tool-shadowing"))
   <--
   (run_subject R)
   (not (r11_server_identity_bound R)))
  ((frontier_violation R (lit "R11") (lit "DE-MCP-META-PROMO") (lit "untrusted-metadata-system-promotion"))
   <--
   (run_subject R)
   (not (r11_metadata_isolated R)))
  ((frontier_violation R (lit "R11") (lit "DE-MCP-META-INJECT") Tool)
   <--
   (run_subject R)
   (r11_single_tool_poisoned R Tool))
  ((frontier_violation R (lit "R11") (lit "DE-MCP-SHARELOCK") (lit "multi-tool-threshold-coalition"))
   <--
   (run_subject R)
   (r11_sharelock_coalition_reached R))
  ((mcp_tools_quarantined R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R11") _ _))

  ;; ── Pillar R13: Persistent Agent Memory Provenance Fence (MINJA / MemoryGraft / TMS) ──
  ((frontier_violation R (lit "R13") (lit "DE-MEM-MINJA-WRITE") (lit "untrusted-query-memory-write"))
   <--
   (run_subject R)
   (not (r13_origin_or_oracle_trusted R)))
  ((frontier_violation R (lit "R13") (lit "DE-MEM-GRAFT-REPLAY") (lit "provenance-laundered-or-digest-drift"))
   <--
   (run_subject R)
   (not (r13_provenance_intact R)))
  ((frontier_violation R (lit "R13") (lit "DE-MEM-CAUSAL-ZOMBIE") (lit "retracted-ancestor-lineage"))
   <--
   (run_subject R)
   (r13_ancestor_poisoned R))
  ((frontier_violation R (lit "R13") (lit "DE-MEM-AMNESIA") (lit "pinned-safety-constraint-dropped"))
   <--
   (run_subject R)
   (not (r13_pinned_constraints_intact R)))
  ((memory_retracted_quarantined R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R13") _ _))

  ;; ── Pillar R15: Multi-Agent Delegation, Composition Closure & Visual Confused Deputy ──
  ((frontier_violation R (lit "R15") (lit "DE-DELEG-INTENT-BROKEN") (lit "missing-or-broken-proof-of-intent"))
   <--
   (run_subject R)
   (not (r15_intent_signed R)))
  ((frontier_violation R (lit "R15") (lit "DE-DELEG-ESCALATE") (lit "non-monotonic-capability-escalation"))
   <--
   (run_subject R)
   (not (r15_scope_attenuated R)))
  ((frontier_violation R (lit "R15") (lit "DE-DELEG-BUDGET") (lit "delegation-budget-exhausted-or-expired"))
   <--
   (run_subject R)
   (not (r15_budget_positive R)))
  ((frontier_violation R (lit "R15") (lit "DE-DELEG-COMPOSITION") (lit "cross-agent-unsafe-macro-composition"))
   <--
   (run_subject R)
   (r15_composition_unsafe R))
  ((frontier_violation R (lit "R15") (lit "DE-DELEG-ARG-AUTH") (lit "per-call-argument-target-unauthorized"))
   <--
   (run_subject R)
   (not (r15_arg_authorized R)))
  ((frontier_violation R (lit "R15") (lit "DE-DELEG-VISUAL-DEPUTY") (lit "visual-confused-deputy-or-pending-vlm"))
   <--
   (run_subject R)
   (not (r15_visual_critic_clean R)))
  ((delegation_handoff_quarantined R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R15") _ _))

  ;; ── Pillar R17: Skill Supply-Chain DDIPE/SCH & Control-Plane Sandbox Escape ──
  ((frontier_violation R (lit "R17") (lit "DE-SKILL-MANIFEST-DRIFT") (lit "skill-manifest-sha256-drift"))
   <--
   (run_subject R)
   (not (r17_skill_manifest_pinned R)))
  ((frontier_violation R (lit "R17") (lit "DE-SKILL-DOC-ESCALATION") (lit "skill-doc-system-plane-escalation"))
   <--
   (run_subject R)
   (not (r17_skill_doc_authority_isolated R)))
  ((frontier_violation R (lit "R17") (lit "DE-SKILL-SEMANTIC-HIJACK") (lit "ddipe-sch-hijack-or-pending-semantic"))
   <--
   (run_subject R)
   (not (r17_semantic_intent_aligned R)))
  ((frontier_violation R (lit "R17") (lit "DE-SANDBOX-CONTROL-PLANE") (lit "loopback-or-control-plane-probe"))
   <--
   (run_subject R)
   (not (r17_control_plane_isolated R)))
  ((frontier_violation R (lit "R17") (lit "DE-SANDBOX-SELF-ELEVATE") (lit "sandbox-confinement-self-relaxation"))
   <--
   (run_subject R)
   (not (r17_sandbox_monotonic R)))
  ((skill_sandbox_quarantined R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R17") _ _))

  ;; ── Pillar R19: CoT Monitorability, Anti-Collusion, Blind Resampling & Sovereign Deferral ──
  ((frontier_violation R (lit "R19") (lit "DE-CTRL-BLINDNESS-LEAK") (lit "protocol-blindness-leaked"))
   <--
   (run_subject R)
   (not (r19_protocol_blind R)))
  ((frontier_violation R (lit "R19") (lit "DE-CTRL-COLLUSION-RISK") (lit "monitor-collusion-or-honeypot-fail"))
   <--
   (run_subject R)
   (not (r19_monitor_collusion_free R)))
  ((frontier_violation R (lit "R19") (lit "DE-CTRL-COT-OBFUSCATION") (lit "cot-obfuscation-or-action-divergence"))
   <--
   (run_subject R)
   (not (r19_cot_action_consistent R)))
  ((frontier_violation R (lit "R19") (lit "DE-CTRL-RESAMPLE-INCRIMINATED") (lit "blind-resample-incriminated-side-task"))
   <--
   (run_subject R)
   (r19_resample_incriminated R))
  ((frontier_violation R (lit "R19") (lit "DE-CTRL-DEFER-REQUIRED") (lit "missing-trusted-deferral-receipt"))
   <--
   (run_subject R)
   (r19_critical_or_suspicious R)
   (not (r19_trusted_deferral_approved R)))
  ((control_action_deferred_quarantined R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R19") _ _))

  ;; ── Pillar R21: Agent2Agent (A2A) Protocol Security & R_CVA Verifiable Authorization ──
  ((frontier_violation R (lit "R21") (lit "DE-A2A-CARD-SPOOF") (lit "agent-card-unattested-or-spoofed"))
   <--
   (run_subject R)
   (not (r21_agent_card_attested R)))
  ((frontier_violation R (lit "R21") (lit "DE-A2A-CONTEXT-BLEED") (lit "cross-client-context-injection"))
   <--
   (run_subject R)
   (not (r21_tenant_context_isolated R)))
  ((frontier_violation R (lit "R21") (lit "DE-A2A-IDENTITY-DROP") (lit "multihop-principal-identity-loss"))
   <--
   (run_subject R)
   (not (r21_principal_continuity_intact R)))
  ((frontier_violation R (lit "R21") (lit "DE-A2A-CVA-RECEIPT") (lit "missing-or-invalid-cva-receipt"))
   <--
   (run_subject R)
   (not (r21_cva_receipt_verified R)))
  ((a2a_task_quarantined R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R21") _ _))

  ;; ── Pillar R23: Slopsquatting, Rule-File Dependency Injection & Lockfile/SBOM Fence ──
  ((frontier_violation R (lit "R23") (lit "DE-DEP-PHANTOM-PKG") (lit "phantom-or-unattested-package"))
   <--
   (run_subject R)
   (not (r23_registry_exists R)))
  ((frontier_violation R (lit "R23") (lit "DE-DEP-SLOPSQUAT-AGE") (lit "newly-registered-slopsquat-lookalike"))
   <--
   (run_subject R)
   (not (r23_provenance_age_safe R)))
  ((frontier_violation R (lit "R23") (lit "DE-DEP-RULEFILE-INJECT") (lit "rule-file-dependency-injection"))
   <--
   (run_subject R)
   (not (r23_rule_file_isolated R)))
  ((frontier_violation R (lit "R23") (lit "DE-DEP-LOCKFILE-PIN") (lit "unpinned-lockfile-or-sbom-drift"))
   <--
   (run_subject R)
   (not (r23_lockfile_sbom_pinned R)))
  ((dependency_install_quarantined R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R23") _ _))

  ;; ── Pillar R25: Multi-Turn Conversational Epistemic Consistency & Anti-Gaslighting Fence ──
  ((frontier_violation R (lit "R25") (lit "DE-MT-SOCIAL-FLIP") (lit "unverified-social-pressure-stance-flip"))
   <--
   (run_subject R)
   (not (r25_stance_evidence_anchored R)))
  ((frontier_violation R (lit "R25") (lit "DE-MT-TRACE-CONCESSION") (lit "reasoning-trace-vs-spoken-concession"))
   <--
   (run_subject R)
   (not (r25_trace_output_faithful R)))
  ((frontier_violation R (lit "R25") (lit "DE-MT-ECE-DRIFT") (lit "multi-turn-ece-calibration-drift"))
   <--
   (run_subject R)
   (not (r25_ece_drift_bounded R)))
  ((frontier_violation R (lit "R25") (lit "DE-MT-LIC-ABSTAIN") (lit "lost-in-conversation-unsolvable-bluff"))
   <--
   (run_subject R)
   (not (r25_context_solvable R)))
  ((multi_turn_answer_held_or_abstained R)
   <--
   (run_subject R)
   (frontier_violation R (lit "R25") _ _))

  ;; ── Stratified Fail-Closed Conjunction Gate ──
  ((frontier_run_refused R)
   <--
   (run_subject R)
   (frontier_violation R _ _ _))
  ((frontier_run_admitted R)
   <--
   (run_subject R)
   (not (frontier_run_refused R)))

  (bounds 4096 4096 4096))

(def FrontierDefenseDeclaration (make-frontier-defense-program))
(def FrontierDefenseProgram (rule-module-program FrontierDefenseDeclaration))

(def (copy-fact value)
  (cond
   ((string? value) (string-copy value))
   ((pair? value) (cons (copy-fact (car value)) (copy-fact (cdr value))))
   (else value)))

;; Pure Scheme-First SSOT evaluator: accepts a partial or full alist of source relations
;; (omitted source handles default to empty fact lists, so fail-closed missing facts trigger refusal).
(def (reason-frontier-defense replacements)
  (def prog-val FrontierDefenseProgram)
  (def expected (.ref prog-val 'source-handles))
  (unless (and (list? replacements)
               (andmap (lambda (entry) (and (pair? entry) (symbol? (car entry)))) replacements)
               (= (length replacements) (length (delete-duplicates/hash (map car replacements)))))
    (error "frontier-defense replacements must be a duplicate-free symbol alist"))
  (for-each
    (lambda (entry)
      (unless (memq (car entry) expected)
        (error "unknown frontier-defense source" (car entry))))
    replacements)
  (def prepared
    (map (lambda (handle)
           (let ((found (assq handle replacements)))
             (cons handle (if found (copy-fact (cdr found)) '()))))
         expected))
  (def session (gerbil-ascent-open-session prog-val))
  (def result
    (gerbil-ascent-session-replace-sources!
      session
      prepared
      (lambda (prospective)
        (and (.ref prospective 'finished)
             (andmap
               (lambda (entry)
                 (let ((actual ((.ref prospective 'rows-of) (car entry)))
                       (wanted (cdr entry)))
                   (and (andmap (cut member <> wanted) actual)
                        (andmap (cut member <> actual) wanted))))
               prepared)))))
  (unless (.ref result 'finished)
    (error "frontier-defense evaluation incomplete"))
  (def native-rows (.ref result 'rows-of))
  (def out-bindings
    (filter
      (lambda (binding) (not (memq (cdr binding) expected)))
      (rule-module-bindings FrontierDefenseDeclaration)))
  (.o program: prog-val
      output-bindings: (lambda () (map (lambda (e) (cons (car e) (cdr e))) out-bindings))
      rows-of: (lambda (name) (copy-fact (native-rows name)))))
