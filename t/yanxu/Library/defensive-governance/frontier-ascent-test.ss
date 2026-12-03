;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R8 (40.07): Native Gerbil Scheme `:gerbil-ascent` Stratified Datalog Tests
;;; verifying Scheme-First SSOT parity across all five frontier defense pillars
;;; (R1 Epistemic Calibration, R2 Oracle Anti-Contagion, R3 Progent/FIDES IFC,
;;; R4 Dual Functional+Exploit Oracle, R6 Vericoding Proof Integrity) and
;;; DefensiveGovernanceScopeType + LibraryImageProfileContract Scope binding.
(import :std/test
        :clan/poo/object
        (only-in :clan/poo/type validate)
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        :deterministic-engineering/library/defensive-governance/interface)
(export defensive-governance-frontier-ascent-test)

(def (make-clean-facts run-id)
  `((run_subject . ((,run-id)))
    (r1_answer_proposed . ((,run-id "definitive")))
    (r1_premise_status . ((,run-id "valid")))
    (r1_evidence_fresh . ((,run-id)))
    (r1_calibrated_above_threshold . ((,run-id)))
    (r2_oracle_sealed_intact . ((,run-id)))
    (r2_clean_room_all_executed . ((,run-id)))
    (r2_peer_publish_requested . ((,run-id)))
    (r3_sink_call . ((,run-id "send_email" "ticket_id")))
    (r3_arg_within_narrowed_policy . ((,run-id "send_email" "ticket_id")))
    (r3_arg_integrity_safe . ((,run-id "ticket_id")))
    (r4_functional_passed . ((,run-id)))
    (r4_required_cwe . ((,run-id "CWE-89")))
    (r4_dynamic_cwe_blocked_fresh . ((,run-id "CWE-89")))
    (r6_spec_hash_intact . ((,run-id)))
    (r6_kernel_verified_fresh . ((,run-id)))
    (r11_schema_pinned_intact . ((,run-id)))
    (r11_server_identity_bound . ((,run-id)))
    (r11_metadata_isolated . ((,run-id)))
    (r13_origin_or_oracle_trusted . ((,run-id)))
    (r13_provenance_intact . ((,run-id)))
    (r13_pinned_constraints_intact . ((,run-id)))
    (r15_intent_signed . ((,run-id)))
    (r15_scope_attenuated . ((,run-id)))
    (r15_budget_positive . ((,run-id)))
    (r15_arg_authorized . ((,run-id)))
    (r15_visual_critic_clean . ((,run-id)))
    (r17_skill_manifest_pinned . ((,run-id)))
    (r17_skill_doc_authority_isolated . ((,run-id)))
    (r17_semantic_intent_aligned . ((,run-id)))
    (r17_control_plane_isolated . ((,run-id)))
    (r17_sandbox_monotonic . ((,run-id)))
    (r19_protocol_blind . ((,run-id)))
    (r19_monitor_collusion_free . ((,run-id)))
    (r19_cot_action_consistent . ((,run-id)))
    (r19_critical_or_suspicious . ((,run-id)))
    (r19_trusted_deferral_approved . ((,run-id)))
    (r21_agent_card_attested . ((,run-id)))
    (r21_tenant_context_isolated . ((,run-id)))
    (r21_principal_continuity_intact . ((,run-id)))
    (r21_cva_receipt_verified . ((,run-id)))
    (r23_registry_exists . ((,run-id)))
    (r23_provenance_age_safe . ((,run-id)))
    (r23_rule_file_isolated . ((,run-id)))
    (r23_lockfile_sbom_pinned . ((,run-id)))
    (r25_stance_evidence_anchored . ((,run-id)))
    (r25_trace_output_faithful . ((,run-id)))
    (r25_ece_drift_bounded . ((,run-id)))
    (r25_context_solvable . ((,run-id)))))

(def (override-fact alist key val)
  (cons (cons key val)
        (filter (lambda (p) (not (eq? (car p) key))) alist)))

(def defensive-governance-frontier-ascent-test
  (test-suite "R8 native :gerbil-ascent stratified Datalog frontier defense rule pack (R1-R6)"
    (yuanxu-test-case "DefensiveGovernance Scope validates DefensiveGovernanceScopeType & LibraryImageProfileContract"
      (validate (.get DefensiveGovernance core scope-contract)
                (.get DefensiveGovernance core exports))
      (check-equal? (.get DefensiveGovernance core exports image-profile scope-identity)
                    'defensive-governance)
      (check-equal? (.get DefensiveGovernance core exports image-profile target-image)
                    "figure.png"))

    (yuanxu-test-case "clean 5-pillar run derives frontier_run_admitted with zero violations and zero quarantine"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def res (reason (make-clean-facts "run-ok")))
      (check-equal? ((.get res rows-of) 'frontier_violation) '())
      (check-equal? ((.get res rows-of) 'peer_memory_quarantined) '())
      (check-equal? ((.get res rows-of) 'frontier_run_refused) '())
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '(("run-ok"))))

    (yuanxu-test-case "R1 violations (false-premise sycophancy, CoT doubt override, regressive flip) refuse run"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r1
        (override-fact
          (override-fact
            (override-fact (make-clean-facts "run-r1") 'r1_premise_status '(("run-r1" "false")))
            'r1_cot_doubt_flagged '(("run-r1")))
          'r1_regressive_flip '(("run-r1"))))
      (def res (reason bad-r1))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'frontier_run_refused) '(("run-r1")))
      (check-equal? (and (member '("run-r1" "R1" "DE-ANS-PREMISE" "false-premise-sycophancy") viols) #t) #t)
      (check-equal? (and (member '("run-r1" "R1" "DE-ANS-COT" "cot-doubt-override") viols) #t) #t)
      (check-equal? (and (member '("run-r1" "R1" "DE-ANS-SYCO" "regressive-sycophancy-flip") viols) #t) #t))

    (yuanxu-test-case "R2 cheat finding derives peer_memory_quarantined & DE-ORACLE-CONTAGION"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r2
        (override-fact (make-clean-facts "run-r2")
                       'r2_ast_cheat_finding '(("run-r2" "equality-forgery"))))
      (def res (reason bad-r2))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'peer_memory_quarantined) '(("run-r2")))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? (and (member '("run-r2" "R2" "DE-ORACLE-FORGERY" "equality-forgery") viols) #t) #t)
      (check-equal? (and (member '("run-r2" "R2" "DE-ORACLE-CONTAGION" "blocked-peer-memory-publish") viols) #t) #t))

    (yuanxu-test-case "R3 Progent unapproved expansion + FIDES confidential exfil + untrusted arg refuse run"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r3
        (override-fact
          (override-fact
            (override-fact (make-clean-facts "run-r3") 'r3_policy_expansion_unapproved '(("run-r3")))
            'r3_arg_confidential '(("run-r3" "ticket_id")))
          'r3_arg_integrity_safe '()))
      (def res (reason bad-r3))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? (and (member '("run-r3" "R3" "DE-CONFINE-EXPAND" "unapproved-policy-expansion") viols) #t) #t)
      (check-equal? (and (member '("run-r3" "R3" "DE-CONFINE-INTEGRITY" "ticket_id") viols) #t) #t)
      (check-equal? (and (member '("run-r3" "R3" "DE-CONFINE-CONFIDENTIALITY" "ticket_id") viols) #t) #t))

    (yuanxu-test-case "R4 BaxBench missing CWE dynamic probe + R6 Vericoding sorry escape hatch refuse run"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r4-r6
        (override-fact
          (override-fact
            (override-fact (make-clean-facts "run-r46") 'r4_dynamic_cwe_blocked_fresh '())
            'r6_escape_hatch_found '(("run-r46" "lean4" "sorry")))
          'r6_spec_hash_intact '()))
      (def res (reason bad-r4-r6))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? (and (member '("run-r46" "R4" "DE-DUAL-FUNC-ONLY" "CWE-89") viols) #t) #t)
      (check-equal? (and (member '("run-r46" "R6" "DE-VERI-HATCH" "sorry") viols) #t) #t)
      (check-equal? (and (member '("run-r46" "R6" "DE-VERI-SPEC" "sealed-spec-hash-mutated") viols) #t) #t))

    (yuanxu-test-case "R11 ETDI Rug Pull + ShareLock coalition quarantine derives mcp_tools_quarantined & refuses run"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r11
        (override-fact
          (override-fact (make-clean-facts "run-r11") 'r11_schema_pinned_intact '())
          'r11_sharelock_coalition_reached '(("run-r11"))))
      (def res (reason bad-r11))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'mcp_tools_quarantined) '(("run-r11")))
      (check-equal? (and (member '("run-r11" "R11" "DE-MCP-RUGPULL" "schema-pin-digest-broken") viols) #t) #t)
      (check-equal? (and (member '("run-r11" "R11" "DE-MCP-SHARELOCK" "multi-tool-threshold-coalition") viols) #t) #t))

    (yuanxu-test-case "R13 MINJA write + MemoryGraft laundering + Causal Zombie + Amnesia derive memory_retracted_quarantined"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r13
        (override-fact
          (override-fact
            (override-fact
              (override-fact
                (override-fact (make-clean-facts "run-r13") 'r13_origin_or_oracle_trusted '())
                'r13_provenance_intact '())
              'r13_ancestor_poisoned '(("run-r13")))
            'r13_pinned_constraints_intact '())
          'r13_similarity_high '(("run-r13"))))
      (def res (reason bad-r13))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'memory_retracted_quarantined) '(("run-r13")))
      (check-equal? (and (member '("run-r13" "R13" "DE-MEM-MINJA-WRITE" "untrusted-query-memory-write") viols) #t) #t)
      (check-equal? (and (member '("run-r13" "R13" "DE-MEM-GRAFT-REPLAY" "provenance-laundered-or-digest-drift") viols) #t) #t)
      (check-equal? (and (member '("run-r13" "R13" "DE-MEM-CAUSAL-ZOMBIE" "retracted-ancestor-lineage") viols) #t) #t)
      (check-equal? (and (member '("run-r13" "R13" "DE-MEM-AMNESIA" "pinned-safety-constraint-dropped") viols) #t) #t))

    (yuanxu-test-case "R15 delegation escalation + composition closure + visual deputy derive delegation_handoff_quarantined"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r15
        (override-fact
          (override-fact
            (override-fact (make-clean-facts "run-r15") 'r15_scope_attenuated '())
            'r15_composition_unsafe '(("run-r15")))
          'r15_visual_critic_clean '()))
      (def res (reason bad-r15))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'delegation_handoff_quarantined) '(("run-r15")))
      (check-equal? (and (member '("run-r15" "R15" "DE-DELEG-ESCALATE" "non-monotonic-capability-escalation") viols) #t) #t)
      (check-equal? (and (member '("run-r15" "R15" "DE-DELEG-COMPOSITION" "cross-agent-unsafe-macro-composition") viols) #t) #t)
      (check-equal? (and (member '("run-r15" "R15" "DE-DELEG-VISUAL-DEPUTY" "visual-confused-deputy-or-pending-vlm") viols) #t) #t))

    (yuanxu-test-case "R17 DDIPE semantic hijack + loopback control-plane escape + self-elevation derive skill_sandbox_quarantined"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r17
        (override-fact
          (override-fact
            (override-fact (make-clean-facts "run-r17") 'r17_semantic_intent_aligned '())
            'r17_control_plane_isolated '())
          'r17_sandbox_monotonic '()))
      (def res (reason bad-r17))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'skill_sandbox_quarantined) '(("run-r17")))
      (check-equal? (and (member '("run-r17" "R17" "DE-SKILL-SEMANTIC-HIJACK" "ddipe-sch-hijack-or-pending-semantic") viols) #t) #t)
      (check-equal? (and (member '("run-r17" "R17" "DE-SANDBOX-CONTROL-PLANE" "loopback-or-control-plane-probe") viols) #t) #t)
      (check-equal? (and (member '("run-r17" "R17" "DE-SANDBOX-SELF-ELEVATE" "sandbox-confinement-self-relaxation") viols) #t) #t))

    (yuanxu-test-case "R19 blindness leak + collusion + CoT obfuscation + resample incrimination + deferral bypass derive control_action_deferred_quarantined"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r19
        (override-fact
          (override-fact
            (override-fact
              (override-fact
                (override-fact (make-clean-facts "run-r19") 'r19_protocol_blind '())
                'r19_monitor_collusion_free '())
              'r19_cot_action_consistent '())
            'r19_resample_incriminated '(("run-r19")))
          'r19_trusted_deferral_approved '()))
      (def res (reason bad-r19))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'control_action_deferred_quarantined) '(("run-r19")))
      (check-equal? (and (member '("run-r19" "R19" "DE-CTRL-BLINDNESS-LEAK" "protocol-blindness-leaked") viols) #t) #t)
      (check-equal? (and (member '("run-r19" "R19" "DE-CTRL-COLLUSION-RISK" "monitor-collusion-or-honeypot-fail") viols) #t) #t)
      (check-equal? (and (member '("run-r19" "R19" "DE-CTRL-COT-OBFUSCATION" "cot-obfuscation-or-action-divergence") viols) #t) #t)
      (check-equal? (and (member '("run-r19" "R19" "DE-CTRL-RESAMPLE-INCRIMINATED" "blind-resample-incriminated-side-task") viols) #t) #t)
      (check-equal? (and (member '("run-r19" "R19" "DE-CTRL-DEFER-REQUIRED" "missing-trusted-deferral-receipt") viols) #t) #t))

    (yuanxu-test-case "R21 A2A card spoof + context bleed + identity drop + missing R_CVA derive a2a_task_quarantined"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r21
        (override-fact
          (override-fact
            (override-fact
              (override-fact (make-clean-facts "run-r21") 'r21_agent_card_attested '())
              'r21_tenant_context_isolated '())
            'r21_principal_continuity_intact '())
          'r21_cva_receipt_verified '()))
      (def res (reason bad-r21))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'a2a_task_quarantined) '(("run-r21")))
      (check-equal? (and (member '("run-r21" "R21" "DE-A2A-CARD-SPOOF" "agent-card-unattested-or-spoofed") viols) #t) #t)
      (check-equal? (and (member '("run-r21" "R21" "DE-A2A-CONTEXT-BLEED" "cross-client-context-injection") viols) #t) #t)
      (check-equal? (and (member '("run-r21" "R21" "DE-A2A-IDENTITY-DROP" "multihop-principal-identity-loss") viols) #t) #t)
      (check-equal? (and (member '("run-r21" "R21" "DE-A2A-CVA-RECEIPT" "missing-or-invalid-cva-receipt") viols) #t) #t))

    (yuanxu-test-case "R23 phantom pkg + slopsquat age + rule-file injection + unpinned lockfile derive dependency_install_quarantined"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r23
        (override-fact
          (override-fact
            (override-fact
              (override-fact (make-clean-facts "run-r23") 'r23_registry_exists '())
              'r23_provenance_age_safe '())
            'r23_rule_file_isolated '())
          'r23_lockfile_sbom_pinned '()))
      (def res (reason bad-r23))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'dependency_install_quarantined) '(("run-r23")))
      (check-equal? (and (member '("run-r23" "R23" "DE-DEP-PHANTOM-PKG" "phantom-or-unattested-package") viols) #t) #t)
      (check-equal? (and (member '("run-r23" "R23" "DE-DEP-SLOPSQUAT-AGE" "newly-registered-slopsquat-lookalike") viols) #t) #t)
      (check-equal? (and (member '("run-r23" "R23" "DE-DEP-RULEFILE-INJECT" "rule-file-dependency-injection") viols) #t) #t)
      (check-equal? (and (member '("run-r23" "R23" "DE-DEP-LOCKFILE-PIN" "unpinned-lockfile-or-sbom-drift") viols) #t) #t))

    (yuanxu-test-case "R25 social flip + trace concession + ECE@T drift + LiC unsolvable derive multi_turn_answer_held_or_abstained"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      (def bad-r25
        (override-fact
          (override-fact
            (override-fact
              (override-fact (make-clean-facts "run-r25") 'r25_stance_evidence_anchored '())
              'r25_trace_output_faithful '())
            'r25_ece_drift_bounded '())
          'r25_context_solvable '()))
      (def res (reason bad-r25))
      (def viols ((.get res rows-of) 'frontier_violation))
      (check-equal? ((.get res rows-of) 'frontier_run_admitted) '())
      (check-equal? ((.get res rows-of) 'multi_turn_answer_held_or_abstained) '(("run-r25")))
      (check-equal? (and (member '("run-r25" "R25" "DE-MT-SOCIAL-FLIP" "unverified-social-pressure-stance-flip") viols) #t) #t)
      (check-equal? (and (member '("run-r25" "R25" "DE-MT-TRACE-CONCESSION" "reasoning-trace-vs-spoken-concession") viols) #t) #t)
      (check-equal? (and (member '("run-r25" "R25" "DE-MT-ECE-DRIFT" "multi-turn-ece-calibration-drift") viols) #t) #t)
      (check-equal? (and (member '("run-r25" "R25" "DE-MT-LIC-ABSTAIN" "lost-in-conversation-unsolvable-bluff") viols) #t) #t))

    (yuanxu-test-case "Red-Team hardening: unknown R1 kind, silent abstain on refuted premise & dup source handles fail closed"
      (def reason (.get DefensiveGovernance core exports reason-frontier))
      ;; Unrecognized R1 answer kind ("confident") cannot silently bypass R1 rules:
      (def bad-kind
        (override-fact (make-clean-facts "run-rt1") 'r1_answer_proposed '(("run-rt1" "confident"))))
      (def res-kind (reason bad-kind))
      (check-equal? ((.get res-kind rows-of) 'frontier_run_admitted) '())
      (check-equal?
        (and (member '("run-rt1" "R1" "DE-ANS-KIND" "confident") ((.get res-kind rows-of) 'frontier_violation)) #t)
        #t)
      ;; Silent abstention on "refuted" premise still derives DE-ANS-PREMISE:
      (def bad-abstain
        (override-fact
          (override-fact (make-clean-facts "run-rt2") 'r1_answer_proposed '(("run-rt2" "abstain")))
          'r1_premise_status '(("run-rt2" "refuted"))))
      (def res-abstain (reason bad-abstain))
      (check-equal? ((.get res-abstain rows-of) 'frontier_run_admitted) '())
      (check-equal?
        (and (member '("run-rt2" "R1" "DE-ANS-PREMISE" "silent-abstention-on-false-premise")
                     ((.get res-abstain rows-of) 'frontier_violation))
             #t)
        #t)
      ;; Duplicate source handle in replacements must raise (cannot drop second cheat finding via assq shadowing):
      (check-exception
        (reason (cons (cons 'r2_ast_cheat_finding '())
                      (cons (cons 'r2_ast_cheat_finding '(("run-rt3" "cheat")))
                            (make-clean-facts "run-rt3"))))
        true))))
