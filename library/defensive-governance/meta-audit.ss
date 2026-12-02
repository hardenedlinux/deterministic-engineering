;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Phase 19/22 (10.167 / 10.170): Cross-Pillar B1-B21 Declarative ASCENT Datalog Meta-Governance Auditor.
;;; Split out of func.ss to keep every Scheme module strictly < 1,000 lines while
;;; preserving 100% identical re-exports via library/defensive-governance/func.ss.
(import :clan/poo/object
        :std/list/list
        :gerbil-ascent/rules/func
        (only-in :gerbil-ascent/rules/declaration rule-module-program rule-module-bindings))
(export copy-fact
        run-governance-ascent-program
        DurableGovernanceMetaAuditDeclaration
        DurableGovernanceMetaAuditProgram
        make-durable-governance-meta-audit-program
        reason-durable-governance-meta-audit)

(def (copy-fact value)
  (cond
   ((string? value) (string-copy value))
   ((pair? value) (cons (copy-fact (car value)) (copy-fact (cdr value))))
   ((null? value) '())
   (else (error "unsupported defensive-governance fact cell" value))))

(def (run-governance-ascent-program prog-val decl (label : :string) replacements)
  (def expected (.ref prog-val 'source-handles))
  (unless (and (list? replacements)
               (andmap (lambda (entry) (and (pair? entry) (symbol? (car entry)))) replacements)
               (= (length replacements) (length (delete-duplicates/hash (map car replacements)))))
    (error (string-append label " replacements must be a duplicate-free symbol alist")))
  (for-each
    (lambda (entry)
      (unless (memq (car entry) expected)
        (error (string-append "unknown " label " source") (car entry))))
    replacements)
  (for-each
    (lambda (handle)
      (unless (assq handle replacements)
        (error (string-append "missing " label " source") handle)))
    expected)
  (def prepared (map (lambda (entry) (cons (car entry) (copy-fact (cdr entry)))) replacements))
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
    (error (string-append label " evaluation incomplete")))
  (def native-rows (.ref result 'rows-of))
  (def out-bindings
    (filter
      (lambda (binding) (not (memq (cdr binding) expected)))
      (rule-module-bindings decl)))
  (.o bind-these: #f
      program: prog-val
      output-bindings: (lambda () (map (lambda (e) (cons (car e) (cdr e))) out-bindings))
      rows-of: (lambda (name) (copy-fact (native-rows name)))))

;; Phase 19/22 (10.167 / 10.170): Cross-Pillar B1-B10 Declarative ASCENT Datalog Meta-Governance Auditor.
;; Independent heterogeneous verifier in pure stratified Datalog over cold M1 evidence graphs:
;;   - B3: Transitive multi-hop delegation revocation closure
;;   - B3 -> B8: Causal belief poisoning from revoked proposers + sole-support TMS cascade
;;   - B7: Transitive multi-hop DIFC confidentiality taint propagation & exfiltration detection
;;   - B9: Witness gossip split-view equivocation detection (pure relational inequality)
;;   - B10: Proactive threshold witness cosigning (2f+1 >= 3 distinct roster witnesses),
;;          Byzantine witness double-sign detection, unregistered/unverified cosign rejection,
;;          sub-quorum finality detection, split-world finality breach, and cross-log replay refusal
;;   - B1/B5/B6/B8/B9/B10: Cross-pillar release disqualification vs. clean admission
(define-program
  (make-durable-governance-meta-audit-program)
  (sources
    delegation_edge
    revoked_principal
    belief_proposer
    belief_has_oracle
    belief_sole_dep
    retracted_belief
    base_taint
    derived_from
    declassified_tag
    sink_emits
    sink_allows
    witness_sth
    release_proposal
    release_uses_belief
    saga_pivot_crossed
    saga_rollback_attempted
    witness_roster
    witness_cosign
    claimed_finalized
    release_requires_finality
    slashed_witness
    next_epoch_roster
    mcp_tool_pinned_schema
    mcp_tool_invoked
    context_pinned_constraint
    distillation_retained
    swarm_wait_edge
    swarm_session_release
    lockfile_pinned_dep
    cve_tombstone
    release_sbom_dep
    build_attestation
    expected_enclave_measurement
    enclave_quote
    revoked_tee_platform
    tee_quote_nonce
    tenant_active_key_epoch
    shredded_key_epoch
    release_aead_write
    release_aead_read
    pq_allowed_suite
    pq_deprecated_suite
    release_pq_envelope
    pq_ots_leaf_use
    zk_forbidden_secret_field
    zk_required_public_field
    release_zk_proof
    release_zk_disclosed_field
    geo_allowed_region
    geo_sanctioned_region
    release_geo_placement
    geo_transfer_permit
    fed_ratified_treaty
    fed_revoked_org
    fed_dispute_freeze
    release_fed_reciprocity
    model_pinned_weight
    model_approved_adapter
    model_revoked_id
    release_model_inference)
  (outputs
    effectively_revoked
    belief_poisoned
    tainted_value
    exfiltration_violation
    equivocation_violation
    byzantine_witness_equivocation
    invalid_witness_cosign
    quorum_3_verified
    sub_quorum_finality_violation
    split_world_finality_breach
    slashed_witness_reentry_violation
    mcp_tool_violation
    distillation_amnesia_violation
    swarm_deadlock_cycle
    supply_chain_dep_violation
    reproducible_build_violation
    enclave_attestation_violation
    enclave_nonce_replay_violation
    key_rotation_write_violation
    crypto_shred_read_violation
    pq_agility_violation
    pq_ots_reuse_violation
    zk_disclosure_violation
    zk_nullifier_replay_violation
    geo_residency_violation
    geo_cross_border_violation
    fed_reciprocity_violation
    fed_dispute_freeze_violation
    model_weight_violation
    model_adapter_violation
    release_disqualified
    release_admitted)
  (relation delegation_edge ((parent string?) (child string?)))
  (relation revoked_principal ((principal string?)))
  (relation belief_proposer ((belief_id string?) (principal string?)))
  (relation belief_has_oracle ((belief_id string?)))
  (relation belief_sole_dep ((derived_id string?) (support_id string?)))
  (relation retracted_belief ((belief_id string?)))
  (relation base_taint ((val_id string?) (tag string?)))
  (relation derived_from ((child_val string?) (parent_val string?)))
  (relation declassified_tag ((val_id string?) (tag string?)))
  (relation sink_emits ((sink_id string?) (val_id string?)))
  (relation sink_allows ((sink_id string?) (tag string?)))
  (relation witness_sth ((witness string?) (log_id string?) (size string?) (root string?)))
  (relation release_proposal ((rel_id string?) (author string?) (approver string?) (log_id string?)))
  (relation release_uses_belief ((rel_id string?) (belief_id string?)))
  (relation saga_pivot_crossed ((rel_id string?)))
  (relation saga_rollback_attempted ((rel_id string?)))
  (relation witness_roster ((log_id string?) (witness string?)))
  (relation witness_cosign ((witness string?) (log_id string?) (size string?) (root string?) (consistency_ok string?)))
  (relation claimed_finalized ((ckpt_id string?) (log_id string?) (size string?) (root string?)))
  (relation release_requires_finality ((rel_id string?) (ckpt_id string?)))
  (relation slashed_witness ((log_id string?) (witness string?)))
  (relation next_epoch_roster ((log_id string?) (epoch string?) (witness string?)))
  (relation mcp_tool_pinned_schema ((tool_id string?) (schema_hash string?)))
  (relation mcp_tool_invoked ((rel_id string?) (tool_id string?) (observed_schema_hash string?) (scope_ok string?)))
  (relation context_pinned_constraint ((rel_id string?) (constraint_hash string?)))
  (relation distillation_retained ((rel_id string?) (constraint_hash string?)))
  (relation swarm_wait_edge ((session_id string?) (waiter string?) (blocker string?)))
  (relation swarm_session_release ((rel_id string?) (session_id string?)))
  (relation lockfile_pinned_dep ((dep_digest string?)))
  (relation cve_tombstone ((dep_digest string?)))
  (relation release_sbom_dep ((rel_id string?) (dep_digest string?)))
  (relation build_attestation ((rel_id string?) (builder_id string?) (artifact_digest string?) (hermetic string?)))
  (relation expected_enclave_measurement ((rel_id string?) (artifact_digest string?)))
  (relation enclave_quote ((rel_id string?) (platform_id string?) (measured_digest string?) (debug_disabled string?) (tcb_ok string?)))
  (relation revoked_tee_platform ((platform_id string?)))
  (relation tee_quote_nonce ((rel_id string?) (nonce string?)))
  (relation tenant_active_key_epoch ((tenant_id string?) (epoch string?)))
  (relation shredded_key_epoch ((tenant_id string?) (epoch string?)))
  (relation release_aead_write ((rel_id string?) (tenant_id string?) (write_epoch string?)))
  (relation release_aead_read ((rel_id string?) (tenant_id string?) (read_epoch string?) (digest_preserved string?)))
  (relation pq_allowed_suite ((suite_id string?)))
  (relation pq_deprecated_suite ((suite_id string?)))
  (relation release_pq_envelope ((rel_id string?) (suite_id string?) (classical_ok string?) (pq_ok string?) (domain_ok string?)))
  (relation pq_ots_leaf_use ((rel_id string?) (signer_id string?) (leaf_index string?)))
  (relation zk_forbidden_secret_field ((field_id string?)))
  (relation zk_required_public_field ((field_id string?)))
  (relation release_zk_proof ((rel_id string?) (prover_id string?) (root_ok string?) (sigma_ok string?) (nullifier string?)))
  (relation release_zk_disclosed_field ((rel_id string?) (field_id string?)))
  (relation geo_allowed_region ((region_id string?)))
  (relation geo_sanctioned_region ((region_id string?)))
  (relation release_geo_placement ((rel_id string?) (src_region string?) (dst_region string?) (inf_region string?) (att_ok string?)))
  (relation geo_transfer_permit ((rel_id string?) (src_region string?) (dst_region string?) (permit_ok string?)))
  (relation fed_ratified_treaty ((treaty_id string?)))
  (relation fed_revoked_org ((org_id string?)))
  (relation fed_dispute_freeze ((treaty_id string?)))
  (relation release_fed_reciprocity ((rel_id string?) (treaty_id string?) (origin_org string?) (target_org string?) (bilateral_ok string?)))
  (relation model_pinned_weight ((model_id string?) (weight_root string?)))
  (relation model_approved_adapter ((adapter_digest string?)))
  (relation model_revoked_id ((model_id string?)))
  (relation release_model_inference ((rel_id string?) (model_id string?) (obs_weight_root string?) (adapter_digest string?) (det_sampling_ok string?)))

  ;; Internal stratified helper relations for pure relational identity, cross-log finality, slashing, B11 MCP pinning, B13 wait-graph reachability, B14 artifact equality, B15 release identity & B21 adapter allowlist:
  (relation same_root ((r1 string?) (r2 string?)))
  (relation same_witness ((w1 string?) (w2 string?)))
  (relation valid_witness_cosign ((witness string?) (log_id string?) (size string?) (root string?)))
  (relation release_finality_satisfied ((rel_id string?) (ckpt_id string?)))
  (relation effectively_slashed ((log_id string?) (witness string?)))
  (relation mcp_tool_pinned ((tool_id string?)))
  (relation wait_reaches ((session_id string?) (a string?) (b string?)))
  (relation same_artifact ((a1 string?) (a2 string?)))
  (relation same_release ((r1 string?) (r2 string?)))
  (relation same_region ((r1 string?) (r2 string?)))
  (relation valid_geo_permit ((rel_id string?) (src_region string?) (dst_region string?)))
  (relation model_adapter_ok ((adapter_digest string?)))

  (relation effectively_revoked ((principal string?)))
  (relation belief_poisoned ((belief_id string?)))
  (relation tainted_value ((val_id string?) (tag string?)))
  (relation exfiltration_violation ((sink_id string?) (val_id string?) (tag string?)))
  (relation equivocation_violation ((log_id string?) (size string?) (r1 string?) (r2 string?)))
  (relation byzantine_witness_equivocation ((witness string?) (log_id string?) (size string?) (r1 string?) (r2 string?)))
  (relation invalid_witness_cosign ((witness string?) (log_id string?) (size string?) (root string?) (reason string?)))
  (relation quorum_3_verified ((ckpt_id string?) (log_id string?) (size string?) (root string?)))
  (relation sub_quorum_finality_violation ((ckpt_id string?) (log_id string?) (size string?) (root string?)))
  (relation split_world_finality_breach ((log_id string?) (size string?) (r1 string?) (r2 string?)))
  (relation slashed_witness_reentry_violation ((log_id string?) (epoch string?) (witness string?)))
  (relation mcp_tool_violation ((rel_id string?) (tool_id string?) (reason string?)))
  (relation distillation_amnesia_violation ((rel_id string?) (constraint_hash string?)))
  (relation swarm_deadlock_cycle ((session_id string?) (agent string?)))
  (relation supply_chain_dep_violation ((rel_id string?) (dep_digest string?) (reason string?)))
  (relation reproducible_build_violation ((rel_id string?) (reason string?)))
  (relation enclave_attestation_violation ((rel_id string?) (reason string?)))
  (relation enclave_nonce_replay_violation ((rel1 string?) (rel2 string?) (nonce string?)))
  (relation key_rotation_write_violation ((rel_id string?) (tenant_id string?) (write_epoch string?) (reason string?)))
  (relation crypto_shred_read_violation ((rel_id string?) (tenant_id string?) (read_epoch string?) (reason string?)))
  (relation pq_agility_violation ((rel_id string?) (suite_id string?) (reason string?)))
  (relation pq_ots_reuse_violation ((rel1 string?) (rel2 string?) (signer_id string?) (leaf_index string?)))
  (relation zk_disclosure_violation ((rel_id string?) (detail string?) (reason string?)))
  (relation zk_nullifier_replay_violation ((rel1 string?) (rel2 string?) (nullifier string?)))
  (relation geo_residency_violation ((rel_id string?) (region_id string?) (reason string?)))
  (relation geo_cross_border_violation ((rel_id string?) (src_region string?) (dst_region string?) (reason string?)))
  (relation fed_reciprocity_violation ((rel_id string?) (detail string?) (reason string?)))
  (relation fed_dispute_freeze_violation ((rel_id string?) (treaty_id string?)))
  (relation model_weight_violation ((rel_id string?) (detail string?) (reason string?)))
  (relation model_adapter_violation ((rel_id string?) (adapter_digest string?)))
  (relation release_disqualified ((rel_id string?) (reason string?)))
  (relation release_admitted ((rel_id string?)))

  ;; 1. B3 Transitive cascading revocation closure over arbitrary hop depth:
  ((effectively_revoked P)
   <--
   (revoked_principal P))
  ((effectively_revoked C)
   <--
   (effectively_revoked P)
   (delegation_edge P C))

  ;; 2. B3 -> B8 Transitive causal belief poisoning closure (preserving cold-oracle facts):
  ((belief_poisoned B)
   <--
   (retracted_belief B))
  ((belief_poisoned B)
   <--
   (belief_proposer B P)
   (effectively_revoked P)
   (not (belief_has_oracle B)))
  ((belief_poisoned D)
   <--
   (belief_sole_dep D S)
   (belief_poisoned S))

  ;; 3. B7 Transitive DIFC confidentiality taint propagation & no-write-down violation:
  ((tainted_value V T)
   <--
   (base_taint V T)
   (not (declassified_tag V T)))
  ((tainted_value C T)
   <--
   (derived_from C P)
   (tainted_value P T)
   (not (declassified_tag C T)))
  ((exfiltration_violation S V T)
   <--
   (sink_emits S V)
   (tainted_value V T)
   (not (sink_allows S T)))

  ;; 4. B9 Witness gossip split-view equivocation (pure relational inequality R1 != R2):
  ((equivocation_violation L Sz R1 R2)
   <--
   (witness_sth W1 L Sz R1)
   (witness_sth W2 L Sz R2)
   (not (witness_sth W1 L Sz R2)))

  ;; 5. B10 Proactive threshold witness cosigning (2f+1 >= 3 distinct roster witnesses) & finality:
  ((same_root R R)
   <--
   (witness_cosign _ _ _ R _))
  ((same_root R R)
   <--
   (claimed_finalized _ _ _ R))
  ((same_witness W W)
   <--
   (witness_roster _ W))
  ((valid_witness_cosign W L Sz R)
   <--
   (witness_roster L W)
   (witness_cosign W L Sz R (lit "yes"))
   (not (slashed_witness L W)))
  ((byzantine_witness_equivocation W L Sz R1 R2)
   <--
   (witness_cosign W L Sz R1 _)
   (witness_cosign W L Sz R2 _)
   (not (same_root R1 R2)))
  ((invalid_witness_cosign W L Sz R (lit "unregistered-witness"))
   <--
   (witness_cosign W L Sz R _)
   (not (witness_roster L W)))
  ((invalid_witness_cosign W L Sz R (lit "slashed-witness-cosign"))
   <--
   (witness_cosign W L Sz R _)
   (slashed_witness L W))
  ((invalid_witness_cosign W L Sz R (lit "missing-consistency-proof"))
   <--
   (witness_cosign W L Sz R ConsOk)
   (if (ConsOk) (not (equal? ConsOk "yes"))))
  ((quorum_3_verified Ckpt L Sz R)
   <--
   (claimed_finalized Ckpt L Sz R)
   (valid_witness_cosign W1 L Sz R)
   (valid_witness_cosign W2 L Sz R)
   (valid_witness_cosign W3 L Sz R)
   (not (same_witness W1 W2))
   (not (same_witness W2 W3))
   (not (same_witness W1 W3)))
  ((sub_quorum_finality_violation Ckpt L Sz R)
   <--
   (claimed_finalized Ckpt L Sz R)
   (not (quorum_3_verified Ckpt L Sz R)))
  ((split_world_finality_breach L Sz R1 R2)
   <--
   (quorum_3_verified _ L Sz R1)
   (quorum_3_verified _ L Sz R2)
   (not (same_root R1 R2)))

  ;; 5b. B10c Equivocation slash tombstones & anti-reentry across dynamic epoch reconfigurations:
  ((effectively_slashed L W)
   <--
   (slashed_witness L W))
  ((effectively_slashed L W)
   <--
   (byzantine_witness_equivocation W L _ _ _))
  ((slashed_witness_reentry_violation L Ep W)
   <--
   (next_epoch_roster L Ep W)
   (effectively_slashed L W))

  ;; 5c. B11 MCP / Tool-Sandbox & RPC Schema-Boundary Datalog verification:
  ((mcp_tool_pinned Tool)
   <--
   (mcp_tool_pinned_schema Tool _))
  ((mcp_tool_violation Rel Tool (lit "unpinned-shadow-tool"))
   <--
   (mcp_tool_invoked Rel Tool _ _)
   (not (mcp_tool_pinned Tool)))
  ((mcp_tool_violation Rel Tool (lit "mcp-schema-rug-pull"))
   <--
   (mcp_tool_invoked Rel Tool Obs _)
   (mcp_tool_pinned_schema Tool _)
   (not (mcp_tool_pinned_schema Tool Obs)))
  ((mcp_tool_violation Rel Tool (lit "sandbox-scope-escalation"))
   <--
   (mcp_tool_invoked Rel Tool _ ScopeOk)
   (if (ScopeOk) (not (equal? ScopeOk "yes"))))

  ;; 5d. B12 Controlled Context Distillation anti-amnesia verification:
  ((distillation_amnesia_violation Rel Hash)
   <--
   (context_pinned_constraint Rel Hash)
   (not (distillation_retained Rel Hash)))

  ;; 5e. B13 Federated Multi-Agent Arbitration transitive wait-graph deadlock cycle detection:
  ((wait_reaches Sess A B)
   <--
   (swarm_wait_edge Sess A B))
  ((wait_reaches Sess A C)
   <--
   (wait_reaches Sess A B)
   (swarm_wait_edge Sess B C))
  ((swarm_deadlock_cycle Sess A)
   <--
   (wait_reaches Sess A A))

  ;; 5f. B14 Hermetic Supply-Chain & Reproducible Build Provenance Datalog verification:
  ((same_artifact A A)
   <--
   (build_attestation _ _ A _))
  ((supply_chain_dep_violation Rel Dep (lit "unpinned-slopsquatting-dep"))
   <--
   (release_sbom_dep Rel Dep)
   (not (lockfile_pinned_dep Dep)))
  ((supply_chain_dep_violation Rel Dep (lit "tombstoned-cve-dep"))
   <--
   (release_sbom_dep Rel Dep)
   (cve_tombstone Dep))
  ((reproducible_build_violation Rel (lit "non-hermetic-build"))
   <--
   (build_attestation Rel _ _ Hermetic)
   (if (Hermetic) (not (equal? Hermetic "yes"))))
  ((reproducible_build_violation Rel (lit "builder-artifact-divergence"))
   <--
   (build_attestation Rel _ A1 _)
   (build_attestation Rel _ A2 _)
   (not (same_artifact A1 A2)))

  ;; 5g. B15 Confidential Compute / Hardware TEE Enclave Attestation & Nonce Anti-Replay:
  ((same_release R R)
   <--
   (release_proposal R _ _ _))
  ((same_release R R)
   <--
   (tee_quote_nonce R _))
  ((enclave_attestation_violation Rel (lit "debug-enclave-forbidden"))
   <--
   (enclave_quote Rel _ _ DebugDisabled _)
   (if (DebugDisabled) (not (equal? DebugDisabled "yes"))))
  ((enclave_attestation_violation Rel (lit "tcb-svn-rollback"))
   <--
   (enclave_quote Rel _ _ _ TcbOk)
   (if (TcbOk) (not (equal? TcbOk "yes"))))
  ((enclave_attestation_violation Rel (lit "revoked-tee-platform"))
   <--
   (enclave_quote Rel Plat _ _ _)
   (revoked_tee_platform Plat))
  ((enclave_attestation_violation Rel (lit "missing-expected-enclave-measurement"))
   <--
   (enclave_quote Rel _ _ _ _)
   (not (expected_enclave_measurement Rel _)))
  ((enclave_attestation_violation Rel (lit "enclave-measurement-mismatch"))
   <--
   (expected_enclave_measurement Rel _)
   (enclave_quote Rel _ Meas _ _)
   (not (expected_enclave_measurement Rel Meas)))
  ((enclave_nonce_replay_violation R1 R2 Nonce)
   <--
   (tee_quote_nonce R1 Nonce)
   (tee_quote_nonce R2 Nonce)
   (not (same_release R1 R2)))

  ;; 5h. B16 Zero-Downtime AEAD Key Rotation & Cryptographic Erasure (Crypto-Shredding):
  ((key_rotation_write_violation Rel Tenant Ep (lit "unregistered-tenant-key-epoch"))
   <--
   (release_aead_write Rel Tenant Ep)
   (not (tenant_active_key_epoch Tenant _)))
  ((key_rotation_write_violation Rel Tenant Ep (lit "stale-write-epoch"))
   <--
   (release_aead_write Rel Tenant Ep)
   (tenant_active_key_epoch Tenant _)
   (not (tenant_active_key_epoch Tenant Ep)))
  ((key_rotation_write_violation Rel Tenant Ep (lit "write-to-shredded-epoch"))
   <--
   (release_aead_write Rel Tenant Ep)
   (shredded_key_epoch Tenant Ep))
  ((crypto_shred_read_violation Rel Tenant Ep (lit "read-shredded-key-epoch"))
   <--
   (release_aead_read Rel Tenant Ep _)
   (shredded_key_epoch Tenant Ep))
  ((crypto_shred_read_violation Rel Tenant Ep (lit "rewrap-digest-mutated"))
   <--
   (release_aead_read Rel Tenant Ep DigOk)
   (if (DigOk) (not (equal? DigOk "yes"))))

  ;; 5i. B17 Post-Quantum Hybrid Cryptographic Agility, Anti-Downgrade & OTS Leaf Anti-Reuse:
  ((same_release R R)
   <--
   (pq_ots_leaf_use R _ _))
  ((pq_agility_violation Rel Suite (lit "algorithm-downgrade-refused"))
   <--
   (release_pq_envelope Rel Suite _ _ _)
   (not (pq_allowed_suite Suite)))
  ((pq_agility_violation Rel Suite (lit "deprecated-suite-refused"))
   <--
   (release_pq_envelope Rel Suite _ _ _)
   (pq_deprecated_suite Suite))
  ((pq_agility_violation Rel Suite (lit "classical-leg-failed"))
   <--
   (release_pq_envelope Rel Suite ClassicalOk _ _)
   (if (ClassicalOk) (not (equal? ClassicalOk "yes"))))
  ((pq_agility_violation Rel Suite (lit "pq-leg-failed"))
   <--
   (release_pq_envelope Rel Suite _ PqOk _)
   (if (PqOk) (not (equal? PqOk "yes"))))
  ((pq_agility_violation Rel Suite (lit "domain-separation-mismatch"))
   <--
   (release_pq_envelope Rel Suite _ _ DomainOk)
   (if (DomainOk) (not (equal? DomainOk "yes"))))
  ((pq_ots_reuse_violation R1 R2 Signer Leaf)
   <--
   (pq_ots_leaf_use R1 Signer Leaf)
   (pq_ots_leaf_use R2 Signer Leaf)
   (not (same_release R1 R2)))

  ;; 5j. B18 Zero-Knowledge Selective-Disclosure Compliance, Anti-Over-Disclosure & Nullifier Anti-Replay:
  ((same_release R R)
   <--
   (release_zk_proof R _ _ _ _))
  ((zk_disclosure_violation Rel Field (lit "over-disclosure-of-secret-field"))
   <--
   (release_zk_disclosed_field Rel Field)
   (zk_forbidden_secret_field Field))
  ((zk_disclosure_violation Rel Req (lit "missing-required-public-field"))
   <--
   (release_zk_proof Rel _ _ _ _)
   (zk_required_public_field Req)
   (not (release_zk_disclosed_field Rel Req)))
  ((zk_disclosure_violation Rel Prover (lit "commitment-root-mismatch"))
   <--
   (release_zk_proof Rel Prover RootOk _ _)
   (if (RootOk) (not (equal? RootOk "yes"))))
  ((zk_disclosure_violation Rel Prover (lit "zk-sigma-proof-invalid"))
   <--
   (release_zk_proof Rel Prover _ SigmaOk _)
   (if (SigmaOk) (not (equal? SigmaOk "yes"))))
  ((zk_nullifier_replay_violation R1 R2 Nullifier)
   <--
   (release_zk_proof R1 _ _ _ Nullifier)
   (release_zk_proof R2 _ _ _ Nullifier)
   (not (same_release R1 R2)))

  ;; 5k. B19 Cross-Region Sovereign Data-Residency, LLM Inference Geo-Fencing & Cross-Border Permits:
  ((same_region R R)
   <--
   (release_geo_placement _ R _ _ _))
  ((same_region R R)
   <--
   (release_geo_placement _ _ R _ _))
  ((valid_geo_permit Rel Src Dst)
   <--
   (geo_transfer_permit Rel Src Dst (lit "yes")))
  ((geo_residency_violation Rel Dst (lit "disallowed-target-region"))
   <--
   (release_geo_placement Rel _ Dst _ _)
   (not (geo_allowed_region Dst)))
  ((geo_residency_violation Rel Dst (lit "sanctioned-target-region"))
   <--
   (release_geo_placement Rel _ Dst _ _)
   (geo_sanctioned_region Dst))
  ((geo_residency_violation Rel Inf (lit "inference-residency-escape"))
   <--
   (release_geo_placement Rel _ _ Inf _)
   (not (geo_allowed_region Inf)))
  ((geo_residency_violation Rel Inf (lit "sanctioned-inference-region"))
   <--
   (release_geo_placement Rel _ _ Inf _)
   (geo_sanctioned_region Inf))
  ((geo_residency_violation Rel Dst (lit "region-attestation-invalid"))
   <--
   (release_geo_placement Rel _ Dst _ AttOk)
   (if (AttOk) (not (equal? AttOk "yes"))))
  ((geo_cross_border_violation Rel Src Dst (lit "unapproved-cross-border-egress"))
   <--
   (release_geo_placement Rel Src Dst _ _)
   (not (same_region Src Dst))
   (not (valid_geo_permit Rel Src Dst)))

  ;; 5l. B20 Multi-Org Federated Reciprocity, Member Revocation & Dispute-Freeze Preemption:
  ((fed_reciprocity_violation Rel Same (lit "self-reciprocity-spoof"))
   <--
   (release_fed_reciprocity Rel _ Same Same _))
  ((fed_reciprocity_violation Rel Treaty (lit "unratified-federation-treaty"))
   <--
   (release_fed_reciprocity Rel Treaty _ _ _)
   (not (fed_ratified_treaty Treaty)))
  ((fed_reciprocity_violation Rel Origin (lit "revoked-origin-org"))
   <--
   (release_fed_reciprocity Rel _ Origin _ _)
   (fed_revoked_org Origin))
  ((fed_reciprocity_violation Rel Target (lit "revoked-target-org"))
   <--
   (release_fed_reciprocity Rel _ _ Target _)
   (fed_revoked_org Target))
  ((fed_reciprocity_violation Rel Treaty (lit "unilateral-countersignature"))
   <--
   (release_fed_reciprocity Rel Treaty _ _ BilatOk)
   (if (BilatOk) (not (equal? BilatOk "yes"))))
  ((fed_dispute_freeze_violation Rel Treaty)
   <--
   (release_fed_reciprocity Rel Treaty _ _ _)
   (fed_dispute_freeze Treaty))

  ;; 5m. B21 Deterministic Model-Weight Pinning, LoRA Adapter Allowlist & Reproducible Inference:
  ((model_adapter_ok (lit "none"))
   <--
   (release_model_inference _ _ _ (lit "none") _))
  ((model_adapter_ok Adapter)
   <--
   (model_approved_adapter Adapter))
  ((model_weight_violation Rel Obs (lit "unpinned-base-weight"))
   <--
   (release_model_inference Rel Model Obs _ _)
   (not (model_pinned_weight Model Obs)))
  ((model_weight_violation Rel Model (lit "revoked-model-id"))
   <--
   (release_model_inference Rel Model _ _ _)
   (model_revoked_id Model))
  ((model_weight_violation Rel Model (lit "non-deterministic-sampling"))
   <--
   (release_model_inference Rel Model _ _ DetOk)
   (if (DetOk) (not (equal? DetOk "yes"))))
  ((model_adapter_violation Rel Adapter)
   <--
   (release_model_inference Rel _ _ Adapter _)
   (not (model_adapter_ok Adapter)))

  ;; 6. Cross-pillar B1/B3/B5/B6/B8/B9/B10/B10c/B11/B12/B13/B14/B15/B16/B17/B18/B19/B20/B21 release disqualification & clean admission:
  ((release_finality_satisfied Rel Ckpt)
   <--
   (release_proposal Rel _ _ Log)
   (release_requires_finality Rel Ckpt)
   (quorum_3_verified Ckpt Log _ _))
  ((release_disqualified Rel (lit "empty-author-or-approver"))
   <--
   (release_proposal Rel Author Approver _)
   (if (Author Approver) (or (equal? Author "") (equal? Approver ""))))
  ((release_disqualified Rel (lit "sod-self-approval"))
   <--
   (release_proposal Rel Same Same _))
  ((release_disqualified Rel (lit "revoked-delegation-chain"))
   <--
   (release_proposal Rel Author _ _)
   (effectively_revoked Author))
  ((release_disqualified Rel (lit "poisoned-supporting-belief"))
   <--
   (release_proposal Rel _ _ _)
   (release_uses_belief Rel B)
   (belief_poisoned B))
  ((release_disqualified Rel (lit "coordinator-equivocated"))
   <--
   (release_proposal Rel _ _ Log)
   (equivocation_violation Log _ _ _))
  ((release_disqualified Rel (lit "post-pivot-rollback-violation"))
   <--
   (release_proposal Rel _ _ _)
   (saga_pivot_crossed Rel)
   (saga_rollback_attempted Rel))
  ((release_disqualified Rel (lit "unfinalized-quorum-checkpoint"))
   <--
   (release_proposal Rel _ _ _)
   (release_requires_finality Rel Ckpt)
   (not (release_finality_satisfied Rel Ckpt)))
  ((release_disqualified Rel (lit "split-world-finality-breach"))
   <--
   (release_proposal Rel _ _ Log)
   (split_world_finality_breach Log _ _ _))
  ((release_disqualified Rel (lit "slashed-witness-reentry"))
   <--
   (release_proposal Rel _ _ Log)
   (slashed_witness_reentry_violation Log _ _))
  ((release_disqualified Rel (lit "mcp-tool-boundary-violation"))
   <--
   (release_proposal Rel _ _ _)
   (mcp_tool_violation Rel _ _))
  ((release_disqualified Rel (lit "distillation-pinned-amnesia"))
   <--
   (release_proposal Rel _ _ _)
   (distillation_amnesia_violation Rel _))
  ((release_disqualified Rel (lit "swarm-deadlock-cycle"))
   <--
   (release_proposal Rel _ _ _)
   (swarm_session_release Rel Sess)
   (swarm_deadlock_cycle Sess _))
  ((release_disqualified Rel (lit "supply-chain-dep-violation"))
   <--
   (release_proposal Rel _ _ _)
   (supply_chain_dep_violation Rel _ _))
  ((release_disqualified Rel (lit "reproducible-build-violation"))
   <--
   (release_proposal Rel _ _ _)
   (reproducible_build_violation Rel _))
  ((release_disqualified Rel (lit "enclave-attestation-violation"))
   <--
   (release_proposal Rel _ _ _)
   (enclave_attestation_violation Rel _))
  ((release_disqualified Rel (lit "enclave-nonce-replay"))
   <--
   (release_proposal Rel _ _ _)
   (enclave_nonce_replay_violation Rel _ _))
  ((release_disqualified Rel (lit "key-rotation-write-violation"))
   <--
   (release_proposal Rel _ _ _)
   (key_rotation_write_violation Rel _ _ _))
  ((release_disqualified Rel (lit "crypto-shred-or-rewrap-violation"))
   <--
   (release_proposal Rel _ _ _)
   (crypto_shred_read_violation Rel _ _ _))
  ((release_disqualified Rel (lit "pq-hybrid-agility-violation"))
   <--
   (release_proposal Rel _ _ _)
   (pq_agility_violation Rel _ _))
  ((release_disqualified Rel (lit "pq-ots-leaf-reuse"))
   <--
   (release_proposal Rel _ _ _)
   (pq_ots_reuse_violation Rel _ _ _))
  ((release_disqualified Rel (lit "zk-selective-disclosure-violation"))
   <--
   (release_proposal Rel _ _ _)
   (zk_disclosure_violation Rel _ _))
  ((release_disqualified Rel (lit "zk-nullifier-replay"))
   <--
   (release_proposal Rel _ _ _)
   (zk_nullifier_replay_violation Rel _ _))
  ((release_disqualified Rel (lit "geo-residency-violation"))
   <--
   (release_proposal Rel _ _ _)
   (geo_residency_violation Rel _ _))
  ((release_disqualified Rel (lit "unapproved-cross-border-egress"))
   <--
   (release_proposal Rel _ _ _)
   (geo_cross_border_violation Rel _ _ _))
  ((release_disqualified Rel (lit "federated-reciprocity-violation"))
   <--
   (release_proposal Rel _ _ _)
   (fed_reciprocity_violation Rel _ _))
  ((release_disqualified Rel (lit "federated-dispute-freeze"))
   <--
   (release_proposal Rel _ _ _)
   (fed_dispute_freeze_violation Rel _))
  ((release_disqualified Rel (lit "model-weight-or-sampling-violation"))
   <--
   (release_proposal Rel _ _ _)
   (model_weight_violation Rel _ _))
  ((release_disqualified Rel (lit "unauthorized-lora-adapter"))
   <--
   (release_proposal Rel _ _ _)
   (model_adapter_violation Rel _))
  ((release_admitted Rel)
   <--
   (release_proposal Rel _ _ _)
   (not (release_disqualified Rel _)))

  (bounds 4096 4096 4096))

(def DurableGovernanceMetaAuditDeclaration (make-durable-governance-meta-audit-program))
(def DurableGovernanceMetaAuditProgram (rule-module-program DurableGovernanceMetaAuditDeclaration))

(def (reason-durable-governance-meta-audit replacements)
  (run-governance-ascent-program
    DurableGovernanceMetaAuditProgram
    DurableGovernanceMetaAuditDeclaration
    "durable-governance-meta-audit"
    replacements))
