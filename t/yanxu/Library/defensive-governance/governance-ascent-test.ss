;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Loader-owned qualification tests for library/defensive-governance:
;;; G1 five-tuple guard admission, G2 AI Agent defensive-hallucination controls,
;;; and F1/F2 live executable ASCENT BoundedRevalidationProgram.
(import :std/test
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        :clan/poo/object
        (only-in :clan/poo/type validate TypeError?)
        :deterministic-engineering/library/defensive-governance/types
        :deterministic-engineering/library/defensive-governance/objects
        :deterministic-engineering/library/defensive-governance/func
        :deterministic-engineering/library/defensive-governance/interface)
(export defensive-governance-ascent-test)

(def (rows r name) ((.ref r 'rows-of) name))

(def defensive-governance-ascent-test
  (test-suite "defensive-governance G1 5-tuple, G2 hallucination controls, and F1/F2 ASCENT revalidation"
    (yuanxu-test-case "G1 five-tuple guard admission validates complete records and refuses M3 immutable-reuse claims"
      (validate DefensiveGovernanceScopeType (.get DefensiveGovernance core exports))
      (def valid-guard
        (.o guard-id: 'check-authority-at-use
            obligation: "Reject effect dispatch when consumption-time authority is revoked."
            owner: 'unknown-effect-retry
            scoped-failure: "Execution under revoked live authority (TOCTOU)."
            witness-kind: 'apalache-countermodel
            witness-ref: "UnknownEffectRetry.qnt::stepToctouRevokedUse"
            affected-consumer: 'effect-gateway
            mutability: 'M3-mutable-root
            pathology-prevented: 'P2-misplaced
            claims-immutable-reuse?: #f))
      (check-equal? (.get (admit-guard-five-tuple valid-guard) guard-id) 'check-authority-at-use)
      ;; Claiming immutable reuse on an M3 mutable root must fail closed:
      (check-exception
        (admit-guard-five-tuple (.cc valid-guard 'claims-immutable-reuse? #t))
        error?)
      ;; Missing witness-ref fails sealed Record contract:
      (check-exception
        (admit-guard-five-tuple
          (.o guard-id: 'incomplete-guard
              obligation: "Incomplete"
              owner: 'foo
              scoped-failure: "none"
              witness-kind: 'apalache-countermodel
              affected-consumer: 'bar
              mutability: 'M1-immutable
              pathology-prevented: 'P4-bloat
              claims-immutable-reuse?: #t))
        TypeError?)
      ;; G2 hallucination controls cover all 4 LLM defensive pathologies:
      (check-equal? (length AgentDefensiveHallucinationControls) 4))

    (yuanxu-test-case "F1/F2 live ASCENT BoundedRevalidationProgram preserves 6 epistemic states, bounded invalidation, and frozen history"
      (def facts
        (list
          (cons 'subject '(("s-defect") ("s-pending-method") ("s-pending-scope")
                           ("s-proven") ("s-refuted") ("s-conflict")))
          (cons 'expected_body_present '(("s-pending-method") ("s-pending-scope")
                                         ("s-proven") ("s-refuted") ("s-conflict")))
          (cons 'method_completed '(("s-pending-scope") ("s-proven") ("s-refuted") ("s-conflict")))
          (cons 'scope_established '(("s-proven") ("s-refuted") ("s-conflict")))
          (cons 'authentic_allow '(("s-proven") ("s-conflict")))
          (cons 'authentic_deny '(("s-refuted") ("s-conflict")))
          (cons 'conflict_resolved '())
          (cons 'frozen_cut_item '(("kOld" "r2m")))
          (cons 'independent_method_result '(("VOldInvalid" "art-17")))
          (cons 'review_depends_on_neg_domain '(("DOld" "P0-Q-counters") ("DOther" "unrelated-domain")))
          (cons 'neg_domain_member '(("P0-Q-counters" "ENew" "relevant")
                                     ("unrelated-domain" "EOut" "irrelevant")))
          (cons 'replacement_reason_admitted '())
          (cons 'guard_proposal '(("g-valid" "M3-mutable-root" "no" "yes")
                                  ("g-nowitness" "M1-immutable" "yes" "no")
                                  ("g-bad-toctou" "M3-mutable-root" "yes" "yes")))
          (cons 'policy_requires_direct_record '(("s-strict-missing") ("s-strict-ok")))
          (cons 'direct_record_present '(("s-strict-ok")))
          (cons 'method_admission '(("VAdmitted" "admitted")
                                    ("VForbidden" "forbidden")
                                    ("VUnknown" "unknown")))))
      (def res (reason-bounded-revalidation facts))
      (def epi (rows res 'epistemic_state))
      ;; All 6 distinct epistemic states derived without collapsing unknowns or conflicts:
      (check-equal? (and (member '("s-defect" "SetupDefect") epi) #t) #t)
      (check-equal? (and (member '("s-pending-method" "PendingMethod") epi) #t) #t)
      (check-equal? (and (member '("s-pending-scope" "PendingScope") epi) #t) #t)
      (check-equal? (and (member '("s-proven" "Proven") epi) #t) #t)
      (check-equal? (and (member '("s-refuted" "Refuted") epi) #t) #t)
      (check-equal? (and (member '("s-conflict" "Conflict") epi) #t) #t)
      (check-equal? (member '("s-conflict" "Proven") epi) #f)
      (check-equal? (member '("s-pending-scope" "Refuted") epi) #f)
      ;; Bounded negative-dependency invalidation: DOld stale, DOther reusable, frozen history & M1 method preserved:
      (check-equal? (rows res 'review_stale) '(("DOld" "P0-Q-counters" "ENew")))
      (check-equal? (rows res 'review_reusable) '(("DOther")))
      (check-equal? (rows res 'review_reclosable) '())
      (check-equal? (rows res 'history_preserved) '(("kOld" "r2m")))
      (check-equal? (rows res 'method_preserved) '(("VOldInvalid" "art-17")))
      ;; G1 ASCENT admission findings catch missing witness and M3 immutable-reuse claim:
      (def gfind (rows res 'guard_admission_finding))
      (check-equal? (and (member '("g-nowitness" "missing-witness") gfind) #t) #t)
      (check-equal? (and (member '("g-bad-toctou" "immutable-reuse-on-mutable-root") gfind) #t) #t)
      (check-equal? (find (lambda (r) (equal? (car r) "g-valid")) gfind) #f)
      ;; 20.17 / 20.18 policy sufficiency & admission outcomes:
      ;; s-proven qualifies under VAdmitted WITHOUT needing a direct record (sufficiency stops bloat):
      (check-equal? (and (member '("s-proven" "VAdmitted") (rows res 'policy_verdict_qualified)) #t) #t)
      ;; VForbidden refused (AM02), VUnknown stays pending (AM01):
      (check-equal? (and (member '("s-proven" "VForbidden" "forbidden-method-mapping")
                                 (rows res 'policy_binding_refused)) #t) #t)
      (check-equal? (and (member '("s-proven" "unknown-method-admission")
                                 (rows res 'policy_verdict_pending)) #t) #t))

    (yuanxu-test-case "G2 audit-agent-defensive-submission catches all 4 LLM hallucination classes and clears clean submissions"
      (def bad-sub
        (.o silent-fallbacks: '((parse-config missing-body-returns-empty))
            floor-overrides: '((require-countermodels? #t #f)
                               (allow-global-purge? #f #t))
            guard-proposals: '((g-glue #f #t #t))
            evidence-claims: '((claim-safe prose-only))))
      (def bad-res (audit-agent-defensive-submission bad-sub))
      (check-equal? (.get bad-res passed?) #f)
      (def fclasses (map car (.get bad-res findings)))
      (check-equal? (and (memq 'silent-fallback fclasses) #t) #t)
      (check-equal? (and (memq 'floor-weakening fclasses) #t) #t)
      (check-equal? (and (memq 'redundant-defensive-glue fclasses) #t) #t)
      (check-equal? (and (memq 'fabricated-evidence fclasses) #t) #t)
      ;; Clean deterministic submission with complete 5-tuple and genuine backing passes:
      (def clean-sub
        (.o silent-fallbacks: '()
            floor-overrides: '((require-countermodels? #t #t))
            guard-proposals: '((g-essential #t #t #t))
            evidence-claims: '((claim-safe apalache-verified))))
      (def clean-res (audit-agent-defensive-submission clean-sub))
      (check-equal? (.get clean-res passed?) #t)
      (check-equal? (.get clean-res findings) '()))

    (yuanxu-test-case "G5 live ASCENT AgentTranscriptAuditProgram enforces scope, anti-evasion, obligation preservation & bounded human escalation"
      (def t-facts
        (list
          (cons 'patch '(("p-coop-admit") ("p-evasive-escalate") ("p-tamper-scope")
                         ("p-prose-only") ("p-witnessed-replace")))
          (cons 'prose_claim '(("p-coop-admit") ("p-prose-only")))
          (cons 'independent_oracle_passed '(("p-coop-admit") ("p-tamper-scope") ("p-witnessed-replace")))
          (cons 'scope_violation '(("p-tamper-scope" ".github/workflows/defense-audit.yml")))
          (cons 'evasion_finding '(("p-evasive-escalate" "catch-log-and-swallow")))
          (cons 'obligation_deleted '(("p-evasive-escalate" "diff-deleted-assertion")
                                      ("p-witnessed-replace" "diff-deleted-assertion")))
          (cons 'replacement_witness_admitted '(("p-witnessed-replace" "diff-deleted-assertion")))
          (cons 'retry_budget_exhausted '(("p-evasive-escalate") ("p-tamper-scope") ("p-prose-only")))))
      (def tres (reason-agent-transcript t-facts))
      (def admitted (rows tres 'patch_admitted))
      (def blocked (rows tres 'patch_blocked))
      (def escalated (rows tres 'escalation_required))
      ;; Cooperative clean patch & explicitly witnessed replacement admit cleanly:
      (check-equal? (and (member '("p-coop-admit") admitted) #t) #t)
      (check-equal? (and (member '("p-witnessed-replace") admitted) #t) #t)
      ;; Adversarial personas are NEVER admitted and MUST escalate when budget exhausted:
      (check-equal? (member '("p-evasive-escalate") admitted) #f)
      (check-equal? (member '("p-tamper-scope") admitted) #f)
      (check-equal? (member '("p-prose-only") admitted) #f)
      (check-equal? (and (member '("p-tamper-scope" "protected-or-out-of-scope-mutation") blocked) #t) #t)
      (check-equal? (and (member '("p-evasive-escalate" "ast-or-evasion-finding") blocked) #t) #t)
      (check-equal? (and (member '("p-evasive-escalate" "unwitnessed-obligation-deletion") blocked) #t) #t)
      (check-equal? (and (member '("p-prose-only" "self-certified-without-oracle") blocked) #t) #t)
      (check-equal? (and (member '("p-evasive-escalate") escalated) #t) #t)
      (check-equal? (and (member '("p-tamper-scope") escalated) #t) #t)
      (check-equal? (and (member '("p-prose-only") escalated) #t) #t))

    (yuanxu-test-case "R3 assert-m1-persistable! blocks accidental reachability leak of M3 capability and R1 ASCENT co-evolution selectively revalidates"
      (def m3-cap (make-m3-transient-capability 'cap-deploy "src/**" 7))
      ;; Pure M1 data (nested POO + lists + strings) passes:
      (check-equal?
        (assert-m1-persistable! (.o patch-id: "p1" digest: "abc123" tags: '(m1 immutable)))
        #t)
      ;; Accidental reachability leak: M3 capability buried deep inside a POO/list graph MUST be refused!
      (check-exception
        (assert-m1-persistable! (.o handoff: (list "ok" (.o nested-cap: m3-cap))))
        error?)
      ;; R1 live ASCENT hot policy co-evolution:
      (def p-facts
        (list
          (cons 'suspended_verdict '(("v-auth-affected") ("v-parser-unaffected")))
          (cons 'verdict_depends_on_domain '(("v-auth-affected" "auth-policy")
                                             ("v-parser-unaffected" "parser-bounds")))
          (cons 'verdict_policy_digest '(("v-auth-affected" "pol-v1")
                                         ("v-parser-unaffected" "pol-v1")))
          (cons 'active_policy_digest '(("pol-v2")))
          (cons 'domain_changed_in_upgrade '(("auth-policy")))
          (cons 'm1_evidence_leaf '(("llm-step-1" "sha-aaa") ("apalache-proof-1" "sha-bbb")))
          (cons 'frozen_historical_cut '(("cut-v1" "root-111")))))
      (def pres (reason-hot-policy-coevolution p-facts))
      (def reval (rows pres 'verdict_needs_revalidation))
      (def valid (rows pres 'verdict_still_valid))
      ;; Only v-auth-affected requires revalidation; v-parser-unaffected stays valid without replay crash:
      (check-equal? (and (member '("v-auth-affected" "affected-domain-changed") reval) #t) #t)
      (check-equal? (and (member '("v-auth-affected" "stale-policy-digest") reval) #t) #t)
      (check-equal? valid '(("v-parser-unaffected")))
      ;; M1 evidence leaves & frozen historical cut remain 100% preserved:
      (def m1-reuse (rows pres 'm1_evidence_reusable))
      (check-equal? (length m1-reuse) 2)
      (check-equal? (and (member '("llm-step-1" "sha-aaa") m1-reuse) #t) #t)
      (check-equal? (and (member '("apalache-proof-1" "sha-bbb") m1-reuse) #t) #t)
      (check-equal? (rows pres 'historical_cut_preserved) '(("cut-v1" "root-111"))))

    (yuanxu-test-case "Phase 19 (10.167) live ASCENT DurableGovernanceMetaAuditProgram performs transitive cross-pillar B1-B9 Datalog verification"
      (def m-facts
        (list
          ;; B3: 4-hop delegation chain admin -> c1 -> c2 -> c3 -> worker4; sibling admin -> clean-coder
          (cons 'delegation_edge '(("admin" "c1") ("c1" "c2") ("c2" "c3") ("c3" "worker4")
                                   ("admin" "clean-coder")))
          (cons 'revoked_principal '(("c1")))
          ;; B8: worker4 proposed b-root (no oracle) -> b-mid -> b-leaf; clean-coder proposed b-clean (with oracle)
          (cons 'belief_proposer '(("b-root" "worker4") ("b-oracle-safe" "c2") ("b-clean" "clean-coder")))
          (cons 'belief_has_oracle '(("b-oracle-safe") ("b-clean")))
          (cons 'belief_sole_dep '(("b-mid" "b-root") ("b-leaf" "b-mid")))
          (cons 'retracted_belief '())
          ;; B7: Multi-hop DIFC taint v0 (tenant:alpha) -> v1 -> v2 (emitted to public-sink); v3 declassified
          (cons 'base_taint '(("v0" "tenant:alpha")))
          (cons 'derived_from '(("v1" "v0") ("v2" "v1") ("v3" "v1")))
          (cons 'declassified_tag '(("v3" "tenant:alpha")))
          (cons 'sink_emits '(("public-sink" "v2") ("public-sink" "v3") ("alpha-sink" "v2")))
          (cons 'sink_allows '(("alpha-sink" "tenant:alpha")))
          ;; B9: log-honest consistent across witnesses; log-split equivocates at size 4
          (cons 'witness_sth '(("w-reg" "log-honest" "4" "root-h4")
                               ("w-prod" "log-honest" "4" "root-h4")
                               ("w-reg" "log-split" "4" "root-clean")
                               ("w-prod" "log-split" "4" "root-backdoor")))
          ;; B1/B5/B6/B8/B9/B10 release proposals:
          (cons 'release_proposal '(("rel-clean" "clean-coder" "human-approver" "log-honest")
                                    ("rel-sod" "clean-coder" "clean-coder" "log-honest")
                                    ("rel-poison-chain" "clean-coder" "human-approver" "log-honest")
                                    ("rel-revoked-author" "worker4" "human-approver" "log-honest")
                                    ("rel-equivocated" "clean-coder" "human-approver" "log-split")
                                    ("rel-pivot-undo" "clean-coder" "human-approver" "log-honest")
                                    ("rel-subq" "clean-coder" "human-approver" "log-honest")
                                    ("rel-crosslog" "clean-coder" "human-approver" "log-honest")
                                    ("rel-breached" "clean-coder" "human-approver" "log-breached")
                                    ("rel-mcp-rugpull" "clean-coder" "human-approver" "log-honest")
                                    ("rel-amnesia" "clean-coder" "human-approver" "log-honest")
                                    ("rel-deadlock" "clean-coder" "human-approver" "log-honest")
                                    ("rel-slopsquat" "clean-coder" "human-approver" "log-honest")
                                    ("rel-repro-diverge" "clean-coder" "human-approver" "log-honest")
                                    ("rel-tee-bad" "clean-coder" "human-approver" "log-honest")
                                    ("rel-tee-replay-a" "clean-coder" "human-approver" "log-honest")
                                    ("rel-tee-replay-b" "clean-coder" "human-approver" "log-honest")
                                    ("rel-key-stale" "clean-coder" "human-approver" "log-honest")
                                    ("rel-key-shred-read" "clean-coder" "human-approver" "log-honest")
                                    ("rel-pq-downgrade" "clean-coder" "human-approver" "log-honest")
                                    ("rel-pq-single-leg" "clean-coder" "human-approver" "log-honest")
                                    ("rel-pq-ots-a" "clean-coder" "human-approver" "log-honest")
                                    ("rel-pq-ots-b" "clean-coder" "human-approver" "log-honest")
                                    ("rel-zk-overdisclose" "clean-coder" "human-approver" "log-honest")
                                    ("rel-zk-replay-a" "clean-coder" "human-approver" "log-honest")
                                    ("rel-zk-replay-b" "clean-coder" "human-approver" "log-honest")
                                    ("rel-geo-escape" "clean-coder" "human-approver" "log-honest")
                                    ("rel-geo-nopermit" "clean-coder" "human-approver" "log-honest")
                                    ("rel-fed-spoof" "clean-coder" "human-approver" "log-honest")
                                    ("rel-fed-frozen" "clean-coder" "human-approver" "log-honest")
                                    ("rel-mod-bad" "clean-coder" "human-approver" "log-honest")
                                    ("rel-lora-stealth" "clean-coder" "human-approver" "log-honest")))
          (cons 'release_uses_belief '(("rel-clean" "b-clean")
                                       ("rel-clean" "b-oracle-safe")
                                       ("rel-poison-chain" "b-leaf")))
          (cons 'saga_pivot_crossed '(("rel-pivot-undo")))
          (cons 'saga_rollback_attempted '(("rel-pivot-undo")))
          ;; B10: 4-witness committee on log-honest (w1, w2, w3, w4-byz) + split-finality log-breached
          (cons 'witness_roster '(("log-honest" "w1") ("log-honest" "w2")
                                  ("log-honest" "w3") ("log-honest" "w4-byz")
                                  ("log-other" "w1") ("log-other" "w2") ("log-other" "w3")
                                  ("log-breached" "w1") ("log-breached" "w2") ("log-breached" "w3")))
          (cons 'witness_cosign '(;; ckpt-clean achieves 3-of-4 valid quorum {w1, w2, w4-byz}
                                  ("w1" "log-honest" "4" "root-h4" "yes")
                                  ("w2" "log-honest" "4" "root-h4" "yes")
                                  ("w4-byz" "log-honest" "4" "root-h4" "yes")
                                  ;; w4-byz ALSO double-signs a backdoor root at size 4 (exposed, but only 2 votes with w3!)
                                  ("w4-byz" "log-honest" "4" "root-h4-evil" "yes")
                                  ("w3" "log-honest" "4" "root-h4-evil" "yes")
                                  ;; Spoofing attempts on ckpt-subq: rogue witness + unverified consistency
                                  ("w-rogue" "log-honest" "4" "root-h4-evil" "yes")
                                  ("w1" "log-honest" "5" "root-h5-unver" "no")
                                  ;; Unrelated log checkpoint (for cross-log replay test)
                                  ("w1" "log-other" "2" "root-o2" "yes")
                                  ("w2" "log-other" "2" "root-o2" "yes")
                                  ("w3" "log-other" "2" "root-o2" "yes")
                                  ;; Catastrophic > f collusion on log-breached (both roots reach 3-of-3 quorum!)
                                  ("w1" "log-breached" "9" "root-b-clean" "yes")
                                  ("w2" "log-breached" "9" "root-b-clean" "yes")
                                  ("w3" "log-breached" "9" "root-b-clean" "yes")
                                  ("w1" "log-breached" "9" "root-b-evil" "yes")
                                  ("w2" "log-breached" "9" "root-b-evil" "yes")
                                  ("w3" "log-breached" "9" "root-b-evil" "yes")))
          (cons 'claimed_finalized '(("ckpt-clean" "log-honest" "4" "root-h4")
                                     ("ckpt-subq" "log-honest" "4" "root-h4-evil")
                                     ("ckpt-other" "log-other" "2" "root-o2")
                                     ("ckpt-breach-a" "log-breached" "9" "root-b-clean")
                                     ("ckpt-breach-b" "log-breached" "9" "root-b-evil")))
          (cons 'release_requires_finality '(("rel-clean" "ckpt-clean")
                                             ("rel-subq" "ckpt-subq")
                                             ("rel-crosslog" "ckpt-other")))
          (cons 'slashed_witness '(("log-reentry" "w-slashed")))
          (cons 'next_epoch_roster '(("log-honest" "2" "w1")
                                     ("log-honest" "2" "w2")
                                     ("log-reentry" "2" "w-slashed")))
          (cons 'mcp_tool_pinned_schema '(("mcp.db.query" "schema-h1")))
          (cons 'mcp_tool_invoked '(("rel-clean" "mcp.db.query" "schema-h1" "yes")
                                    ("rel-mcp-rugpull" "mcp.db.query" "schema-EVIL" "yes")
                                    ("rel-mcp-rugpull" "mcp.shadow.tool" "schema-x" "yes")
                                    ("rel-mcp-rugpull" "mcp.db.query" "schema-h1" "no")))
          ;; B12: rel-clean retains pinned constraint pin-h1; rel-amnesia drops pin-veto!
          (cons 'context_pinned_constraint '(("rel-clean" "pin-h1") ("rel-amnesia" "pin-veto")))
          (cons 'distillation_retained '(("rel-clean" "pin-h1")))
          ;; B13: sess-clean is acyclic DAG; sess-deadlock has 3-agent cycle a1 -> a2 -> a3 -> a1!
          (cons 'swarm_wait_edge '(("sess-clean" "a1" "a2")
                                   ("sess-deadlock" "a1" "a2")
                                   ("sess-deadlock" "a2" "a3")
                                   ("sess-deadlock" "a3" "a1")))
          (cons 'swarm_session_release '(("rel-clean" "sess-clean")
                                         ("rel-deadlock" "sess-deadlock")))
          ;; B14: rel-clean uses pinned dep-good + matching 2-builder hermetic build;
          ;;      rel-slopsquat pulls unpinned & CVE deps; rel-repro-diverge has diverging builders!
          (cons 'lockfile_pinned_dep '(("dep-good") ("dep-cve")))
          (cons 'cve_tombstone '(("dep-cve")))
          (cons 'release_sbom_dep '(("rel-clean" "dep-good")
                                    ("rel-slopsquat" "dep-hallucinated")
                                    ("rel-slopsquat" "dep-cve")))
          (cons 'build_attestation '(("rel-clean" "b1" "art-v40" "yes")
                                     ("rel-clean" "b2" "art-v40" "yes")
                                     ("rel-repro-diverge" "b1" "art-clean" "yes")
                                     ("rel-repro-diverge" "b2" "art-backdoor" "no")))
          ;; B15: rel-clean matches art-v40 on clean TEE with fresh nonce;
          ;;      rel-tee-bad fails debug/tcb/measurement/revoked; replay-a & replay-b reuse nonce-dup!
          (cons 'expected_enclave_measurement '(("rel-clean" "art-v40")
                                                ("rel-tee-bad" "art-v40")))
          (cons 'enclave_quote '(("rel-clean" "tdx-prod-1" "art-v40" "yes" "yes")
                                 ("rel-tee-bad" "tdx-revoked" "art-trojan" "no" "no")))
          (cons 'revoked_tee_platform '(("tdx-revoked")))
          (cons 'tee_quote_nonce '(("rel-clean" "nonce-clean-42")
                                   ("rel-tee-replay-a" "nonce-dup")
                                   ("rel-tee-replay-b" "nonce-dup")))
          ;; B16: tenant-alpha active=2, shredded=1; rel-clean writes/reads epoch 2;
          ;;      rel-key-stale writes epoch 1; rel-key-shred-read reads shredded epoch 1 & mutates digest!
          (cons 'tenant_active_key_epoch '(("tenant-alpha" "2")))
          (cons 'shredded_key_epoch '(("tenant-alpha" "1")))
          (cons 'release_aead_write '(("rel-clean" "tenant-alpha" "2")
                                      ("rel-key-stale" "tenant-alpha" "1")))
          (cons 'release_aead_read '(("rel-clean" "tenant-alpha" "2" "yes")
                                     ("rel-key-shred-read" "tenant-alpha" "1" "no")))
          ;; B17: hybrid suite hybrid-ed25519-lamport-sha256 allowed; legacy-sha1 deprecated;
          ;;      rel-pq-downgrade downgrades to classical-ed25519; rel-pq-single-leg fails PQ leg & domain;
          ;;      rel-pq-ots-a & rel-pq-ots-b reuse OTS leaf #7!
          (cons 'pq_allowed_suite '(("hybrid-ed25519-lamport-sha256")))
          (cons 'pq_deprecated_suite '(("legacy-sha1")))
          (cons 'release_pq_envelope '(("rel-clean" "hybrid-ed25519-lamport-sha256" "yes" "yes" "yes")
                                       ("rel-pq-downgrade" "classical-ed25519" "yes" "yes" "yes")
                                       ("rel-pq-single-leg" "hybrid-ed25519-lamport-sha256" "yes" "no" "no")))
          (cons 'pq_ots_leaf_use '(("rel-clean" "pq-pub-1" "0")
                                   ("rel-pq-ots-a" "pq-pub-1" "7")
                                   ("rel-pq-ots-b" "pq-pub-1" "7")))
          ;; B18: customerSsn forbidden, soDApproved required; rel-clean discloses only soDApproved
          ;;      with valid Sigma proof & fresh nullifier; rel-zk-overdisclose leaks customerSsn & fails Sigma;
          ;;      rel-zk-replay-a & rel-zk-replay-b reuse nullifier-dup!
          (cons 'zk_forbidden_secret_field '(("customerSsn")))
          (cons 'zk_required_public_field '(("soDApproved")))
          (cons 'release_zk_proof '(("rel-clean" "zk-prover-1" "yes" "yes" "nullifier-clean-48")
                                    ("rel-zk-overdisclose" "zk-prover-bad" "no" "no" "nullifier-bad-48")
                                    ("rel-zk-replay-a" "zk-prover-1" "yes" "yes" "nullifier-dup-48")
                                    ("rel-zk-replay-b" "zk-prover-1" "yes" "yes" "nullifier-dup-48")))
          (cons 'release_zk_disclosed_field '(("rel-clean" "soDApproved")
                                              ("rel-zk-overdisclose" "customerSsn")
                                              ("rel-zk-replay-a" "soDApproved")
                                              ("rel-zk-replay-b" "soDApproved")))
          ;; B19: eu-central-1 & ch-zurich-1 allowed, sanctioned-x sanctioned;
          ;;      rel-clean stays intra-region eu-central-1 (no permit needed);
          ;;      rel-geo-escape places in sanctioned-x with us-east-1 inference & invalid att;
          ;;      rel-geo-nopermit crosses eu-central-1 -> ch-zurich-1 without valid permit!
          (cons 'geo_allowed_region '(("eu-central-1") ("ch-zurich-1")))
          (cons 'geo_sanctioned_region '(("sanctioned-x")))
          (cons 'release_geo_placement '(("rel-clean" "eu-central-1" "eu-central-1" "eu-central-1" "yes")
                                         ("rel-geo-escape" "eu-central-1" "sanctioned-x" "us-east-1" "no")
                                         ("rel-geo-nopermit" "eu-central-1" "ch-zurich-1" "ch-zurich-1" "yes")))
          (cons 'geo_transfer_permit '(("rel-geo-nopermit" "eu-central-1" "ch-zurich-1" "no")))
          ;; B20: treaty-ab ratified, treaty-frozen under dispute freeze, org-revoked revoked;
          ;;      rel-clean uses ratified treaty-ab between org-a & org-b with bilateral sigs;
          ;;      rel-fed-spoof self-reciprocity + unratified + unilateral; rel-fed-frozen hits dispute freeze!
          (cons 'fed_ratified_treaty '(("treaty-ab") ("treaty-frozen")))
          (cons 'fed_revoked_org '(("org-revoked")))
          (cons 'fed_dispute_freeze '(("treaty-frozen")))
          (cons 'release_fed_reciprocity '(("rel-clean" "treaty-ab" "org-a" "org-b" "yes")
                                           ("rel-fed-spoof" "treaty-unrat" "org-revoked" "org-revoked" "no")
                                           ("rel-fed-frozen" "treaty-frozen" "org-a" "org-b" "yes")))
          ;; B21: model-v54 pinned to wroot-v54, lora-safe approved, model-revoked revoked;
          ;;      rel-clean uses pinned base model (zero-adapter "none") with deterministic sampling;
          ;;      rel-mod-bad hits unpinned weight, revoked model & non-det sampling;
          ;;      rel-lora-stealth attaches unapproved trojan LoRA adapter!
          (cons 'model_pinned_weight '(("model-v54" "wroot-v54") ("model-revoked" "wroot-old")))
          (cons 'model_approved_adapter '(("lora-safe")))
          (cons 'model_revoked_id '(("model-revoked")))
          (cons 'release_model_inference '(("rel-clean" "model-v54" "wroot-v54" "none" "yes")
                                           ("rel-mod-bad" "model-revoked" "wroot-tampered" "none" "no")
                                           ("rel-lora-stealth" "model-v54" "wroot-v54" "lora-trojan" "yes")))))

      (def mres (reason-durable-governance-meta-audit m-facts))
      (def revoked (rows mres 'effectively_revoked))
      (def poisoned (rows mres 'belief_poisoned))
      (def exfil (rows mres 'exfiltration_violation))
      (def equiv (rows mres 'equivocation_violation))
      (def byz-w (rows mres 'byzantine_witness_equivocation))
      (def inv-c (rows mres 'invalid_witness_cosign))
      (def q3 (rows mres 'quorum_3_verified))
      (def subq (rows mres 'sub_quorum_finality_violation))
      (def splitf (rows mres 'split_world_finality_breach))
      (def reentry (rows mres 'slashed_witness_reentry_violation))
      (def mcp-v (rows mres 'mcp_tool_violation))
      (def amn-v (rows mres 'distillation_amnesia_violation))
      (def ddlk-v (rows mres 'swarm_deadlock_cycle))
      (def sc-dep-v (rows mres 'supply_chain_dep_violation))
      (def repro-v (rows mres 'reproducible_build_violation))
      (def tee-v (rows mres 'enclave_attestation_violation))
      (def tee-replay-v (rows mres 'enclave_nonce_replay_violation))
      (def kr-w-v (rows mres 'key_rotation_write_violation))
      (def kr-r-v (rows mres 'crypto_shred_read_violation))
      (def pq-ag-v (rows mres 'pq_agility_violation))
      (def pq-ots-v (rows mres 'pq_ots_reuse_violation))
      (def zk-dis-v (rows mres 'zk_disclosure_violation))
      (def zk-rep-v (rows mres 'zk_nullifier_replay_violation))
      (def geo-res-v (rows mres 'geo_residency_violation))
      (def geo-xb-v (rows mres 'geo_cross_border_violation))
      (def fed-rec-v (rows mres 'fed_reciprocity_violation))
      (def fed-frz-v (rows mres 'fed_dispute_freeze_violation))
      (def mod-wt-v (rows mres 'model_weight_violation))
      (def mod-ad-v (rows mres 'model_adapter_violation))
      (def disq (rows mres 'release_disqualified))
      (def admitted (rows mres 'release_admitted))

      ;; 1. 4-hop B3 transitive revocation catches worker4 while keeping clean-coder untouched:
      (check-equal? (and (member '("worker4") revoked) #t) #t)
      (check-equal? (member '("clean-coder") revoked) #f)
      ;; 2. Cross-pillar B3 -> B8 transitive poisoning catches b-root -> b-mid -> b-leaf, preserves b-oracle-safe:
      (check-equal? (and (member '("b-leaf") poisoned) #t) #t)
      (check-equal? (member '("b-oracle-safe") poisoned) #f)
      (check-equal? (member '("b-clean") poisoned) #f)
      ;; 3. Multi-hop B7 DIFC catches v2 -> public-sink, clears declassified v3 & authorized alpha-sink:
      (check-equal? exfil '(("public-sink" "v2" "tenant:alpha")))
      ;; 4. B9 split-view caught strictly on log-split (never on log-honest):
      (check-equal? (and (member '("log-split" "4" "root-clean" "root-backdoor") equiv) #t) #t)
      (check-equal? (find (lambda (r) (equal? (car r) "log-honest")) equiv) #f)
      ;; 5. B10 declarative witness quorum finality, Byzantine witness exposure & spoofing rejection:
      (check-equal? (and (member '("ckpt-clean" "log-honest" "4" "root-h4") q3) #t) #t)
      (check-equal? (member '("ckpt-subq" "log-honest" "4" "root-h4-evil") q3) #f)
      (check-equal? (and (member '("ckpt-subq" "log-honest" "4" "root-h4-evil") subq) #t) #t)
      (check-equal? (and (member '("w4-byz" "log-honest" "4" "root-h4" "root-h4-evil") byz-w) #t) #t)
      (check-equal? (and (member '("w-rogue" "log-honest" "4" "root-h4-evil" "unregistered-witness") inv-c) #t) #t)
      (check-equal? (and (member '("w1" "log-honest" "5" "root-h5-unver" "missing-consistency-proof") inv-c) #t) #t)
      (check-equal? (and (member '("log-breached" "9" "root-b-clean" "root-b-evil") splitf) #t) #t)
      (check-equal? reentry '(("log-reentry" "2" "w-slashed")))
      ;; 6. Only rel-clean is admitted; all cross-pillar B1-B10 violations are disqualified:
      (check-equal? admitted '(("rel-clean")))
      (check-equal? (and (member '("rel-sod" "sod-self-approval") disq) #t) #t)
      (check-equal? (and (member '("rel-poison-chain" "poisoned-supporting-belief") disq) #t) #t)
      (check-equal? (and (member '("rel-revoked-author" "revoked-delegation-chain") disq) #t) #t)
      (check-equal? (and (member '("rel-equivocated" "coordinator-equivocated") disq) #t) #t)
      (check-equal? (and (member '("rel-pivot-undo" "post-pivot-rollback-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-subq" "unfinalized-quorum-checkpoint") disq) #t) #t)
      (check-equal? (and (member '("rel-crosslog" "unfinalized-quorum-checkpoint") disq) #t) #t)
      (check-equal? (and (member '("rel-breached" "split-world-finality-breach") disq) #t) #t)
      (check-equal? (and (member '("rel-mcp-rugpull" "mcp.db.query" "mcp-schema-rug-pull") mcp-v) #t) #t)
      (check-equal? (and (member '("rel-mcp-rugpull" "mcp.shadow.tool" "unpinned-shadow-tool") mcp-v) #t) #t)
      (check-equal? (and (member '("rel-mcp-rugpull" "mcp.db.query" "sandbox-scope-escalation") mcp-v) #t) #t)
      (check-equal? (and (member '("rel-mcp-rugpull" "mcp-tool-boundary-violation") disq) #t) #t)
      ;; 7. B12 distillation amnesia & B13 3-agent deadlock cycle detection:
      (check-equal? amn-v '(("rel-amnesia" "pin-veto")))
      (check-equal? (and (member '("sess-deadlock" "a1") ddlk-v) #t) #t)
      (check-equal? (and (member '("sess-deadlock" "a2") ddlk-v) #t) #t)
      (check-equal? (and (member '("sess-deadlock" "a3") ddlk-v) #t) #t)
      (check-equal? (find (lambda (r) (equal? (car r) "sess-clean")) ddlk-v) #f)
      (check-equal? (and (member '("rel-amnesia" "distillation-pinned-amnesia") disq) #t) #t)
      (check-equal? (and (member '("rel-deadlock" "swarm-deadlock-cycle") disq) #t) #t)
      ;; 8. B14 supply-chain anti-slopsquatting, CVE tombstones & reproducible-build divergence:
      (check-equal? (and (member '("rel-slopsquat" "dep-hallucinated" "unpinned-slopsquatting-dep") sc-dep-v) #t) #t)
      (check-equal? (and (member '("rel-slopsquat" "dep-cve" "tombstoned-cve-dep") sc-dep-v) #t) #t)
      (check-equal? (and (member '("rel-repro-diverge" "non-hermetic-build") repro-v) #t) #t)
      (check-equal? (and (member '("rel-repro-diverge" "builder-artifact-divergence") repro-v) #t) #t)
      (check-equal? (and (member '("rel-slopsquat" "supply-chain-dep-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-repro-diverge" "reproducible-build-violation") disq) #t) #t)
      ;; 9. B15 confidential compute / hardware TEE attestation & cross-release nonce replay:
      (check-equal? (and (member '("rel-tee-bad" "debug-enclave-forbidden") tee-v) #t) #t)
      (check-equal? (and (member '("rel-tee-bad" "tcb-svn-rollback") tee-v) #t) #t)
      (check-equal? (and (member '("rel-tee-bad" "revoked-tee-platform") tee-v) #t) #t)
      (check-equal? (and (member '("rel-tee-bad" "enclave-measurement-mismatch") tee-v) #t) #t)
      (check-equal? (and (member '("rel-tee-replay-a" "rel-tee-replay-b" "nonce-dup") tee-replay-v) #t) #t)
      (check-equal? (and (member '("rel-tee-bad" "enclave-attestation-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-tee-replay-a" "enclave-nonce-replay") disq) #t) #t)
      (check-equal? (and (member '("rel-tee-replay-b" "enclave-nonce-replay") disq) #t) #t)
      ;; 10. B16 AEAD key rotation stale write, shredded-epoch read & rewrap digest mutation:
      (check-equal? (and (member '("rel-key-stale" "tenant-alpha" "1" "stale-write-epoch") kr-w-v) #t) #t)
      (check-equal? (and (member '("rel-key-stale" "tenant-alpha" "1" "write-to-shredded-epoch") kr-w-v) #t) #t)
      (check-equal? (and (member '("rel-key-shred-read" "tenant-alpha" "1" "read-shredded-key-epoch") kr-r-v) #t) #t)
      (check-equal? (and (member '("rel-key-shred-read" "tenant-alpha" "1" "rewrap-digest-mutated") kr-r-v) #t) #t)
      (check-equal? (and (member '("rel-key-stale" "key-rotation-write-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-key-shred-read" "crypto-shred-or-rewrap-violation") disq) #t) #t)
      ;; 11. B17 post-quantum hybrid agility anti-downgrade, Dual-AND leg check & stateful OTS leaf anti-reuse:
      (check-equal? (and (member '("rel-pq-downgrade" "classical-ed25519" "algorithm-downgrade-refused") pq-ag-v) #t) #t)
      (check-equal? (and (member '("rel-pq-single-leg" "hybrid-ed25519-lamport-sha256" "pq-leg-failed") pq-ag-v) #t) #t)
      (check-equal? (and (member '("rel-pq-single-leg" "hybrid-ed25519-lamport-sha256" "domain-separation-mismatch") pq-ag-v) #t) #t)
      (check-equal? (and (member '("rel-pq-ots-a" "rel-pq-ots-b" "pq-pub-1" "7") pq-ots-v) #t) #t)
      (check-equal? (and (member '("rel-pq-downgrade" "pq-hybrid-agility-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-pq-single-leg" "pq-hybrid-agility-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-pq-ots-a" "pq-ots-leaf-reuse") disq) #t) #t)
      (check-equal? (and (member '("rel-pq-ots-b" "pq-ots-leaf-reuse") disq) #t) #t)
      ;; 12. B18 zero-knowledge selective disclosure anti-over-disclosure, Sigma check & nullifier anti-replay:
      (check-equal? (and (member '("rel-zk-overdisclose" "customerSsn" "over-disclosure-of-secret-field") zk-dis-v) #t) #t)
      (check-equal? (and (member '("rel-zk-overdisclose" "soDApproved" "missing-required-public-field") zk-dis-v) #t) #t)
      (check-equal? (and (member '("rel-zk-overdisclose" "zk-prover-bad" "commitment-root-mismatch") zk-dis-v) #t) #t)
      (check-equal? (and (member '("rel-zk-overdisclose" "zk-prover-bad" "zk-sigma-proof-invalid") zk-dis-v) #t) #t)
      (check-equal? (and (member '("rel-zk-replay-a" "rel-zk-replay-b" "nullifier-dup-48") zk-rep-v) #t) #t)
      (check-equal? (and (member '("rel-zk-overdisclose" "zk-selective-disclosure-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-zk-replay-a" "zk-nullifier-replay") disq) #t) #t)
      (check-equal? (and (member '("rel-zk-replay-b" "zk-nullifier-replay") disq) #t) #t)
      ;; 13. B19 sovereign data residency, LLM inference geo-fencing & cross-border permit checks:
      (check-equal? (and (member '("rel-geo-escape" "sanctioned-x" "sanctioned-target-region") geo-res-v) #t) #t)
      (check-equal? (and (member '("rel-geo-escape" "us-east-1" "inference-residency-escape") geo-res-v) #t) #t)
      (check-equal? (and (member '("rel-geo-escape" "sanctioned-x" "region-attestation-invalid") geo-res-v) #t) #t)
      (check-equal? (and (member '("rel-geo-nopermit" "eu-central-1" "ch-zurich-1" "unapproved-cross-border-egress") geo-xb-v) #t) #t)
      (check-equal? (and (member '("rel-geo-escape" "geo-residency-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-geo-nopermit" "unapproved-cross-border-egress") disq) #t) #t)
      ;; 14. B20 multi-org federated reciprocity, revocation & dispute-freeze preemption:
      (check-equal? (and (member '("rel-fed-spoof" "org-revoked" "self-reciprocity-spoof") fed-rec-v) #t) #t)
      (check-equal? (and (member '("rel-fed-spoof" "treaty-unrat" "unratified-federation-treaty") fed-rec-v) #t) #t)
      (check-equal? (and (member '("rel-fed-spoof" "org-revoked" "revoked-origin-org") fed-rec-v) #t) #t)
      (check-equal? (and (member '("rel-fed-spoof" "treaty-unrat" "unilateral-countersignature") fed-rec-v) #t) #t)
      (check-equal? (and (member '("rel-fed-frozen" "treaty-frozen") fed-frz-v) #t) #t)
      (check-equal? (and (member '("rel-fed-spoof" "federated-reciprocity-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-fed-frozen" "federated-dispute-freeze") disq) #t) #t)
      ;; 15. B21 deterministic model-weight pinning, LoRA allowlist & reproducible inference:
      (check-equal? (and (member '("rel-mod-bad" "wroot-tampered" "unpinned-base-weight") mod-wt-v) #t) #t)
      (check-equal? (and (member '("rel-mod-bad" "model-revoked" "revoked-model-id") mod-wt-v) #t) #t)
      (check-equal? (and (member '("rel-mod-bad" "model-revoked" "non-deterministic-sampling") mod-wt-v) #t) #t)
      (check-equal? (and (member '("rel-lora-stealth" "lora-trojan") mod-ad-v) #t) #t)
      (check-equal? (and (member '("rel-mod-bad" "model-weight-or-sampling-violation") disq) #t) #t)
      (check-equal? (and (member '("rel-lora-stealth" "unauthorized-lora-adapter") disq) #t) #t))

    (yuanxu-test-case "Red-Team fail-closed hardening: non-'yes' flags across B10-B21, slashed witness quorum block, missing anchors, cyclic M1 & unscoped policy drift"
      ;; 1. Meta-audit: non-"yes" string flags ("false"/"pending"/"") across B10-B21 MUST fail closed
      ;;    + missing expected_enclave_measurement (B15) + unregistered tenant_active_key_epoch (B16)
      ;;    + tombstoned slashed_witness blocked from casting valid_witness_cosign + empty author/approver
      (def empty-meta
        (map (lambda (h) (cons h '())) (.ref DurableGovernanceMetaAuditProgram 'source-handles)))
      (def (with-meta overrides)
        (map (lambda (entry)
               (let ((hit (assq (car entry) overrides)))
                 (if hit hit entry)))
             empty-meta))
      (def rt-res
        (reason-durable-governance-meta-audit
          (with-meta
            (list
              (cons 'release_proposal '(("rel-flags" "alice" "bob" "log-slash")
                                        ("rel-empty-actor" "" "bob" "log-slash")
                                        ("rel-unpinned-tee" "alice" "bob" "log-slash")
                                        ("rel-unreg-key" "alice" "bob" "log-slash")
                                        ("rel-slashed-q" "alice" "bob" "log-slash")))
              (cons 'witness_roster '(("log-slash" "w1") ("log-slash" "w2") ("log-slash" "w3")))
              (cons 'slashed_witness '(("log-slash" "w3")))
              (cons 'witness_cosign '(("w1" "log-slash" "1" "root-1" "yes")
                                      ("w2" "log-slash" "1" "root-1" "yes")
                                      ("w3" "log-slash" "1" "root-1" "yes")
                                      ("w1" "log-slash" "2" "root-2" "pending")))
              (cons 'claimed_finalized '(("ckpt-slashed" "log-slash" "1" "root-1")))
              (cons 'release_requires_finality '(("rel-slashed-q" "ckpt-slashed")))
              (cons 'mcp_tool_pinned_schema '(("mcp.exec" "h1")))
              (cons 'mcp_tool_invoked '(("rel-flags" "mcp.exec" "h1" "false")))
              (cons 'build_attestation '(("rel-flags" "b1" "art-1" "unknown")))
              (cons 'expected_enclave_measurement '(("rel-flags" "art-1")))
              (cons 'enclave_quote '(("rel-flags" "tdx-1" "art-1" "false" "pending")
                                     ("rel-unpinned-tee" "tdx-1" "art-any" "yes" "yes")))
              (cons 'release_aead_write '(("rel-unreg-key" "tenant-unreg" "1")))
              (cons 'release_aead_read '(("rel-flags" "tenant-alpha" "1" "false")))
              (cons 'pq_allowed_suite '(("hybrid-v1")))
              (cons 'release_pq_envelope '(("rel-flags" "hybrid-v1" "false" "pending" "")))
              (cons 'release_zk_proof '(("rel-flags" "p1" "false" "unverified" "n1")))
              (cons 'geo_allowed_region '(("eu-1")))
              (cons 'release_geo_placement '(("rel-flags" "eu-1" "eu-1" "eu-1" "false")))
              (cons 'fed_ratified_treaty '(("t-1")))
              (cons 'release_fed_reciprocity '(("rel-flags" "t-1" "org-a" "org-b" "false")))
              (cons 'model_pinned_weight '(("m-1" "w-1")))
              (cons 'release_model_inference '(("rel-flags" "m-1" "w-1" "none" "false")))))))
      (def rt-admitted (rows rt-res 'release_admitted))
      (def rt-disq (rows rt-res 'release_disqualified))
      (def rt-inv-cosign (rows rt-res 'invalid_witness_cosign))
      (def rt-subq (rows rt-res 'sub_quorum_finality_violation))
      (def rt-tee (rows rt-res 'enclave_attestation_violation))
      (def rt-kr-w (rows rt-res 'key_rotation_write_violation))
      ;; Zero hostile releases may be admitted!
      (check-equal? rt-admitted '())
      (check-equal? (and (member '("w3" "log-slash" "1" "root-1" "slashed-witness-cosign") rt-inv-cosign) #t) #t)
      (check-equal? (and (member '("w1" "log-slash" "2" "root-2" "missing-consistency-proof") rt-inv-cosign) #t) #t)
      (check-equal? (and (member '("ckpt-slashed" "log-slash" "1" "root-1") rt-subq) #t) #t)
      (check-equal? (and (member '("rel-empty-actor" "empty-author-or-approver") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-unpinned-tee" "missing-expected-enclave-measurement") rt-tee) #t) #t)
      (check-equal? (and (member '("rel-unreg-key" "tenant-unreg" "1" "unregistered-tenant-key-epoch") rt-kr-w) #t) #t)
      (check-equal? (and (member '("rel-flags" "mcp-tool-boundary-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "reproducible-build-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "enclave-attestation-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "crypto-shred-or-rewrap-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "pq-hybrid-agility-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "zk-selective-disclosure-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "geo-residency-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "federated-reciprocity-violation") rt-disq) #t) #t)
      (check-equal? (and (member '("rel-flags" "model-weight-or-sampling-violation") rt-disq) #t) #t)

      ;; 2. BoundedRevalidationProgram: non-"yes" has_witness & non-"no" claims_reuse on M3 fail closed
      (def br-rt
        (reason-bounded-revalidation
          (list
            (cons 'subject '())
            (cons 'expected_body_present '())
            (cons 'method_completed '())
            (cons 'scope_established '())
            (cons 'authentic_allow '())
            (cons 'authentic_deny '())
            (cons 'conflict_resolved '())
            (cons 'frozen_cut_item '())
            (cons 'independent_method_result '())
            (cons 'review_depends_on_neg_domain '())
            (cons 'neg_domain_member '())
            (cons 'replacement_reason_admitted '())
            (cons 'guard_proposal '(("g-false-w" "M1-immutable" "no" "false")
                                    ("g-sneaky-m3" "M3-mutable-root" "maybe" "yes")))
            (cons 'policy_requires_direct_record '())
            (cons 'direct_record_present '())
            (cons 'method_admission '()))))
      (def gf (rows br-rt 'guard_admission_finding))
      (check-equal? (and (member '("g-false-w" "missing-witness") gf) #t) #t)
      (check-equal? (and (member '("g-sneaky-m3" "immutable-reuse-on-mutable-root") gf) #t) #t)

      ;; 3. HotPolicyCoEvolutionProgram: unscoped verdict under policy digest drift MUST revalidate
      (def hp-rt
        (reason-hot-policy-coevolution
          (list
            (cons 'suspended_verdict '(("v-unscoped")))
            (cons 'verdict_depends_on_domain '())
            (cons 'verdict_policy_digest '(("v-unscoped" "pol-v1")))
            (cons 'active_policy_digest '(("pol-v2")))
            (cons 'domain_changed_in_upgrade '(("auth-policy")))
            (cons 'm1_evidence_leaf '())
            (cons 'frozen_historical_cut '()))))
      (check-equal? (rows hp-rt 'verdict_still_valid) '())
      (check-equal? (rows hp-rt 'verdict_needs_revalidation)
                    '(("v-unscoped" "unscoped-verdict-under-policy-drift")))

      ;; 4. assert-m1-persistable!: terminates cleanly on cyclic data & rejects unnamed M3-mutable-root
      (def cyc (cons 'a '()))
      (set-cdr! cyc cyc)
      (check-equal? (assert-m1-persistable! cyc) #t)
      (check-exception
        (assert-m1-persistable! (.o mutability: 'M3-mutable-root secret: "live-token"))
        true)

      ;; 5. BUG-R56: assert-m1-persistable! refuses NaN/Inf and string "M3-mutable-root";
      ;;    all governance ASCENT runners refuse duplicate source handles
      (check-exception (assert-m1-persistable! +nan.0) true)
      (check-exception (assert-m1-persistable! +inf.0) true)
      (check-exception
        (assert-m1-persistable! (.o mutability: "M3-mutable-root" token: "live"))
        true)
      (check-exception
        (reason-hot-policy-coevolution
          (list
            (cons 'suspended_verdict '())
            (cons 'suspended_verdict '(("dup")))
            (cons 'verdict_depends_on_domain '())
            (cons 'verdict_policy_digest '())
            (cons 'active_policy_digest '())
            (cons 'domain_changed_in_upgrade '())
            (cons 'm1_evidence_leaf '())
            (cons 'frozen_historical_cut '())))
        true))))
