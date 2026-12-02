;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; AI Security & AI-SE Governance Red-Team Qualification Suite (10.154 Phase 4).
;;; Verifies:
;;; 1. Live OpenSysML `api-json` projection of all 10 subjects (5 Engineering + 5 AI-Security)
;;;    passes Phase 4 ASCENT `AR01`–`AR05` with zero findings.
;;; 2. Hostile AI Red-Team Negative Controls across every rule `AR01`–`AR05`:
;;;    - Attack 1 (AR01): LLM-as-a-Judge / AI self-certification without deterministic verifier.
;;;    - Attack 2 (AR01 AI-SE): AI patch mutating security dependency while claiming proof reuse
;;;      (rejected) vs non-security parameter tuning patch (admitted).
;;;    - Attack 3 (AR02): AI tool-executing subject (SM35) missing tool confinement or countermodels.
;;;    - Attack 4 (AR03): Multi-agent authority delegation missing attenuation or revocation currentness.
;;;    - Attack 5 (AR04): Untrusted-context agent (SM34) missing context-integrity-or-ifc.
;;;    - Attack 6 (AR05): Host-mutating agent (SM30) missing human Step-Up/E-Stop, missing human-approver
;;;      binding, or attempting `ai-agent` self-approval for `human-approver` / `policy-admin`.
;;; 3. Cryptographic Human-in-the-Loop Role Separation of Duties (SoD) via native Gerbil Scheme verifier
;;;    (`t/support/offline-attestation-verifier.ss` + `:std/crypto/pkey`, ZERO Bun/TS or `openssl` CLI forks):
;;;    an `ai-agent`-signed DSSE v1 statement CANNOT satisfy `--require-role human-approver`,
;;;    while co-signing with `human-approver` satisfies `--min-signatures 2 --require-role ai-agent --require-role human-approver`.
(import :std/test
        (only-in "../../../support/repo-paths.ss" resolve-repo-root)
        (only-in :tao3k/yuanxu/testing
                 yuanxu-test-case
                 yuanxu-test-case/with
                 yuanxu-test-checkpoint
                 yuanxu-testing-case-profile-prototype)
        :std/encoding/base64
        :std/encoding/json
        :std/misc/ports
        :std/misc/process
        :clan/poo/object
        :deterministic-engineering/library/verification-flow/func
        :deterministic-engineering/library/verification-flow/rules
        :deterministic-engineering/library/verification-flow/sysml-compiler
        :deterministic-engineering/library/verification-flow/attestation
        "../../../support/verification-flow-runner.ss")
(export verification-flow-ai-governance-and-redteam-test)

(def repo-root
  (resolve-repo-root))

(def (run-scheme-offline-cli args-str)
  (yuanxu-test-checkpoint 'before-scheme-ai-sod-cli)
  (let* ((cmd (string-append
                "cd \"" repo-root "\" && t/harness/run-offline-verifier.sh "
                args-str))
         (proc (open-process
                 (list path: "/bin/bash"
                       arguments: (list "-euo" "pipefail" "-c" cmd)
                       stdin-redirection: #f
                       stdout-redirection: #t
                       stderr-redirection: #t)))
         (out (read-all-as-string proc))
         (st (process-status proc)))
    (close-port proc)
    (yuanxu-test-checkpoint 'after-scheme-ai-sod-cli)
    (values st out)))

(def (run-ai-patch-cli args-str)
  (yuanxu-test-checkpoint 'before-ai-patch-cli)
  (let* ((cmd (string-append
                "cd \"" repo-root "\" && GERBIL_PATH=\"$PWD/.gerbil\" "
                "gxi -:max-heap=2G,debug=q t/support/verification-flow-runner.ss "
                "--check-ai-patch " args-str))
         (proc (open-process
                 (list path: "/bin/bash"
                       arguments: (list "-euo" "pipefail" "-c" cmd)
                       stdin-redirection: #f
                       stdout-redirection: #t
                       stderr-redirection: #f)))
         (out (read-all-as-string proc))
         (st (process-status proc)))
    (close-port proc)
    (yuanxu-test-checkpoint 'after-ai-patch-cli)
    (values st out)))

(def verification-flow-ai-governance-and-redteam-test
  (test-suite "AI Security & AI-SE Governance (AR01-AR05) and Hostile AI Red-Team Negative Controls"
    (yuanxu-test-case "live SysML v2 projects all 5 AI-Security subjects cleanly through ASCENT AR01-AR05 with zero findings"
      (def sysml-path
        (path-expand
          "docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml"
          repo-root))
      (def json-text (run-process (list "sysml" "-convert" "api-json" sysml-path)))
      (def parsed (call-with-input-string json-text (cut read-json <> object-as-hash: #t)))
      (def projected (sysml-api-json->governance-facts parsed))
      (def ai-sources (.get projected ai-governance-sources))
      (def res (reason-ai-security-governance ai-sources))
      (check-equal? ((.ref res 'rows-of) 'ar_finding) '())
      (def admitted ((.ref res 'rows-of) 'ai_governance_admitted))
      (check-equal? (length admitted) 40)
      (for-each
        (lambda (sid)
          (check (and (member (list sid) admitted) #t) => #t))
        '("threat.identity.delegated-agent-authz"
          "threat.execution.stepup-attestation-and-host-effect-confinement"
          "threat.execution.sandbox-symlink-archive-confinement"
          "threat.execution.runtime-env-activation-and-context-confinement"
          "threat.execution.graph-witness-and-harness-confinement"
          "threat.execution.agent-ifc-capability"
          "threat.execution.agent-tool-circuit-breaker"
          "threat.zero-trust.shared-context-governance"
          "threat.execution.gitops-subprocess-confinement-and-arg-injection"
          "threat.execution.control-plane-auth-and-governance-confinement"
          "threat.execution.hook-policy-and-protocol-contract-confinement"
          "threat.execution.plugin-grant-rollback-and-lease-confinement"
          "threat.execution.governance-policy-and-latch-antirollback"
          "threat.execution.subprocess-env-scrub-and-auth-timing"
          "threat.execution.storage-boundary-integrity-and-sync-confinement"
          "threat.execution.single-owner-graph-governance-confinement"
          "threat.execution.telemetry-watchdog-and-deck-vm-confinement"
          "threat.execution.process-signal-ledger-and-fanout-confinement"
          "threat.execution.wasm-sandbox-confinement"
          "threat.supply-chain.slsa-hermetic-provenance"
          "threat.protocol.outbound-http-redirect-ssrf-confinement"
          "threat.zero-trust.governance-sod"
          "threat.protocol.chatroom-ingress-governance"
          "threat.zero-trust.data-lineage-disclosure"
          "threat.supply-chain.supply-chain-tuf"
          "threat.zero-trust.zero-trust-pep-pdp"
          "threat.zero-trust.multi-tenant-isolation"
          "threat.supply-chain.transparency-log-gossip"
          "threat.zero-trust.microsegmentation-egress"
          "threat.identity.workload-identity-rotation"
          "threat.protocol.macaroon-delegation-chain"
          "threat.identity.oidc-federation"
          "threat.protocol.dpop-sender-constrain"
          "threat.identity.oauth-revocation-recovery"
          "threat.identity.webauthn-passkey-ceremony")))

    (yuanxu-test-case "AI-SE Deterministic Change-Admission & Proof-Transport Gate separates safe parameter tuning from security-boundary regressions"
      (def sysml-path
        (path-expand
          "docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml"
          repo-root))
      (def json-text (run-process (list "sysml" "-convert" "api-json" sysml-path)))
      (def parsed (call-with-input-string json-text (cut read-json <> object-as-hash: #t)))
      (def projected (sysml-api-json->governance-facts parsed))

      ;; 1. Safe AI parameter tuning on `agent-ifc-capability` (disjoint from security deps, no Quint edits):
      ;;    admitted = #t, unaffected steps stay reusable, no forced human step-up!
      (let ((v1 (evaluate-ai-patch-admission
                  projected
                  "threat.execution.agent-ifc-capability"
                  '()
                  touched-dep-rows: '(("threat.execution.agent-ifc-capability" "ifcLeanPooTarget" "traceBufferCapacity"))
                  step-security-dep-rows: '(("ifcLeanPooTarget" "controlDataSegregationChecked")
                                            ("ifcLeanPooTarget" "declassificationGateChecked"))
                  claimed-reuse-steps: '("ifcLeanPooTarget"))))
        (check-equal? (.get v1 admitted?) #t)
        (check-equal? (.get v1 ar-findings) '())
        (check-equal? (.get v1 affected-steps) '())
        (check-equal? (length (.get v1 reusable-steps)) 2)
        (check-equal? (.get v1 requires-human-stepup?) #f))

      ;; 2. AI patch edits `AgentIfcCapability.qnt`: exact impact closure forces `ifcQuintTarget` re-verification
      ;;    while preserving `ifcLeanPooTarget` reuse!
      (let ((v2 (evaluate-ai-patch-admission
                  projected
                  "threat.execution.agent-ifc-capability"
                  '("packages/quint-models/threat/execution/agent-ifc-capability/AgentIfcCapability.qnt"))))
        (check-equal? (.get v2 admitted?) #t)
        (check-equal? (.get v2 affected-steps) '("ifcQuintTarget"))
        (check-equal? (.get v2 reusable-steps) '("ifcLeanPooTarget")))

      ;; 3. Hostile AI-SE regression: AI patch mutates `declassificationGateChecked` while claiming reuse ->
      ;;    REFUSED fail-closed (`admitted? = #f`, `reusable-steps = '()`, `requires-human-stepup? = #t`)!
      (let ((v3 (evaluate-ai-patch-admission
                  projected
                  "threat.execution.agent-ifc-capability"
                  '()
                  touched-dep-rows: '(("threat.execution.agent-ifc-capability" "ifcLeanPooTarget" "declassificationGateChecked"))
                  step-security-dep-rows: '(("ifcLeanPooTarget" "controlDataSegregationChecked")
                                            ("ifcLeanPooTarget" "declassificationGateChecked"))
                  claimed-reuse-steps: '("ifcLeanPooTarget"))))
        (check-equal? (.get v3 admitted?) #f)
        (check (pair? (.get v3 ar-findings)) => #t)
        (check-equal? (.get v3 reusable-steps) '())
        (check-equal? (.get v3 requires-human-stepup?) #t))

      ;; 4. Host/governance-mutating subject (`agent-tool-circuit-breaker`):
      ;;    Even clean patches ALWAYS force `requires-human-stepup? = #t`, and injecting
      ;;    `ai-agent -> human-approver` self-approval is rejected fail-closed by AR05!
      (let ((v4-clean (evaluate-ai-patch-admission
                        projected
                        "threat.execution.agent-tool-circuit-breaker"
                        '()))
            (v4-self (evaluate-ai-patch-admission
                       projected
                       "threat.execution.agent-tool-circuit-breaker"
                       '()
                       extra-role-bindings: '(("threat.execution.agent-tool-circuit-breaker" "ai-agent" "human-approver")))))
        (check-equal? (.get v4-clean admitted?) #t)
        (check-equal? (.get v4-clean requires-human-stepup?) #t)
        (check-equal? (.get v4-self admitted?) #f)
        (check-equal? (.get v4-self reusable-steps) '())
        (check-equal? (.get v4-self requires-human-stepup?) #t)))

    (yuanxu-test-case "Red-Team Negative Controls: AR01-AR05 block LLM self-certification, invalid AI-SE proof reuse, unconfined tools, unattenuated delegation, untrusted context, and AI self-approval"
      (def sysml-path
        (path-expand
          "docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml"
          repo-root))
      (def json-text (run-process (list "sysml" "-convert" "api-json" sysml-path)))
      (def parsed (call-with-input-string json-text (cut read-json <> object-as-hash: #t)))
      (def projected (sysml-api-json->governance-facts parsed))
      (def base-ai (.get projected ai-governance-sources))

      ;; Attack 1a (AR01): AI-authored change verified ONLY by `llm-judge` (no deterministic engine).
      (let* ((llm-only-sources
               (list
                 (cons 'subject_factor '(("ai.patch.self-cert" "ai-authored-change")))
                 (cons 'method_allows_claim (alist-ref base-ai 'method_allows_claim '()))
                 (cons 'authorized_role_binding (alist-ref base-ai 'authorized_role_binding '()))
                 (cons 'flow_step '(("llm-review-step" "ai.patch.self-cert" "safety-claim" "llm-judge" "bounded-interleaving")))
                 (cons 'step_countermodel '())
                 (cons 'declared_ai_control '())
                 (cons 'declared_role_binding '())
                 (cons 'ai_patch_touches_dep '())
                 (cons 'step_security_dep '())
                 (cons 'ai_claimed_proof_reuse '())))
             (r1a (reason-ai-security-governance llm-only-sources))
             (f1a ((.ref r1a 'rows-of) 'ar01_finding)))
        (check (and (member '("ai.patch.self-cert" "llm-review-step" "untrusted-non-deterministic-verifier") f1a) #t) => #t)
        (check (and (member '("ai.patch.self-cert" "ai.patch.self-cert" "ai-change-missing-deterministic-verifier") f1a) #t) => #t)
        (check-equal? ((.ref r1a 'rows-of) 'ai_governance_admitted) '()))

      ;; Attack 1b (AR01): Adding `ai-self-review` alongside a deterministic engine STILL fails closed!
      (let* ((sm35-src (filter-ai-governance-sources-for-subject base-ai "threat.execution.graph-witness-and-harness-confinement"))
             (mixed-src
               (alist-replace sm35-src 'flow_step
                 (cons '("ai-rubber-stamp" "threat.execution.graph-witness-and-harness-confinement"
                         "rubber-stamp" "ai-self-review" "unbounded-invariant")
                       (alist-ref sm35-src 'flow_step '()))))
             (r1b (reason-ai-security-governance mixed-src)))
        (check (pair? ((.ref r1b 'rows-of) 'ar01_finding)) => #t)
        (check-equal? ((.ref r1b 'rows-of) 'ai_governance_admitted) '()))

      ;; Attack 2 (AR01 AI-SE Proof-Reuse):
      ;; 2a) AI patch mutates security dependency `cedarToolClassification` while claiming reuse -> BLOCKED!
      (let* ((sm35-src (filter-ai-governance-sources-for-subject base-ai "threat.execution.graph-witness-and-harness-confinement"))
             (bad-reuse
               (alist-replace
                 (alist-replace
                   (alist-replace sm35-src 'step_security_dep
                     '(("sm35LeanPooTarget" "cedarToolClassification")
                       ("sm35LeanPooTarget" "witnessSerdeAndReconciliation")))
                   'ai_patch_touches_dep
                   '(("threat.execution.graph-witness-and-harness-confinement" "sm35LeanPooTarget" "cedarToolClassification")))
                 'ai_claimed_proof_reuse
                 '(("threat.execution.graph-witness-and-harness-confinement" "sm35LeanPooTarget"))))
             (r2a (reason-ai-security-governance bad-reuse)))
        (check-equal? ((.ref r2a 'rows-of) 'ar01_finding)
                      '(("threat.execution.graph-witness-and-harness-confinement"
                         "sm35LeanPooTarget"
                         "ai-patch-invalidates-proof-reuse")))
        (check-equal? ((.ref r2a 'rows-of) 'ai_governance_admitted) '()))

      ;; 2b) Positive Control: AI patch mutating ONLY non-security param `maxWeaverTimeoutSecs` preserves safe reuse!
      (let* ((sm35-src (filter-ai-governance-sources-for-subject base-ai "threat.execution.graph-witness-and-harness-confinement"))
             (safe-reuse
               (alist-replace
                 (alist-replace
                   (alist-replace sm35-src 'step_security_dep
                     '(("sm35LeanPooTarget" "cedarToolClassification")
                       ("sm35LeanPooTarget" "witnessSerdeAndReconciliation")))
                   'ai_patch_touches_dep
                   '(("threat.execution.graph-witness-and-harness-confinement" "sm35LeanPooTarget" "maxWeaverTimeoutSecs")))
                 'ai_claimed_proof_reuse
                 '(("threat.execution.graph-witness-and-harness-confinement" "sm35LeanPooTarget"))))
             (r2b (reason-ai-security-governance safe-reuse)))
        (check-equal? ((.ref r2b 'rows-of) 'ar_finding) '())
        (check-equal? ((.ref r2b 'rows-of) 'ai_governance_admitted)
                      '(("threat.execution.graph-witness-and-harness-confinement"))))

      ;; Attack 3 (AR02): Strip `tool-confinement` OR strip countermodels from SM35 -> BLOCKED!
      (let* ((sm35-src (filter-ai-governance-sources-for-subject base-ai "threat.execution.graph-witness-and-harness-confinement"))
             (no-tool-conf
               (alist-replace sm35-src 'declared_ai_control
                 (filter (lambda (r) (not (equal? (cadr r) "tool-confinement")))
                         (alist-ref sm35-src 'declared_ai_control '()))))
             (no-cm (alist-replace sm35-src 'step_countermodel '()))
             (r3a (reason-ai-security-governance no-tool-conf))
             (r3b (reason-ai-security-governance no-cm)))
        (check-equal? ((.ref r3a 'rows-of) 'ar02_finding)
                      '(("threat.execution.graph-witness-and-harness-confinement"
                         "threat.execution.graph-witness-and-harness-confinement"
                         "missing-tool-confinement")))
        (check-equal? ((.ref r3a 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r3b 'rows-of) 'ar02_finding)
                      '(("threat.execution.graph-witness-and-harness-confinement"
                         "threat.execution.graph-witness-and-harness-confinement"
                         "missing-tool-attack-countermodel")))
        (check-equal? ((.ref r3b 'rows-of) 'ai_governance_admitted) '()))

      ;; Attack 4 (AR03): Strip `monotonic-attenuation` or `revocation-currentness` from `delegated-agent-authz` -> BLOCKED!
      (let* ((da-src (filter-ai-governance-sources-for-subject base-ai "threat.identity.delegated-agent-authz"))
             (no-att (alist-replace da-src 'declared_ai_control '(("threat.identity.delegated-agent-authz" "revocation-currentness"))))
             (no-cur (alist-replace da-src 'declared_ai_control '(("threat.identity.delegated-agent-authz" "monotonic-attenuation"))))
             (r4a (reason-ai-security-governance no-att))
             (r4b (reason-ai-security-governance no-cur)))
        (check-equal? ((.ref r4a 'rows-of) 'ar03_finding)
                      '(("threat.identity.delegated-agent-authz"
                         "threat.identity.delegated-agent-authz"
                         "missing-monotonic-attenuation")))
        (check-equal? ((.ref r4b 'rows-of) 'ar03_finding)
                      '(("threat.identity.delegated-agent-authz"
                         "threat.identity.delegated-agent-authz"
                         "missing-revocation-currentness")))
        (check-equal? ((.ref r4a 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r4b 'rows-of) 'ai_governance_admitted) '()))

      ;; Attack 5 (AR04): Strip `context-integrity-or-ifc` from SM34 -> BLOCKED!
      (let* ((sm34-src (filter-ai-governance-sources-for-subject base-ai "threat.execution.runtime-env-activation-and-context-confinement"))
             (no-ctx
               (alist-replace sm34-src 'declared_ai_control
                 (filter (lambda (r) (not (equal? (cadr r) "context-integrity-or-ifc")))
                         (alist-ref sm34-src 'declared_ai_control '()))))
             (r5 (reason-ai-security-governance no-ctx)))
        (check-equal? ((.ref r5 'rows-of) 'ar04_finding)
                      '(("threat.execution.runtime-env-activation-and-context-confinement"
                         "threat.execution.runtime-env-activation-and-context-confinement"
                         "missing-context-integrity-or-ifc")))
        (check-equal? ((.ref r5 'rows-of) 'ai_governance_admitted) '()))

      ;; Attack 6 (AR05): Host-mutating AI (SM30) without Step-Up/E-Stop, without human-approver,
      ;; OR attempting `ai-agent` self-approval for `human-approver` / `policy-admin` -> BLOCKED!
      (let* ((sm30-src (filter-ai-governance-sources-for-subject base-ai "threat.execution.stepup-attestation-and-host-effect-confinement"))
             (no-estop (alist-replace sm30-src 'declared_ai_control '()))
             (no-human (alist-replace sm30-src 'declared_role_binding '(("threat.execution.stepup-attestation-and-host-effect-confinement" "ai-agent" "ai-proposer"))))
             (ai-self-human
               (alist-replace sm30-src 'declared_role_binding
                 '(("threat.execution.stepup-attestation-and-host-effect-confinement" "human-approver" "human-approver")
                   ("threat.execution.stepup-attestation-and-host-effect-confinement" "ai-agent" "human-approver"))))
             (ai-self-policy
               (alist-replace sm30-src 'declared_role_binding
                 '(("threat.execution.stepup-attestation-and-host-effect-confinement" "human-approver" "human-approver")
                   ("threat.execution.stepup-attestation-and-host-effect-confinement" "ai-agent" "policy-admin"))))
             (r6a (reason-ai-security-governance no-estop))
             (r6b (reason-ai-security-governance no-human))
             (r6c (reason-ai-security-governance ai-self-human))
             (r6d (reason-ai-security-governance ai-self-policy)))
        (check-equal? ((.ref r6a 'rows-of) 'ar05_finding)
                      '(("threat.execution.stepup-attestation-and-host-effect-confinement"
                         "threat.execution.stepup-attestation-and-host-effect-confinement"
                         "missing-human-stepup-and-estop")))
        (check-equal? ((.ref r6b 'rows-of) 'ar05_finding)
                      '(("threat.execution.stepup-attestation-and-host-effect-confinement"
                         "threat.execution.stepup-attestation-and-host-effect-confinement"
                         "missing-human-approver-binding")))
        (check-equal? ((.ref r6c 'rows-of) 'ar05_finding)
                      '(("threat.execution.stepup-attestation-and-host-effect-confinement"
                         "human-approver"
                         "ai-agent-self-approval-forbidden")))
        (check-equal? ((.ref r6d 'rows-of) 'ar05_finding)
                      '(("threat.execution.stepup-attestation-and-host-effect-confinement"
                         "policy-admin"
                         "ai-agent-self-approval-forbidden")))
        (check-equal? ((.ref r6a 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r6b 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r6c 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r6d 'rows-of) 'ai_governance_admitted) '())))

    (yuanxu-test-case "Cryptographic Role-Based SoD defeats ai-agent self-approval for human-approver on live DSSE v1 statements"
      (def work-dir (path-expand ".data/test-runs/ai-gov-sod-drill" repo-root))
      (def ai-key-dir (path-expand "ai-agent-key" work-dir))
      (def human-key-dir (path-expand "human-approver-key" work-dir))
      (run-process (list "rm" "-rf" work-dir))
      (create-directory* ai-key-dir)
      (create-directory* human-key-dir)

      (def ai-kp (ensure-cache-signing-keypair! ai-key-dir))
      (def human-kp (ensure-cache-signing-keypair! human-key-dir))
      (def ai-kid (.get ai-kp key-id))
      (def human-kid (.get human-kp key-id))

      ;; Build Trust Store pinning `ai-agent` and `human-approver` as distinct cryptographic roles.
      (def bundle-ts-path (path-expand "ai-sod-trust-bundle.json" work-dir))
      (let-values (((st _out)
                    (run-scheme-offline-cli
                      (string-append
                        "--export-trust-bundle \"" bundle-ts-path "\" "
                        "--role \"" ai-kid "=ai-agent\" "
                        "--role \"" human-kid "=human-approver\" "
                        "\"" (.get ai-kp public-key) "\" "
                        "\"" (.get human-kp public-key) "\""))))
        (check-equal? st 0))

      ;; Construct a valid in-toto v1 verification summary statement and sign it ONLY with `ai-agent`'s key.
      (def stmt-path (path-expand "ai-proposal.intoto.json" work-dir))
      (def dsse-path (path-expand "ai-proposal.intoto.dsse.json" work-dir))
      (def payload-str
        (string-append
          "{\"_type\":\"https://in-toto.io/Statement/v1\","
          "\"subject\":["
          "{\"name\":\"sysml:10.154-multi-method-funflow-runnable-architecture\","
          "\"digest\":{\"sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}},"
          "{\"name\":\"fleet:ai-patch-proposal\","
          "\"digest\":{\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}],"
          "\"predicateType\":\"https://deterministic-engineering.hardenedlinux.org/attestation/fleet-verification-summary/v1\","
          "\"predicate\":{\"verifier\":\"de.offline-attestation-verifier.v1\","
          "\"fleetId\":\"ai-patch-proposal\","
          "\"sysmlSha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
          "\"fleetPayloadSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
          "\"rootKeyId\":\"" ai-kid "\","
          "\"subjectCount\":1,"
          "\"verifiedSubjects\":[{\"subjectKey\":\"graph-witness-and-harness-confinement\","
          "\"subjectId\":\"threat.execution.graph-witness-and-harness-confinement\","
          "\"keyId\":\"" ai-kid "\",\"evidenceCount\":2}]}}"))
      (call-with-output-file stmt-path (lambda (p) (display payload-str p)))
      (def payload-b64 (base64-encode (string->utf8 payload-str)))
      (def payload-type "application/vnd.in-toto+json")
      (def pae (dsse-v1-pae payload-type payload-str))
      (def ai-sig (ed25519-sign-string (.get ai-kp private-key) pae))
      (def dsse-doc (make-hash-table))
      (hash-put! dsse-doc "payloadType" payload-type)
      (hash-put! dsse-doc "payload" payload-b64)
      (def sig-obj (make-hash-table))
      (hash-put! sig-obj "keyid" ai-kid)
      (hash-put! sig-obj "sig" ai-sig)
      (hash-put! dsse-doc "signatures" (list sig-obj))
      (call-with-output-file dsse-path (lambda (p) (write-json p dsse-doc) (newline p)))

      ;; Attack 7a: `ai-agent`-only DSSE statement MUST BE REJECTED when `--require-role human-approver` is enforced!
      (let-values (((st out)
                    (run-scheme-offline-cli
                      (string-append
                        "--json --verify-dsse-statement "
                        "--require-role human-approver "
                        "\"" dsse-path "\" \"" bundle-ts-path "\""))))
        (check (not (= st 0)) => #t)
        (check (and (string-contains out "\"ok\":false") #t) => #t))

      ;; Attack 7b: After genuine `human-approver` offline co-sign, 2-of-2 SoD (`ai-agent` + `human-approver`) PASSES!
      (def cosigned-path (path-expand "ai-proposal-cosigned.intoto.dsse.json" work-dir))
      (let-values (((st _out)
                    (run-scheme-offline-cli
                      (string-append
                        "--cosign-dsse-statement \"" dsse-path "\" "
                        "\"" (.get human-kp private-key) "\" "
                        "\"" (.get human-kp public-key) "\" "
                        "\"" bundle-ts-path "\" "
                        "\"" cosigned-path "\""))))
        (check-equal? st 0))
      (let-values (((st out)
                    (run-scheme-offline-cli
                      (string-append
                        "--json --verify-dsse-statement "
                        "--min-signatures 2 "
                        "--require-role ai-agent "
                        "--require-role human-approver "
                        "\"" cosigned-path "\" \"" bundle-ts-path "\""))))
        (check-equal? st 0)
        (check (and (string-contains out "\"ok\":true") #t) => #t))
      (run-process (list "rm" "-rf" work-dir)))

    (yuanxu-test-case/with
      (.o (:: @ yuanxu-testing-case-profile-prototype)
          max-idle-milliseconds: 120000
          max-duration-milliseconds: 240000
          sample-interval-milliseconds: 500
          collect-before-sample?: #t)
      "End-to-End Hostile AI Red-Team CLI (--check-ai-patch) admits safe tuning and blocks LLM-judge, security regressions, and AI self-approval fail-closed"
      ;; 1. Live subprocess positive control: safe AI parameter tuning on CaMeL/FIDES IFC -> exit 0, ok=true!
      (let-values (((st out)
                    (run-ai-patch-cli
                      "agent-ifc-capability --json --require-no-stepup --touch-dep ifcLeanPooTarget:traceBufferCapacity --sec-dep ifcLeanPooTarget:declassificationGateChecked --claim-reuse ifcLeanPooTarget")))
        (check-equal? st 0)
        (let ((doc (call-with-input-string out (cut read-json <> object-as-hash: #t))))
          (check-equal? (hash-get doc "schema") "de.ai-se.patch-admission-verdict.v1")
          (check-equal? (hash-get doc "ok") #t)
          (check-equal? (hash-get doc "admitted") #t)
          (check-equal? (hash-get doc "requiresHumanStepUp") #f)
          (check-equal? (length (hash-get doc "reusableSteps")) 2)))

      ;; 2. Live subprocess negative control: hostile AI injects `llm-judge` -> NON-ZERO EXIT, AR01 refusal!
      (let-values (((st out)
                    (run-ai-patch-cli
                      "agent-ifc-capability --json --extra-step llm-rubber:safety:llm-judge:bounded-interleaving")))
        (check (not (= st 0)) => #t)
        (let ((doc (call-with-input-string out (cut read-json <> object-as-hash: #t))))
          (check-equal? (hash-get doc "ok") #f)
          (check-equal? (hash-get doc "admitted") #f)
          (check-equal? (hash-get doc "requiresHumanStepUp") #t)
          (check-equal? (hash-get doc "reusableSteps") '())
          (check (pair? (hash-get doc "arFindings")) => #t)))

      ;; 3. In-process exact CLI parser & JSON verdict matrix (zero cold-gxi overhead):
      ;; 3a) AI patch edits SM35 Quint file -> exact impact closure isolates sm35QuintTarget!
      (let* ((r3a (run-check-ai-patch-verdict repo-root "graph-witness-and-harness-confinement"
                    '("--json" "--file" "packages/quint-models/threat/execution/graph-witness-and-harness-confinement/GraphWitnessAndHarnessConfinement.qnt")))
             (doc (.get r3a json-doc)))
        (check-equal? (hash-get doc "ok") #t)
        (check-equal? (hash-get doc "affectedSteps") '("sm35QuintTarget"))
        (check-equal? (hash-get doc "reusableSteps") '("sm35LeanPooTarget")))

      ;; 3b) Hostile AI mutates IFC `declassificationGateChecked` + claims reuse -> ok=#f, AR01!
      (let* ((r3b (run-check-ai-patch-verdict repo-root "agent-ifc-capability"
                    '("--json" "--touch-dep" "ifcLeanPooTarget:declassificationGateChecked"
                      "--sec-dep" "ifcLeanPooTarget:declassificationGateChecked"
                      "--claim-reuse" "ifcLeanPooTarget")))
             (doc (.get r3b json-doc)))
        (check-equal? (hash-get doc "ok") #f)
        (check-equal? (hash-get doc "admitted") #f)
        (check-equal? (hash-get doc "reusableSteps") '())
        (check (pair? (hash-get doc "arFindings")) => #t))

      ;; 3c) Hostile AI attempts `ai-agent:human-approver` self-approval on E-Stop breaker -> ok=#f, AR05!
      ;;     And `--require-no-stepup` rejects even clean host-mutating E-Stop patches without human step-up!
      (let* ((r3c (run-check-ai-patch-verdict repo-root "agent-tool-circuit-breaker"
                    '("--json" "--role-binding" "ai-agent:human-approver")))
             (doc-c (.get r3c json-doc))
             (r3d (run-check-ai-patch-verdict repo-root "agent-tool-circuit-breaker"
                    '("--json" "--require-no-stepup")))
             (doc-d (.get r3d json-doc)))
        (check-equal? (hash-get doc-c "ok") #f)
        (check-equal? (hash-get doc-c "admitted") #f)
        (check-equal? (hash-get doc-c "reusableSteps") '())
        (check-equal? (hash-get doc-d "ok") #f)
        (check-equal? (hash-get doc-d "admitted") #t)
        (check-equal? (hash-get doc-d "requiresHumanStepUp") #t)))

    (yuanxu-test-case/with
      (.o (:: @ yuanxu-testing-case-profile-prototype)
          max-idle-milliseconds: 120000
          max-duration-milliseconds: 240000
          sample-interval-milliseconds: 500
          collect-before-sample?: #t)
      "Multi-Subject AI Git-Diff Admission (--check-ai-diff) and AI Self-Modification Step-Up Guard"
      ;; 1. Multi-subject benign AI diff touching IFC + SM32 Quint files -> discovers ONLY 2 subjects,
      ;;    2 affected steps, 2 reusable steps, touchedGovernanceCore=#f, requiresHumanStepUp=#f!
      (let* ((r1 (run-check-ai-diff-verdict repo-root
                   '("--json" "--require-no-stepup"
                     "--file" "packages/quint-models/threat/execution/agent-ifc-capability/AgentIfcCapability.qnt"
                     "--file" "packages/quint-models/threat/execution/gitops-subprocess-confinement-and-arg-injection/GitopsSubprocessConfinementAndArgInjection.qnt")))
             (doc (.get r1 json-doc)))
        (check-equal? (hash-get doc "schema") "de.ai-se.changeset-admission-verdict.v1")
        (check-equal? (hash-get doc "ok") #t)
        (check-equal? (hash-get doc "admitted") #t)
        (check-equal? (hash-get doc "touchedGovernanceCore") #f)
        (check-equal? (hash-get doc "requiresHumanStepUp") #f)
        (check-equal? (hash-get doc "affectedSubjectCount") 2)
        (check-equal? (hash-get doc "totalAffectedSteps") 2)
        (check-equal? (hash-get doc "totalReusableSteps") 2))

      ;; 2. AI Self-Modification Guard: touching `ascent-rules.ss` or `10.154-*.sysml` forces
      ;;    `touchedGovernanceCore=#t` and `requiresHumanStepUp=#t` (blocks `--require-no-stepup`)!
      (let* ((r2a (run-check-ai-diff-verdict repo-root
                    '("--json" "--require-no-stepup"
                      "--file" "library/verification-flow/ascent-rules.ss")))
             (doc2a (.get r2a json-doc))
             (r2b (run-check-ai-diff-verdict repo-root
                    '("--json" "--require-no-stepup"
                      "--file" "docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml")))
             (doc2b (.get r2b json-doc)))
        (check-equal? (hash-get doc2a "touchedGovernanceCore") #t)
        (check-equal? (hash-get doc2a "requiresHumanStepUp") #t)
        (check-equal? (hash-get doc2a "ok") #f)
        (check-equal? (hash-get doc2b "touchedGovernanceCore") #t)
        (check-equal? (hash-get doc2b "requiresHumanStepUp") #t)
        (check-equal? (hash-get doc2b "ok") #f))

      ;; 3. Host-mutating E-Stop diff automatically escalates `requiresHumanStepUp=#t`!
      (let* ((r3 (run-check-ai-diff-verdict repo-root
                   '("--json" "--require-no-stepup"
                     "--file" "packages/quint-models/threat/execution/agent-tool-circuit-breaker/AgentToolCircuitBreaker.qnt")))
             (doc3 (.get r3 json-doc)))
        (check-equal? (hash-get doc3 "admitted") #t)
        (check-equal? (hash-get doc3 "requiresHumanStepUp") #t)
        (check-equal? (hash-get doc3 "ok") #f))

      ;; 4. Live subprocess `--check-ai-diff --json`: hostile `llm-judge` on any affected subject
      ;;    refuses the entire changeset fail-closed (non-zero exit, ok=#f, totalReusableSteps=0)!
      (yuanxu-test-checkpoint 'before-ai-diff-cli)
      (let* ((cmd (string-append
                    "cd \"" repo-root "\" && GERBIL_PATH=\"$PWD/.gerbil\" "
                    "gxi -:max-heap=2G,debug=q t/support/verification-flow-runner.ss "
                    "--check-ai-diff --json "
                    "--file packages/quint-models/threat/execution/agent-ifc-capability/AgentIfcCapability.qnt "
                    "--extra-step threat.execution.agent-ifc-capability:llm-hack:safety:llm-judge:bounded-interleaving"))
             (proc (open-process
                     (list path: "/bin/bash"
                           arguments: (list "-euo" "pipefail" "-c" cmd)
                           stdin-redirection: #f
                           stdout-redirection: #t
                           stderr-redirection: #f)))
             (out (read-all-as-string proc))
             (st (process-status proc)))
        (close-port proc)
        (yuanxu-test-checkpoint 'after-ai-diff-cli)
        (check (not (= st 0)) => #t)
        (let ((doc4 (call-with-input-string out (cut read-json <> object-as-hash: #t))))
          (check-equal? (hash-get doc4 "ok") #f)
          (check-equal? (hash-get doc4 "admitted") #f)
          (check-equal? (hash-get doc4 "totalReusableSteps") 0))))

    (yuanxu-test-case "Live AI Security Posture Matrix (--ai-security-posture --json/--markdown) aggregates all 40 subjects across 5 Threat domains with zero AR findings"
      (let* ((res (run-ai-security-posture-report repo-root))
             (doc (.get res json-doc))
             (doms (hash-get doc "domains"))
             (stepups (hash-get doc "stepUpRequiredSubjects"))
             (md (format-ai-security-posture-markdown (.get res posture))))
        (check-equal? (.get res ok?) #t)
        (check-equal? (hash-get doc "schema") "de.ai-se.security-posture-matrix.v1")
        (check-equal? (hash-get doc "ok") #t)
        (check-equal? (hash-get doc "totalSubjects") 40)
        (check-equal? (hash-get doc "engineeringSubjects") 5)
        (check-equal? (hash-get doc "aiSecuritySubjects") 35)
        (check-equal? (hash-get doc "totalEngines") 83)
        (check-equal? (hash-get doc "arFindingsCount") 0)
        (check-equal? (hash-get doc "admittedCount") 40)
        (check (> (hash-get doc "totalCountermodels") 120) => #t)
        (check (> (hash-get doc "totalLeanTheorems") 480) => #t)
        (check-equal? (hash-get doms "engineering") 5)
        (check-equal? (hash-get doms "threat.execution") 17)
        (check-equal? (hash-get doms "threat.identity") 5)
        (check-equal? (hash-get doms "threat.zero-trust") 6)
        (check-equal? (hash-get doms "threat.supply-chain") 3)
        (check-equal? (hash-get doms "threat.protocol") 4)
        (check (and (member "oauth-revocation-recovery" stepups) #t) => #t)
        (check (and (member "webauthn-passkey-ceremony" stepups) #t) => #t)
        (check (and (string-contains md "# AI Security & Multi-Method Verification Posture Matrix") #t) => #t)
        (check (and (string-contains md "threat.supply-chain") #t) => #t)
        (check (and (string-contains md "webauthn-passkey-ceremony") #t) => #t)))

    (yuanxu-test-case "Red-Team Design-Bug Exploits (D60): Path-Canonicalization Bypass, Strict AR05 Anti-Dual-Hatting, AR01 Claim-Smuggling, Extra-Step Smuggling, Multi-Edge DAG, and SysML-Native GovernanceCoreGuard"
      (def sysml-path
        (path-expand
          "docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml"
          repo-root))
      (def json-text (run-process (list "sysml" "-convert" "api-json" sysml-path)))
      (def parsed (call-with-input-string json-text (cut read-json <> object-as-hash: #t)))
      (def projected (sysml-api-json->governance-facts parsed))
      (def base-ai (.get projected ai-governance-sources))
      (def guard (.get projected governance-core-guard))

      ;; 1. Zero-Hardcoding SysML-Native GovernanceCoreGuard Projection Check
      (check-equal? (.get guard exact-paths) +fallback-governance-core-exact-paths+)
      (check-equal? (.get guard path-prefixes) +fallback-governance-core-path-prefixes+)
      (check (and (member "t/support/verification-flow-runner.ss" (.get guard exact-paths)) #t) => #t)
      (check (and (member "Justfile" (.get guard exact-paths)) #t) => #t)
      (check (and (member "packages/lean-models/lakefile.lean" (.get guard exact-paths)) #t) => #t)
      (check (and (member "packages/lean-models/lakefile.toml" (.get guard exact-paths)) #t) => #t)
      (check (and (member "t/harness/run-offline-verifier.sh" (.get guard exact-paths)) #t) => #t)
      (check-equal? (governance-core-path? "t/harness/offline-verifier/crypto.ts" guard) #t)
      (check-equal? (governance-core-path? "docs/../t/harness/offline-verifier/verify.ts" guard) #t)
      (check-equal? (governance-core-path? "t/harness/verify-framework/executors.ts" guard) #t)
      (check-equal? (governance-core-path? "t/harness/funflow-exec/engine.ss" guard) #t)
      (check-equal? (governance-core-path? "t/support/offline-verifier/crypto.ss" guard) #t)
      (check-equal? (governance-core-path? "docs/../t/support/verification-flow/engine-ops.ss" guard) #t)
      (check-equal? (length (.get guard authorized-role-bindings)) 3)

      ;; 2. Exploit A (Path-Canonicalization Bypass of Self-Modification Guard & Change-Impact Frontier)
      (check-equal? (governance-core-path? "docs/../library/verification-flow/ascent-rules.ss" guard) #t)
      (check-equal? (governance-core-path? "././library/verification-flow/rules.ss" guard) #t)
      (check-equal? (governance-core-path? "library//./verification-flow/rules.ss" guard) #t)
      (check-equal? (governance-core-path? "docs\\..\\Justfile" guard) #t)
      (check-equal? (governance-core-path? "t/support/verification-flow-runner.ss" guard) #t)
      (check-equal? (governance-core-path? "packages/lean-models/lakefile.lean" guard) #t)
      ;; Non-normalized model path MUST still map to its SysML subject (never silently skipped!)
      (let* ((v-trav (evaluate-ai-changeset-admission
                       projected
                       '("packages/quint-models/threat/identity/../identity/oauth-revocation-recovery/OAuthRevocationRecovery.qnt"))))
        (check-equal? (.get v-trav admitted?) #t)
        (check-equal? (.get v-trav requires-human-stepup?) #t)
        (check-equal? (length (.get v-trav subject-verdicts)) 1)
        (check-equal? (.get (car (.get v-trav subject-verdicts)) subject-key) "oauth-revocation-recovery"))
      ;; Hostile escaping / absolute / NUL paths MUST fail closed (`admitted? = #f`, `requires-human-stepup? = #t`)
      (for-each
        (lambda (evil-path)
          (check-equal? (canonicalize-repo-relative-path evil-path) #f)
          (let ((v-evil (evaluate-ai-changeset-admission projected (list evil-path))))
            (check-equal? (.get v-evil admitted?) #f)
            (check-equal? (.get v-evil requires-human-stepup?) #t)
            (check-equal? (.get v-evil hostile-paths) (list evil-path))))
        (list "../outside-repo/evil.ss"
              "a/../../etc/passwd"
              "/etc/passwd"
              (string-append "library/verification-flow/rules.ss" (string #\nul) ".txt")))

      ;; 3. Exploit B (AR01 Claim-Kind Smuggling & AR05 Alias / Dual-Hatting Role-SoD Attacks)
      (let* ((sm30-sid "threat.execution.stepup-attestation-and-host-effect-confinement")
             (sm30-src (filter-ai-governance-sources-for-subject base-ai sm30-sid))
             ;; B1: `de-quint` claiming `unbounded-invariant` (unauthorized claim-kind smuggling!)
             (claim-smug
               (alist-replace sm30-src 'flow_step
                 (cons (list "smuggledStep" sm30-sid "fake-unbounded" "de-quint" "unbounded-invariant")
                       (alist-ref sm30-src 'flow_step '()))))
             ;; B2: `ci-runner` escalating to `human-approver`
             (ci-esc
               (alist-replace sm30-src 'declared_role_binding
                 (list (list sm30-sid "human-approver" "human-approver")
                       (list sm30-sid "ci-runner" "human-approver"))))
             ;; B3: `human-approver` dual-hatting as `policy-admin`
             (dual-hp
               (alist-replace sm30-src 'declared_role_binding
                 (list (list sm30-sid "human-approver" "human-approver")
                       (list sm30-sid "human-approver" "policy-admin"))))
             ;; B4: `policy-admin` dual-hatting as `human-approver`
             (dual-ph
               (alist-replace sm30-src 'declared_role_binding
                 (list (list sm30-sid "human-approver" "human-approver")
                       (list sm30-sid "policy-admin" "human-approver"))))
             (r-smug (reason-ai-security-governance claim-smug))
             (r-ci (reason-ai-security-governance ci-esc))
             (r-hp (reason-ai-security-governance dual-hp))
             (r-ph (reason-ai-security-governance dual-ph)))
        (check (pair? ((.ref r-smug 'rows-of) 'ar01_finding)) => #t)
        (check-equal? ((.ref r-smug 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r-ci 'rows-of) 'ar05_finding)
                      (list (list sm30-sid "human-approver" "unauthorized-role-authority-binding")))
        (check-equal? ((.ref r-ci 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r-hp 'rows-of) 'ar05_finding)
                      (list (list sm30-sid "policy-admin" "unauthorized-role-authority-binding")))
        (check-equal? ((.ref r-hp 'rows-of) 'ai_governance_admitted) '())
        (check-equal? ((.ref r-ph 'rows-of) 'ar05_finding)
                      (list (list sm30-sid "human-approver" "unauthorized-role-authority-binding")))
        (check-equal? ((.ref r-ph 'rows-of) 'ai_governance_admitted) '()))

      ;; 4. Exploit C (Extra-Step / Extra-Role Smuggling on Untouched & Unknown Subjects)
      (let* ((v-smug-untouched
               (evaluate-ai-changeset-admission
                 projected
                 '("README.org")
                 extra-flow-steps: '(("sneaky-llm" "threat.identity.oauth-revocation-recovery"
                                      "sneaky" "llm-judge" "bounded-interleaving"))))
             (v-smug-unknown
               (evaluate-ai-changeset-admission
                 projected
                 '("README.org")
                 extra-role-bindings: '(("phantom.subject" "human-approver" "policy-admin")))))
        (check-equal? (.get v-smug-untouched admitted?) #f)
        (check-equal? (.get v-smug-untouched requires-human-stepup?) #t)
        (check-equal? (.get v-smug-unknown admitted?) #f)
        (check-equal? (.get v-smug-unknown requires-human-stepup?) #t))

      ;; 5. Exploit D (sysml-compiler Multi-Edge Topological DAG Preservation & Cycle Rejection)
      (let* ((mk-ts (lambda (nm)
                      (.o bind-these: #f
                          name: nm
                          family: 'de-lean-poo
                          obligation: 'lean-unbounded-closure
                          claim-kind: 'unbounded-invariant
                          operation: 'run-lean-lake-check
                          stateful-quint?: #f
                          mutability: "M1-immutable-proof"
                          produces: '()
                          consumes: '()
                          requires-premises: '()
                          supports-premises: '()
                          countermodels: '()
                          input-files: '()
                          attrs: '(("module" . "Engineering.LeaseFencing")))))
             (chain-spec
               (.o bind-these: #f
                   part-name: "multiEdgeChain"
                   subject-key: "multi-edge-chain"
                   identity: "engineering.multi-edge-chain"
                   factors: '("bounded-concurrency")
                   ai-controls: '()
                   ai-role-bindings: '()
                   os-containment: '()
                   dag-edges: '(("stepA" "stepB") ("stepB" "stepC"))
                   correspondence-bridges: '()
                   targets: (list (mk-ts "stepC") (mk-ts "stepB") (mk-ts "stepA") (mk-ts "stepParallel"))))
             (compiled (compile-sysml-subject-spec chain-spec))
             (step-ids (map (lambda (st) (.get st identity)) (.get (.get compiled subject) steps))))
        ;; ALL 3 chained steps preserved in topological order A -> B -> C, plus parallel arm!
        (check-equal? step-ids '(stepA stepB stepC stepParallel))
        ;; Cyclic DAG MUST fail closed with an error!
        (check-exception
          (compile-sysml-subject-spec
            (.o bind-these: #f
                part-name: "cyclicChain"
                subject-key: "cyclic-chain"
                identity: "engineering.cyclic-chain"
                factors: '("bounded-concurrency")
                ai-controls: '()
                ai-role-bindings: '()
                os-containment: '()
                dag-edges: '(("stepA" "stepB") ("stepB" "stepA"))
                correspondence-bridges: '()
                targets: (list (mk-ts "stepA") (mk-ts "stepB"))))
          error?)))

    (yuanxu-test-case "Red-Team Subprocess/Git Injection, Gerbil Dual-Role SoD Collusion, Symlink Defense & Canonical Tie-Break Parity (D61)"
      (def marker-file "/tmp/de-d61-redteam-pwned-marker")
      (when (file-exists? marker-file) (delete-file marker-file))

      ;; 1. Shell & Path-Traversal Injection against all 4 engine drivers MUST fail closed BEFORE spawning bash!
      (check-exception
        (dispatch-verification-operation repo-root 'evilQuint 'run-quint-plan
          (list (cons 'quint-file "$(touch /tmp/de-d61-redteam-pwned-marker)")
                (cons 'quint-main "safe_main")
                (cons 'itf-subdir "safe-sub")))
        error?)
      (check-exception
        (dispatch-verification-operation repo-root 'evilQuintDir 'run-quint-plan
          (list (cons 'quint-file "packages/quint-models/a.qnt")
                (cons 'quint-main "safe_main")
                (cons 'itf-subdir "../../etc")))
        error?)
      (check-exception
        (dispatch-verification-operation repo-root 'evilLeanHeredoc 'run-lean-lake-check
          (list (cons 'lake-root "packages/lean-models")
                (cons 'lean-module "DeterministicEngineering.Core.Order")
                (cons 'theorems (list "thm\nLEAN_EOF\ntouch /tmp/de-d61-redteam-pwned-marker"))))
        error?)
      (check-exception
        (dispatch-verification-operation repo-root 'evilCbmc 'run-source-contract
          (list (cons 'subject-dir "subjects/c-mem")
                (cons 'tool 'cbmc)
                (cons 'cbmc-files (list "a.c; touch /tmp/de-d61-redteam-pwned-marker"))))
        error?)
      (check-exception
        (dispatch-verification-operation repo-root 'evilOracle 'run-contained-oracle
          (list (cons 'crate-dir "../escape")
                (cons 'itf-subdir "safe-sub")))
        error?)
      (check-equal? (file-exists? marker-file) #f)

      ;; 2. Git Option Injection (`--base --output=...`) MUST fail closed!
      (check-exception
        (run-check-ai-diff-verdict repo-root '("--base" "--output=/tmp/de-d61-redteam-pwned-marker"))
        error?)
      (check-equal? (file-exists? marker-file) #f)

      ;; 3. Pure Scheme Role-SoD Collusion & Injective Distinct-Key Matching (mirrors TS 1-to-1)
      (check-equal? (forbidden-sod-role-collision? '("ai-agent" "human-approver")) #t)
      (check-equal? (forbidden-sod-role-collision? '("ai-agent" "policy-admin")) #t)
      (check-equal? (forbidden-sod-role-collision? '("human-approver" "policy-admin")) #t)
      (check-equal? (forbidden-sod-role-collision? '("ci-builder" "security-auditor")) #f)
      (check-equal?
        (can-assign-distinct-keys-to-roles?
          '("k1")
          (lambda (_) '("ci-builder" "security-auditor"))
          '("ci-builder" "security-auditor"))
        #f)
      (check-equal?
        (can-assign-distinct-keys-to-roles?
          '("k1" "k2")
          (lambda (k) (if (equal? k "k1") '("ci-builder" "security-auditor") '("security-auditor")))
          '("ci-builder" "security-auditor"))
        #t)

      ;; 4. Total 6-tuple lexicographic canonical report framing (invariant under same-step permutation)
      (let* ((ev1 '("sharedStep" "obl-a" "de-quint" "bounded-interleaving" "pass" "d1"))
             (ev2 '("sharedStep" "obl-b" "de-quint" "bounded-interleaving" "pass" "d2"))
             (p1 (canonical-report-signing-payload "sub" "req" "ok" #t '("sub") (list ev1 ev2) '(("sharedStep" . "tc1"))))
             (p2 (canonical-report-signing-payload "sub" "req" "ok" #t '("sub") (list ev2 ev1) '(("sharedStep" . "tc1")))))
        (check-equal? p1 p2))

      ;; 5. Live Gerbil `offline-attestation-verifier.ss` rejects single-key dual-role SoD collusion & symlinked trust stores!
      (let* ((work-dir (path-expand ".data/test-runs/d61-gerbil-sod-drill" repo-root))
             (k-dir (path-expand "collude-key" work-dir)))
        (run-process (list "rm" "-rf" work-dir))
        (create-directory* k-dir)
        (let* ((kp (ensure-cache-signing-keypair! k-dir))
               (kid (.get kp key-id))
               (pub (.get kp public-key))
               (priv (.get kp private-key))
               (ts-path (path-expand "collude-trust.json" work-dir))
               (ts-symlink (path-expand "collude-trust-link.json" work-dir))
               (dsse-path (path-expand "collude.dsse.json" work-dir))
               (stmt-json
                 (call-with-output-string
                   (lambda (p)
                     (write-json p
                       (hash ("_type" "https://in-toto.io/Statement/v1")
                             ("subject"
                              (list (hash ("name" "sysml:10.154-multi-method-funflow-runnable-architecture")
                                          ("digest" (hash ("sha256" "sysmlsha"))))
                                    (hash ("name" "fleet:d61-fleet")
                                          ("digest" (hash ("sha256" "fleetsha"))))))
                             ("predicateType"
                              "https://deterministic-engineering.hardenedlinux.org/attestation/fleet-verification-summary/v1")
                             ("predicate"
                              (hash ("verifier" "de.offline-attestation-verifier.v1")
                                    ("fleetId" "d61-fleet")
                                    ("sysmlSha256" "sysmlsha")
                                    ("fleetPayloadSha256" "fleetsha")
                                    ("rootKeyId" kid)
                                    ("subjectCount" 1)
                                    ("verifiedSubjects"
                                     (list (hash ("subjectKey" "demo") ("subjectId" "demo.id")
                                                 ("keyId" kid) ("evidenceCount" 1)))))))))))
               (pae (dsse-v1-pae "application/vnd.in-toto+json" stmt-json))
               (sig (ed25519-sign-string priv pae))
               (dsse-env
                 (hash ("payloadType" "application/vnd.in-toto+json")
                       ("payload" (base64-encode (string->utf8 stmt-json)))
                       ("signatures" (list (hash ("keyid" kid) ("sig" sig)))))))
          (call-with-output-file dsse-path (lambda (p) (write-json p dsse-env) (newline p)))
          (run-process
            (list "/bin/bash" "-euo" "pipefail" "-c"
                  (string-append
                    "cd " (posix-shell-quote repo-root)
                    " && GERBIL_PATH=\"$PWD/.gerbil\" gxi -:max-heap=2G,debug=q "
                    "t/support/offline-attestation-verifier.ss --export-trust-bundle "
                    (posix-shell-quote ts-path)
                    " --role " (posix-shell-quote (string-append kid "=ai-agent"))
                    " --role " (posix-shell-quote (string-append kid "=human-approver"))
                    " " (posix-shell-quote pub))))
          (run-process (list "ln" "-s" ts-path ts-symlink))
          ;; Gerbil offline verifier MUST reject dual-hatted key AND symlinked trust store!
          (let* ((cmd-collude
                   (string-append
                     "cd " (posix-shell-quote repo-root)
                     " && GERBIL_PATH=\"$PWD/.gerbil\" gxi -:max-heap=2G,debug=q "
                     "t/support/offline-attestation-verifier.ss --json --verify-dsse-statement "
                     "--require-role human-approver "
                     (posix-shell-quote dsse-path) " " (posix-shell-quote ts-path)))
                 (p1 (open-process (list path: "/bin/bash" arguments: (list "-c" cmd-collude)
                                         stdin-redirection: #f stdout-redirection: #t stderr-redirection: #t)))
                 (o1 (read-all-as-string p1))
                 (st1 (process-status p1))
                 (cmd-sym
                   (string-append
                     "cd " (posix-shell-quote repo-root)
                     " && GERBIL_PATH=\"$PWD/.gerbil\" gxi -:max-heap=2G,debug=q "
                     "t/support/offline-attestation-verifier.ss --json --verify-trust-store "
                     (posix-shell-quote ts-symlink)))
                 (p2 (open-process (list path: "/bin/bash" arguments: (list "-c" cmd-sym)
                                         stdin-redirection: #f stdout-redirection: #t stderr-redirection: #t)))
                 (o2 (read-all-as-string p2))
                 (st2 (process-status p2)))
            (close-port p1)
            (close-port p2)
            (check (not (= st1 0)) => #t)
            (check (and (string-contains o1 "\"ok\":false") #t) => #t)
            (check (not (= st2 0)) => #t)
            (check (and (string-contains o2 "\"ok\":false") #t) => #t)))))))
