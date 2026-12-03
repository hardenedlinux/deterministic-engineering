;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import :std/test
        :clan/poo/object
        (only-in :deterministic-engineering/library/verification-flow/monitoring-projection
                 DeCanonicalAspLenses
                 DeModuleMonitoringCatalog
                 lookup-de-monitoring-spec
                 project-yuanxu-init-intent
                 project-de-monitoring-from-yuanxu-intent))
(export monitoring-projection-test)

(def monitoring-projection-test
  (test-suite "DE-owned Yuanxu monitoring projection"
    (test-case "explicit Yuanxu selection monitors strictly enabled DE modules and activates monotonic packs"
      (def proj
        (project-de-monitoring-from-yuanxu-intent
         yuanxu-init-sexp:
         "(import :tao3k/yuanxu/module-system/selection/init-syntax)
          (yuanxu! :load-modules \"./library\" mode: explicit mount: Library
            :profiles (assurance.bounded-proof bound.standard)
            (backpressure-tokio-rayon))"
         target-repo: "rust-worker"
         changed-paths: '("src/auth.rs" "src/queue.rs")
         open-edb-signals: '("auth-boundary-check")))
      (check-equal? (.get proj activation-mode) "yuanxu-explicit")
      (check-equal? (.get proj yuanxu-valid?) #t)
      (check-equal? (.get proj enabled-modules) '("backpressure-tokio-rayon"))
      (check-equal? (if (member "unbounded-channel" (.get proj required-asp-lenses)) #t #f) #t)
      (check-equal? (length (.get proj feature-rule-packs)) 1)
      (check-equal? (.get (car (.get proj feature-rule-packs)) pack-id) "de-backpressure-tokio-rayon")
      ;; Explicit selection did NOT enable `gateway-profiles`, so auth models stay excluded.
      (check-equal? (if (member "gateway-profiles" (.get proj enabled-modules)) #t #f) #f)
      (check-equal? (.get proj action-authorized?) #f))

    (test-case "auto Yuanxu selection respects disable: #t exclusions while fusing ASP Open EDB signals"
      (def proj
        (project-de-monitoring-from-yuanxu-intent
         yuanxu-init-sexp:
         "(import :tao3k/yuanxu/module-system/selection/init-syntax)
          (yuanxu! :load-modules \"./library\" mode: auto profile: rust mount: Library
            (gateway-profiles disable: #t))"
         target-repo: "svc"
         changed-paths: '("src/auth.rs" "src/worker.rs")
         open-edb-signals: '("auth-boundary-check" "unbounded-channel")))
      (check-equal? (.get proj activation-mode) "yuanxu-auto")
      (check-equal? (if (member "gateway-profiles" (.get proj disabled-modules)) #t #f) #t)
      (check-equal? (if (member "gateway-profiles" (.get proj enabled-modules)) #t #f) #f)
      (check-equal? (if (member "backpressure-tokio-rayon" (.get proj enabled-modules)) #t #f) #t))

    (test-case "computed Yuanxu disable expression fails closed with zero eval"
      (def proj
        (project-de-monitoring-from-yuanxu-intent
         yuanxu-init-sexp: "(yuanxu! mode: explicit (source-contracts disable: (error \"must not execute\")))"
         target-repo: "untrusted"))
      (check-equal? (.get proj yuanxu-valid?) #f)
      (check-equal? (string? (.get proj yuanxu-error)) #t)
      (check-equal? (.get proj recommended-formal-models) '())
      (check-equal? (.get proj formal-library-entries) '())
      (check-equal? (.get proj action-authorized?) #f))

    (test-case "BUG-R36/R37: oversize yuanxu init.ss fails closed within hard byte budget with empty library catalog"
      (def huge-init (make-string 300000 #\space))
      (def proj
        (project-de-monitoring-from-yuanxu-intent
         yuanxu-init-sexp: huge-init
         target-repo: "dos-target"))
      (check-equal? (.get proj yuanxu-valid?) #f)
      (check-equal? (string? (.get proj yuanxu-error)) #t)
      (check-equal? (.get proj recommended-formal-models) '())
      (check-equal? (.get proj formal-library-entries) '())
      (check-equal? (.get proj action-authorized?) #f))

    (test-case "fallback mode without Yuanxu init still infers from ASP Open EDB signals"
      (def proj
        (project-de-monitoring-from-yuanxu-intent
         target-repo: "wallet"
         changed-paths: '("src/wallet.rs")
         open-edb-signals: '("toctou-check-mutate")))
      (check-equal? (.get proj activation-mode) "signal-inferred-fallback")
      (check-equal? (if (member "mvcc-ssi-write-skew" (.get proj enabled-modules)) #t #f) #t)
      (check-equal? (> (length DeModuleMonitoringCatalog) 10) #t))

    (test-case "aligns Marlin ASP Open EDB domain signals (B14-B21, R11-R17) and case-insensitive paths"
      ;; Canonical ASP lens SSOT covers all Marlin open_edb.rs + focus_signals.rs lenses
      (check-equal? (if (member "toctou-check-mutate" DeCanonicalAspLenses) #t #f) #t)
      (check-equal? (if (member "defensive-swallow-candidate" DeCanonicalAspLenses) #t #f) #t)
      (check-equal? (if (member "crypto-boundary" DeCanonicalAspLenses) #t #f) #t)

      ;; B18-B21 signals from Marlin open_edb.rs activate defensive-governance + B18-B21 Quint models
      (def proj-b18
        (project-de-monitoring-from-yuanxu-intent
         target-repo: "tenant-service"
         changed-paths: '("src/handler.rs")
         open-edb-signals: '("zk_selective" "geo_residency" "model_weight")))
      (check-equal? (if (member "defensive-governance" (.get proj-b18 enabled-modules)) #t #f) #t)
      (def b18-model-ids (map (lambda (m) (.get m model-id)) (.get proj-b18 recommended-formal-models)))
      (check-equal? (if (member "zk-selective-disclosure" b18-model-ids) #t #f) #t)
      (check-equal? (if (member "geo-residency-sovereignty" b18-model-ids) #t #f) #t)
      (check-equal? (if (member "federated-org-reciprocity" b18-model-ids) #t #f) #t)
      (check-equal? (if (member "model-weight-inference-attestation" b18-model-ids) #t #f) #t)

      ;; Frontier pillars R11/R13/R15/R17 activate on ASP signals & case-insensitive paths
      (def proj-frontier
        (project-de-monitoring-from-yuanxu-intent
         target-repo: "AgentHarness"
         changed-paths: '("src/AuthHandler.ts" "src/McpRegistry.rs")
         open-edb-signals: '("MEMORY_GRAFT" "multi-agent-delegation" "sandbox-escape")))
      (check-equal? (if (member "gateway-profiles" (.get proj-frontier enabled-modules)) #t #f) #t)
      (check-equal? (if (member "mcp-tool-supply-chain-integrity" (.get proj-frontier enabled-modules)) #t #f) #t)
      (check-equal? (if (member "memory-graft-provenance-fence" (.get proj-frontier enabled-modules)) #t #f) #t)
      (check-equal? (if (member "multi-agent-delegation-fence" (.get proj-frontier enabled-modules)) #t #f) #t)
      (check-equal? (if (member "skill-supply-chain-sandbox-fence" (.get proj-frontier enabled-modules)) #t #f) #t)
      (check-equal? (object? (lookup-de-monitoring-spec "transparency-witness-quorum")) #t))

    (test-case "BUG-R51: R19/R21/R23 signals, cyclic/DAG S-exp bombs, non-string init, and disable precedence"
      ;; 1. R19/R21/R23 ASP signals activate the new frontier specs without false-matching ordinary words like `excavate`.
      (def proj-r19-23
        (project-de-monitoring-from-yuanxu-intent
         target-repo: "agent-mesh"
         changed-paths: '("src/excavate.rs")
         open-edb-signals: '("cot-monitorability" "a2a-protocol" "slopsquatting")))
      (check-equal? (if (member "cot-monitorability-control-protocol" (.get proj-r19-23 enabled-modules)) #t #f) #t)
      (check-equal? (if (member "a2a-verifiable-authorization-fence" (.get proj-r19-23 enabled-modules)) #t #f) #t)
      (check-equal? (if (member "slopsquatting-dependency-fence" (.get proj-r19-23 enabled-modules)) #t #f) #t)
      ;; Ordinary path containing "cva" substring must NOT false-trigger A2A spec.
      (def proj-no-fp
        (project-de-monitoring-from-yuanxu-intent
         target-repo: "geo-tool"
         changed-paths: '("src/excavate.rs")
         open-edb-signals: '()))
      (check-equal? (if (member "a2a-verifiable-authorization-fence" (.get proj-no-fp enabled-modules)) #t #f) #f)

      ;; 2. R7RS cyclic datum-label `#1=(a . #1#)` & DAG sharing bomb fail closed with zero hang/OOM.
      (def proj-cycle
        (project-de-monitoring-from-yuanxu-intent
         yuanxu-init-sexp: "(yuanxu! mode: explicit #1=(gateway-profiles . #1#))"
         target-repo: "dos-cycle"))
      (check-equal? (.get proj-cycle yuanxu-valid?) #f)
      (check-equal? (.get proj-cycle activation-mode) "yuanxu-invalid")
      (check-equal? (.get proj-cycle recommended-formal-models) '())
      (check-equal? (.get proj-cycle formal-library-entries) '())

      (def proj-dag-bomb
        (project-de-monitoring-from-yuanxu-intent
         yuanxu-init-sexp: "(yuanxu! mode: explicit #0=(a . a) #1=(#0# . #0#) #2=(#1# . #1#))"
         target-repo: "dos-dag"))
      (check-equal? (.get proj-dag-bomb yuanxu-valid?) #f)
      (check-equal? (.get proj-dag-bomb activation-mode) "yuanxu-invalid")

      ;; 3. Non-string yuanxu-init-sexp fails closed instead of silently falling back.
      (def proj-bad-type
        (project-de-monitoring-from-yuanxu-intent
         yuanxu-init-sexp: 12345
         target-repo: "bad-type"))
      (check-equal? (.get proj-bad-type yuanxu-valid?) #f)
      (check-equal? (.get proj-bad-type activation-mode) "yuanxu-invalid")

      ;; 4. Hostile non-list changed-paths / open-edb-signals / non-string target-repo do not crash.
      (def proj-malformed-ctx
        (project-de-monitoring-from-yuanxu-intent
         target-repo: #f
         changed-paths: '("src/ok.rs" #f 42)
         open-edb-signals: "not-a-list"))
      (check-equal? (.get proj-malformed-ctx activation-mode) "signal-inferred-fallback")
      (check-equal? (.get proj-malformed-ctx action-authorized?) #f))

    (test-case "10.225: compiler-type-soundness & Aeneas LLBC project orthogonal Quint-vs-Lean dispatch without Quint inflation"
      (def proj-pr1507
        (project-de-monitoring-from-yuanxu-intent
         target-repo: "gerbil-pr1507"
         changed-paths: '("src/gerbil/compiler/gambit.ss" "src/gerbil/compiler/ir-lazy.ss")
         open-edb-signals: '("unchecked-lowering-escape" "init-escape-boundary")))
      (check-equal? (if (member "compiler-type-soundness" (.get proj-pr1507 enabled-modules)) #t #f) #t)
      (check-equal? (if (member "unchecked-lowering-escape" (.get proj-pr1507 required-asp-lenses)) #t #f) #t)
      (check-equal? (if (member "debug-only-admission-guard" (.get proj-pr1507 required-asp-lenses)) #t #f) #t)
      (def comp-dispatch (.get proj-pr1507 formal-method-dispatch))
      (check-equal? (.get comp-dispatch profile-id) 'compiler-lowering-and-escape-soundness)
      (check-equal? (.get comp-dispatch quint-role) 'required)
      (check-equal? (.get comp-dispatch lean-role) 'required)
      (check-equal? (.get comp-dispatch bridge-kind) 'typed-ir-to-lean-and-quint)
      (check-equal? (.get comp-dispatch forbid-quint-inflation?) #t)
      (check-equal? (if (ormap (lambda (p) (equal? (.get p pack-id) "de-compiler-soundness-g2"))
                               (.get proj-pr1507 feature-rule-packs))
                      #t #f)
                    #t)

      ;; Aeneas LLBC verification routes strictly to Lean (quint-role: 'not-applicable) — zero Quint inflation!
      (def proj-aeneas
        (project-de-monitoring-from-yuanxu-intent
         target-repo: "aeneas-rust-core"
         changed-paths: '("proofs/aeneas/lib.lean")
         open-edb-signals: '("aeneas" "charon" "llbc")))
      (check-equal? (if (member "aeneas-llbc-tcb-integrity" (.get proj-aeneas enabled-modules)) #t #f) #t)
      (def aeneas-dispatch (.get proj-aeneas formal-method-dispatch))
      (check-equal? (.get aeneas-dispatch profile-id) 'aeneas-llbc-functional-verification)
      (check-equal? (.get aeneas-dispatch quint-role) 'not-applicable)
      (check-equal? (.get aeneas-dispatch lean-role) 'required)
      (check-equal? (.get aeneas-dispatch bridge-kind) 'aeneas-llbc-to-lean))))
