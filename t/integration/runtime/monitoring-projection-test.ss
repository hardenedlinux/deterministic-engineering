;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import :std/test
        :clan/poo/object
        (only-in :deterministic-engineering/library/verification-flow/monitoring-projection
                 DeModuleMonitoringCatalog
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
      (check-equal? (> (length DeModuleMonitoringCatalog) 5) #t))))
