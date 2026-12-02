;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import :std/test
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        :clan/poo/object
        (only-in :clan/poo/type validate)
        :deterministic-engineering/library/search-engine/types
        :deterministic-engineering/library/search-engine/config
        :deterministic-engineering/library/search-engine/func
        :deterministic-engineering/library/search-engine/interface)
(export search-engine-contract-test)

(def search-engine-contract-test
  (test-suite "search-engine domain contract, Quality-Diversity (MAP-Elites / MMR) & tier routing"

    (yuanxu-test-case "Config validates sealed CatalogConfigContract and exposes search.neuro-symbolic-engine"
      (validate (.get CatalogConfigContract value-contract) Config)
      (validate (.get CatalogScopeContract value-contract) (.get SearchEngine core exports))
      (check-equal? (.get Config entry identity) 'search.neuro-symbolic-engine)
      (check-equal? (.get Config entry family) 'search.neuro-symbolic-engine))

    (yuanxu-test-case "select-niche-diverse-rows prevents mode collapse and maximizes niche coverage"
      (def raw-rows
        '(("new" "a.rs" 10) ("new" "b.rs" 20) ("new" "c.rs" 30) ("new" "d.rs" 40)
          ("parse" "a.rs" 50) ("parse" "b.rs" 60)
          ("solve" "c.rs" 70)))
      (def collapsed-report (compute-diversity-coverage-report (list (car raw-rows) (cadr raw-rows) (caddr raw-rows))))
      (def diverse (select-niche-diverse-rows raw-rows 3))
      (def diverse-report (compute-diversity-coverage-report diverse))
      (check-equal? (.get collapsed-report mode-collapsed?) #t)
      (check-equal? (.get collapsed-report unique-niches) 1)
      (check-equal? (map car diverse) '("new" "parse" "solve"))
      (check-equal? (.get diverse-report mode-collapsed?) #f)
      (check-equal? (.get diverse-report unique-niches) 3))

    (yuanxu-test-case "select-mmr-diverse-items balances relevance against redundancy"
      ;; Three items: a1 (niche A, rel 0.95), a2 (niche A, rel 0.92), b1 (niche B, rel 0.85)
      ;; Same niche similarity = 1.0, different niche similarity = 0.0.
      ;; Under lambda = 0.5, after picking a1, b1 scores 0.5*0.85 - 0.5*0 = 0.425 > a2 (0.5*0.92 - 0.5*1.0 = -0.04).
      (def candidates '((a1 a 0.95) (a2 a 0.92) (b1 b 0.85)))
      (def picked
        (select-mmr-diverse-items
          candidates 2 0.5
          (lambda (x) (caddr x))
          (lambda (x y) (if (eq? (cadr x) (cadr y)) 1.0 0.0))))
      (check-equal? (map car picked) '(a1 b1)))

    (yuanxu-test-case "classify-search-tier-intent routes intents to narrowest sound tier"
      (check-equal? (classify-search-tier-intent 'regex-search) 'l0-fast-ram)
      (check-equal? (classify-search-tier-intent 'impact-analysis) 'l1-relational-ascent)
      (check-equal? (classify-search-tier-intent 'collision-detection) 'l1-relational-ascent)
      (check-equal? (classify-search-tier-intent 'placement-solving) 'l2-dusa-choice)
      (check-equal? (classify-search-tier-intent 'disambiguation) 'l2-dusa-choice))

    (yuanxu-test-case "compute-hybrid-impact-coverage and decompose-zero-hit-stems guard coverage & 0-hit recovery"
      (def cov (compute-hybrid-impact-coverage 11 4 11))
      (check-equal? (.get cov ast-coverage-pct) 36)
      (check-equal? (.get cov hybrid-coverage-pct) 100)
      (check-equal? (.get cov requires-lexical-fallback?) #t)
      (check-equal? (.get cov complete-coverage?) #t)
      (def stems (decompose-zero-hit-stems "blocked-continuation|ContinuationBlocked|ToolUseConsistency"))
      (check-equal? (and (member "blocked" stems)
                         (member "continuation" stems)
                         (member "tool" stems)
                         (member "consistency" stems)
                         #t)
                    #t))

    (yuanxu-test-case "Red-Team hardening: rejects NaN/Inf MMR lambda, defeats NaN candidate poisoning & splits CamelCase acronyms"
      ;; Non-finite lambda-weight or non-integer limit MUST fail closed
      (check-exception
        (select-mmr-diverse-items '((a 1.0)) 1 +nan.0 cadr (lambda (_a _b) 0.0))
        true)
      (check-exception
        (select-mmr-diverse-items '((a 1.0)) 1 +inf.0 cadr (lambda (_a _b) 0.0))
        true)
      (check-exception
        (select-niche-diverse-rows '(("a" 1)) 1.5)
        true)

      ;; A candidate with +nan.0 relevance MUST NOT poison cur-score and starve valid items
      (def mmr-res
        (select-mmr-diverse-items
          '((bad-nan +nan.0) (good-a 0.9) (good-b 0.8))
          2 0.5 cadr (lambda (_a _b) 0.0)))
      (check-equal? (map car mmr-res) '(good-a good-b))

      ;; Acronym boundary splitting: HTTPServer -> http + server
      (def acro-stems (decompose-zero-hit-stems "HTTPServerHandler"))
      (check-equal? (and (member "http" acro-stems)
                         (member "server" acro-stems)
                         (member "handler" acro-stems)
                         #t)
                    #t)

      ;; BUG-R59: Negative / non-integer hybrid coverage counts & malformed list/string inputs MUST fail closed
      (check-exception (compute-hybrid-impact-coverage -1 0 0) true)
      (check-exception (compute-hybrid-impact-coverage 5 -2 5) true)
      (check-exception (compute-hybrid-impact-coverage 5 2 1.5) true)
      (check-exception (compute-hybrid-impact-coverage +nan.0 0 0) true)
      (check-exception (select-niche-diverse-rows "not-a-list" 2) true)
      (check-exception (select-mmr-diverse-items "not-a-list" 2 0.5 cadr (lambda (_a _b) 0.0)) true)
      (check-exception (compute-diversity-coverage-report #f) true)
      (check-exception (decompose-zero-hit-stems #f) true))))
