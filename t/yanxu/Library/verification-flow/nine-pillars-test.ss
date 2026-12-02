;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Nine-Pillar Engineering Verification Library (`PR01`-`PR09`) Qualification Suite.
;;; Verifies:
;;;   1. Bidirectional Org <-> Scheme <-> ASCENT <-> Formal Catalog static binding
;;;      via relative `this-source-file` resolution (zero hardcoded host paths).
;;;   2. Gold positive closure on the Gerbil/Gambit SMP Runtime empirical dossier.
;;;   3. Mechanical ASCENT refusal across all 9 pillars (`PR01` through `PR09`).
;;;   4. Trimmed Org context projection for `agentic-ai-lab` `context-system` and
;;;      `lambda-aitia` Yuanxu monitoring + backward-compatible `evaluate-dynamic-dag`.
(import :std/test
        :clan/poo/object
        (only-in :gerbil/core string-contains)
        (only-in :std/io/file read-file-string)
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        (only-in "../../../support/repo-paths.ss" resolve-repo-root)
        (only-in :deterministic-engineering/library/verification-flow/interface
                 VerificationFlow))

(export verification-flow-nine-pillars-test)

(def vf-exports (.get VerificationFlow core exports))
(def nine-pillars-catalog (.get vf-exports nine-pillars-catalog))
(def nine-pillar-program (.get vf-exports nine-pillar-program))
(def evaluate-nine-pillar-closure (.get vf-exports evaluate-nine-pillar-closure))
(def project-nine-pillar-context-org (.get vf-exports project-nine-pillar-context-org))
(def project-nine-pillar-monitoring (.get vf-exports project-nine-pillar-monitoring))
(def dossier->org-report (.get vf-exports dossier->org-report))
(def parse-nine-pillars-org-bindings (.get vf-exports parse-nine-pillars-org-bindings))
(def evaluate-dynamic-dag (.get vf-exports evaluate-dynamic-dag))
(def lookup-formal-library (.get vf-exports lookup-formal-library))

;; Relative path resolution from shared repo-paths helper (10.205 / PR04 zero hardcoded host paths).
(def repo-root (resolve-repo-root))

(def nine-pillars-org-path
  (path-expand "library/verification-flow/nine-pillars.org" repo-root))

;; Reference Gold Dossier (Gerbil/Gambit SMP Runtime 9-pillar empirical closure).
(def (make-smp-gold-dossier
      factors: (factors '("all-pillars"))
      p1: (p1 (.o adv-tier: "ADV-L4"
                  live-red-captured?: #t
                  live-green-verified?: #t
                  whitebox-coupling?: #f))
      p2: (p2 (.o leverage-kind: "data-structure"
                  affected-surfaces: 5))
      p3: (p3 (.o baseline-untouched?: #t
                  build-flags-matched?: #t
                  sample-rounds: 3
                  stat-kind: "median"
                  measured-points: 18
                  reported-points: 18))
      p4: (p4 (.o parameterized-model-consts?: #t
                  relative-path-resolution?: #t
                  hardcoded-model-bounds?: #f
                  hardcoded-host-paths?: #f))
      p5: (p5 (.o sweep-scope: "repo-wide"
                  defect-classes: '("c-strict-aliasing-ub"
                                    "wrong-buffer-type-annotation"
                                    "unlocked-mime-read-race"
                                    "whitebox-lock-field-coupling")
                  defects-found: 8
                  defects-remediated: 8))
      p6: (p6 (.o native-primitives: '("POSIX-stat-st_mtimespec"
                                       "Gambit-___BODY_AS-___tS64VECTOR"
                                       "HashTable-interface-view"
                                       ":std/sync/atomic")
                  alien-wrapper-introduced?: #f
                  rfc-semantics-broken?: #f))
      p7: (p7 (.o formal-safety-proved?: #t
                  formal-liveness-proved?: #t
                  binding-direction: "bidirectional"
                  model-binding-gate: "Rule-3m-3t::dev/gerbil/verification/smp-runtime/"))
      p8: (p8 (.o reused-primitives: '("bio-output-reserve!"
                                       "make-hash-table-string"
                                       "with-owned-mutex-wait"
                                       "struct-atomic-*"
                                       "HashTable-interface")
                  duplicate-primitive-introduced?: #f))
      p9: (p9 (.o g2-audit-clean?: #t
                  silent-swallow?: #f
                  fake-retry?: #f
                  redundant-lock-wrapper?: #f
                  dead-code-left?: #f
                  rfc-exception-drift?: #f
                  prose-only-claim?: #f
                  g2-finding-count: 0)))
  (.o bind-these: #f
      subject: "gerbil-smp-runtime-m15-closure"
      factors: factors
      adversarial: p1
      leverage: p2
      measurement: p3
      zero-hardcoding: p4
      root-cause-sweep: p5
      native-semantics: p6
      formal-binding: p7
      reuse: p8
      anti-ai-defense: p9
      pillar-summaries:
      '(("PR01" . "Same-second overwrite storm + 1/2/3/5/7B split boundary tests eradicated 1s file-info stale cache & whitebox lock.wcv/lock.mx coupling")
        ("PR02" . "Lazy RWLock.sync + lock-free CoW file.ss/mime + direct buffered HTTP/bio refactored shared structures & hot paths")
        ("PR03" . "Untouched M15 baseline with gxc -O -exe 3-round median; 18/18 data points achieved 2.38x-11.66x speedup"))))

(def (has-pr-rule? findings rule-id)
  (and (member rule-id (map car findings)) #t))

(def (make-valid-base-dag (extra-alist '()))
  (append
    (list
      (cons 'subject "smp-runtime-funflow-subject")
      (cons 'subjectFactors '("ai-authored-change" "ai-executes-tools"))
      (cons 'aiControls '("tool-confinement"))
      (cons 'deModules '("defensive-governance" "verification-flow"))
      (cons 'steps
            (list
              (list (cons 'id "step-quint")
                    (cons 'obligation "nine-pillar-closure")
                    (cons 'method "de-quint")
                    (cons 'claimKind "bounded-interleaving")
                    (cons 'deLibraryRef "engineering.defense.nine-pillar-engineering-closure")
                    (cons 'countermodels '("require-scientific-measurement-parity"))))))
    extra-alist))

(def verification-flow-nine-pillars-test
  (test-suite "Nine-Pillar Engineering Verification Library (PR01-PR09, Org SSOT & Fun-Flow)"

    (yuanxu-test-case "bidirectional Org <-> Scheme <-> ASCENT <-> Formal Catalog static binding stays 1:1"
      (def org-text (read-file-string nine-pillars-org-path))
      (def org-pairs (parse-nine-pillars-org-bindings org-text))
      (def scheme-pairs
        (map (lambda (spec) (cons (.get spec rule-id) (.get spec pillar-id)))
             nine-pillars-catalog))
      ;; 1:1 bijection between nine-pillars.org and NinePillarCatalog
      (check-equal? (length org-pairs) 9)
      (check-equal? org-pairs scheme-pairs)
      ;; Every PR01..PR09 output relation exists on NinePillarClosureProgram
      (def rel-names (map (lambda (r) (.get r name)) (.get nine-pillar-program relations)))
      (for-each
        (lambda (sym) (check (and (memq sym rel-names) #t) => #t))
        '(pr01_finding pr02_finding pr03_finding pr04_finding pr05_finding
          pr06_finding pr07_finding pr08_finding pr09_finding pr_finding
          nine_pillar_admitted))
      ;; Self-bootstrapping formal model is registered in DeFormalLibraryCatalog
      (def formal-entry (lookup-formal-library "engineering.defense.nine-pillar-engineering-closure"))
      (check (and formal-entry #t) => #t)
      (check-equal? (.get formal-entry quint-module) "nine_pillar_engineering_closure"))

    (yuanxu-test-case "gold SMP runtime dossier passes all PR01-PR09 pillars and renders verified Org report"
      (def dossier (make-smp-gold-dossier))
      (def res (evaluate-nine-pillar-closure dossier))
      (check-equal? (.get res admitted?) #t)
      (check-equal? (.get res pr-findings) '())
      (check-equal? (length (.get res active-pillars)) 9)
      (check-equal? (.get res action-authorized?) #f)
      (def report (dossier->org-report dossier res))
      (check (and (string-contains report ":VERDICT: ADMITTED") #t) => #t)
      (check (and (string-contains report "=PR01= / PASS") #t) => #t)
      (check (and (string-contains report "=PR03= / PASS") #t) => #t)
      (check (and (string-contains report "=PR09= / PASS") #t) => #t))

    (yuanxu-test-case "PR01-PR09 individually and mechanically refuse every pillar violation"
      ;; PR01: gentle ADV-L1 + whitebox lock.wcv/lock.mx coupling
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p1: (.o adv-tier: "ADV-L1"
                           live-red-captured?: #f
                           live-green-verified?: #t
                           whitebox-coupling?: #t)))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR01") #t))

      ;; PR02: local patch without structural leverage
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p2: (.o leverage-kind: "local-patch"
                           affected-surfaces: 1)))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR02") #t))

      ;; PR03: unoptimized -O flag mismatch + 1 round + cherry-picked subset
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p3: (.o baseline-untouched?: #t
                           build-flags-matched?: #f
                           sample-rounds: 1
                           stat-kind: "best-of"
                           measured-points: 18
                           reported-points: 5)))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR03") #t))

      ;; PR04: hardcoded host path in verifier
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p4: (.o parameterized-model-consts?: #t
                           relative-path-resolution?: #f
                           hardcoded-host-paths?: #t)))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR04") #t))

      ;; PR05: single-file sweep leaving unremediated sibling defects
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p5: (.o sweep-scope: "single-file"
                           defect-classes: '("c-strict-aliasing-ub")
                           defects-found: 4
                           defects-remediated: 1)))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR05") #t))

      ;; PR06: alien wrapper layer + empty native primitives
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p6: (.o native-primitives: '()
                           alien-wrapper-introduced?: #t
                           rfc-semantics-broken?: #f)))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR06") #t))

      ;; PR07: unidirectional binding & missing liveness proof
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p7: (.o formal-safety-proved?: #t
                           formal-liveness-proved?: #f
                           binding-direction: "unidirectional"
                           model-binding-gate: "")))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR07") #t))

      ;; PR08: duplicate wheel without reuse accounting or waiver
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p8: (.o reused-primitives: '()
                           duplicate-primitive-introduced?: #t)))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR08") #t))

      ;; PR09: bridged G2 silent-fallback submission + dead code + prose-only claim
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p9: (.o g2-audit-clean?: #t
                           dead-code-left?: #t
                           prose-only-claim?: #t
                           g2-submission:
                           (.o silent-fallbacks: '(("file.ss:42" "try-file-info-swallow"))))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR09") #t)))

    (yuanxu-test-case "project-nine-pillar-context-org trims obligations by factor and composes with Yuanxu monitoring"
      ;; Baseline change activates only the 4 baseline pillars (zero P4 bloat)
      (def base-org (project-nine-pillar-context-org '() subject: "small-doc-fix"))
      (check (and (string-contains base-org ":ACTIVE_RULES: PR04 PR05 PR08 PR09") #t) => #t)
      (check (not (string-contains base-org ":CUSTOM_ID: PR03")) => #t)

      ;; Performance change activates PR02, PR03, PR06 alongside baseline
      (def perf-org (project-nine-pillar-context-org '("perf-critical") subject: "http-hot-path"))
      (check (and (string-contains perf-org ":CUSTOM_ID: PR02") #t) => #t)
      (check (and (string-contains perf-org ":CUSTOM_ID: PR03") #t) => #t)
      (check (and (string-contains perf-org ":CUSTOM_ID: PR06") #t) => #t)

      ;; Composed monitoring projection over a Yuanxu init.ss declaration
      (def mon
        (project-nine-pillar-monitoring
          yuanxu-init-sexp:
          "(yuanxu! :load-modules (from: :deterministic-engineering/init QuintEngineeringConcurrencySource) mode: explicit mount: Concurrency (backpressure-memory))"
          target-repo: "lambda-aitia-consumer"))
      (check-equal? (.get mon action-authorized?) #f)
      (check (and (member "PR01" (.get mon nine-pillar-rules)) #t) => #t)
      (check (and (member "PR07" (.get mon nine-pillar-rules)) #t) => #t)
      (check (and (string-contains (.get mon nine-pillar-org-context) "Nine-Pillar Verification Contract (lambda-aitia-consumer)") #t) => #t))

    (yuanxu-test-case "evaluate-dynamic-dag preserves lambda-aitia backward compatibility and enforces triple MR+AR+PR gate when enabled"
      ;; 1. Legacy caller without nine-pillar-dossier remains admitted (100% backward compatible)
      (def legacy-res (evaluate-dynamic-dag (make-valid-base-dag)))
      (check-equal? (.get legacy-res pr-enabled?) #f)
      (check-equal? (.get legacy-res pr-admitted?) #t)
      (check-equal? (.get legacy-res admitted?) #t)
      (check (pair? (.get legacy-res funflow-waves)) => #t)
      (check (and (string-contains (.get legacy-res nine-pillar-context-org) ":ACTIVE_RULES:") #t) => #t)

      ;; 2. Triple-gate caller with valid SMP gold dossier admits & compiles Fun-Flow waves
      (def gold-dag-res
        (evaluate-dynamic-dag
          (make-valid-base-dag (list (cons 'ninePillarDossier (make-smp-gold-dossier))))))
      (check-equal? (.get gold-dag-res pr-enabled?) #t)
      (check-equal? (.get gold-dag-res mr-admitted?) #t)
      (check-equal? (.get gold-dag-res ar-admitted?) #t)
      (check-equal? (.get gold-dag-res pr-admitted?) #t)
      (check-equal? (.get gold-dag-res admitted?) #t)
      (check (pair? (.get gold-dag-res funflow-waves)) => #t)

      ;; 3. Triple-gate caller with biased P3 measurement is refused and emits zero waves
      (def bad-dag-res
        (evaluate-dynamic-dag
          (make-valid-base-dag
            (list (cons 'ninePillarDossier
                        (make-smp-gold-dossier
                          p3: (.o baseline-untouched?: #f
                                  build-flags-matched?: #f
                                  sample-rounds: 1
                                  stat-kind: "mean"
                                  measured-points: 18
                                  reported-points: 3)))))))
      (check-equal? (.get bad-dag-res pr-enabled?) #t)
      (check-equal? (.get bad-dag-res pr-admitted?) #f)
      (check-equal? (.get bad-dag-res admitted?) #f)
      (check-equal? (.get bad-dag-res funflow-waves) '())
      (check-equal? (has-pr-rule? (.get bad-dag-res pr-findings) "PR03") #t))

    (yuanxu-test-case "BUG-R52: Band-5 config floor weakening, PR02 zero-surfaces, PR05/PR09 negative/explicit-false, Org bleed & invalid Yuanxu fail closed"
      ;; 1. Caller cannot weaken DefaultNinePillarConfig floors via custom config
      (def weakened-cfg
        (.o min-sample-rounds: 1
            min-leverage-surfaces: 0
            admissible-adv-tiers: '("ADV-L1" "ADV-L2")
            admissible-leverage-kinds: '("local-patch")
            admissible-stat-kinds: '("mean")))
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p1: (.o adv-tier: "ADV-L1" live-red-captured?: #t live-green-verified?: #t)
                   p2: (.o leverage-kind: "local-patch" affected-surfaces: 1)
                   p3: (.o baseline-untouched?: #t build-flags-matched?: #t
                           sample-rounds: 1 stat-kind: "mean"
                           measured-points: 5 reported-points: 5))
                 weakened-cfg)))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR01") #t)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR02") #t)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR03") #t))

      ;; 2. PR02: affected-surfaces=0 MUST fail even with non-empty single-surface-justification
      (let ((r (evaluate-nine-pillar-closure
                 (make-smp-gold-dossier
                   p2: (.o leverage-kind: "data-structure"
                           affected-surfaces: 0
                           single-surface-justification: "claiming waiver for zero surfaces")))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-pr-rule? (.get r pr-findings) "PR02") #t))

      ;; 3. PR05: negative defects-found or inconsistent remediated>0 with found=0 MUST fail closed
      (let ((r-neg (evaluate-nine-pillar-closure
                     (make-smp-gold-dossier
                       p5: (.o sweep-scope: "repo-wide" defects-found: -3 defects-remediated: 0))))
            (r-inc (evaluate-nine-pillar-closure
                     (make-smp-gold-dossier
                       p5: (.o sweep-scope: "repo-wide" defects-found: 0 defects-remediated: 2)))))
        (check-equal? (.get r-neg admitted?) #f)
        (check-equal? (has-pr-rule? (.get r-neg pr-findings) "PR05") #t)
        (check-equal? (.get r-inc admitted?) #f)
        (check-equal? (has-pr-rule? (.get r-inc pr-findings) "PR05") #t))

      ;; 4. PR09: negative finding count, malformed non-object g2-submission, and explicit g2-audit-clean?: #f cannot be bypassed
      (let ((r-cnt (evaluate-nine-pillar-closure
                     (make-smp-gold-dossier p9: (.o g2-audit-clean?: #t g2-finding-count: -1))))
            (r-sub (evaluate-nine-pillar-closure
                     (make-smp-gold-dossier p9: (.o g2-audit-clean?: #t g2-submission: "forged-string"))))
            (r-exp (evaluate-nine-pillar-closure
                     (make-smp-gold-dossier p9: (.o g2-audit-clean?: #f g2-submission: (.o))))))
        (check-equal? (.get r-cnt admitted?) #f)
        (check-equal? (has-pr-rule? (.get r-cnt pr-findings) "PR09") #t)
        (check-equal? (.get r-sub admitted?) #f)
        (check-equal? (has-pr-rule? (.get r-sub pr-findings) "PR09") #t)
        (check-equal? (.get r-exp admitted?) #f)
        (check-equal? (has-pr-rule? (.get r-exp pr-findings) "PR09") #t))

      ;; 5. Org binding parser resets section state on :END: and headings and ignores empty :PILLAR_ID:
      (def hostile-org
        (string-append
          "** PR01 Missing Pillar\n:PROPERTIES:\n:CUSTOM_ID: PR01\n:END:\n"
          "** Unrelated Section\n:PROPERTIES:\n:PILLAR_ID: hijacked-pillar\n:END:\n"
          "** PR02 Empty Pillar\n:PROPERTIES:\n:CUSTOM_ID: PR02\n:PILLAR_ID:   \n:END:\n"
          "** PR03 Valid\n:PROPERTIES:\n:CUSTOM_ID: PR03\n:PILLAR_ID: scientific-measurement\n:END:\n"))
      (check-equal? (parse-nine-pillars-org-bindings hostile-org)
                    '(("PR03" . "scientific-measurement")))

      ;; 6. project-nine-pillar-monitoring fails closed on invalid Yuanxu init.ss
      (def bad-mon
        (project-nine-pillar-monitoring
          yuanxu-init-sexp: "(yuanxu! mode: explicit (gateway-profiles disable: (error \"no-eval\")))"
          target-repo: "hostile-consumer"))
      (check-equal? (.get (.get bad-mon monitoring) yuanxu-valid?) #f)
      (check-equal? (.get bad-mon nine-pillar-rules) '())
      (check-equal? (.get bad-mon nine-pillar-org-context) "")
      (check-equal? (.get bad-mon action-authorized?) #f))))
