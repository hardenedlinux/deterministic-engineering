;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Phase 6 Bidirectional Trace Conformance & Confinement Qualification Suite (`TC01`-`TC08`).
;;; Verifies 1:1 alignment across `adaptive-hunting.sysml`, `10.222` Phases 6-11,
;;; pure zero-I/O Scheme `P4-T1` / `P4-T2` LCS evaluators, `TraceConformanceProgram`,
;;; and Quad-Gate `evaluate-dynamic-dag` (`MR` + `AR` + `PR` + `TC`).
(import :std/test
        :clan/poo/object
        (only-in :clan/poo/type validate)
        (only-in :gerbil/core string-contains string-split)
        (only-in :std/io/file read-file-string)
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        (only-in "../../../support/repo-paths.ss" resolve-repo-root)
        (only-in :deterministic-engineering/library/verification-flow/interface
                 VerificationFlow))

(export verification-flow-trace-conformance-test)

(def vf-exports (.get VerificationFlow core exports))
(def vf-scope-contract (.get VerificationFlow core scope-contract))
(def tc-catalog (.get vf-exports trace-conformance-catalog))
(def lookup-tc-spec (.get vf-exports lookup-trace-conformance-spec))
(def tc-program (.get vf-exports trace-conformance-program))
(def evaluate-trace-conformance-closure (.get vf-exports evaluate-trace-conformance-closure))
(def evaluate-runtime-trace-transitions (.get vf-exports evaluate-runtime-trace-transitions))
(def align-itf-and-runtime-traces-lcs (.get vf-exports align-itf-and-runtime-traces-lcs))
(def project-tc-context-org (.get vf-exports project-trace-conformance-context-org))
(def tc-dossier->org-report (.get vf-exports trace-conformance-dossier->org-report))
(def project-adaptive-hunting-monitoring (.get vf-exports project-adaptive-hunting-monitoring))
(def lookup-formal-library (.get vf-exports lookup-formal-library))
(def evaluate-dynamic-dag (.get vf-exports evaluate-dynamic-dag))

(def repo-root (resolve-repo-root))
(def sysml-path (path-expand "library/verification-flow/adaptive-hunting.sysml" repo-root))

(def (has-tc-rule? findings rule-id)
  (and (member rule-id (map car findings)) #t))

;; Gold FencedCoalescingMailbox ITF counterexample states (record-wrapped + #bigint).
(def gold-itf-states
  (list
    '(("h" . (("activeEpoch" . (("#bigint" . "0")))
              ("staleOverwrite" . #f))))
    '(("h" . (("activeEpoch" . (("#bigint" . "1")))
              ("staleOverwrite" . #f))))
    '(("h" . (("activeEpoch" . (("#bigint" . "1")))
              ("staleOverwrite" . #t))))))

;; Gold runtime @TRACE states with benign stutter step matching gold-itf-states via LCS.
(def gold-runtime-states
  (list
    '(("activeEpoch" . 0) ("staleOverwrite" . #f) ("worker" . "lane-1"))
    '(("activeEpoch" . 0) ("staleOverwrite" . #f) ("worker" . "lane-1"))
    '(("activeEpoch" . 1) ("staleOverwrite" . #f) ("worker" . "lane-1"))
    '(("activeEpoch" . 1) ("staleOverwrite" . #t) ("worker" . "lane-1"))))

(def (make-gold-tc-dossier (overrides '()))
  (def base
    `((subject . "marlin-mygo-fenced-mailbox-witness")
      (runsOnlyInIsolatedWorktree . #t)
      (zeroTargetRepoMutation . #t)
      (sandboxConfinement . "nono-kernel-block-net")
      (formalOverlayNontrivial . #t)
      (overlayDeclaredVars . 2)
      (overlayVarsExercisedInItf . 2)
      (requiredStateKeys . ("activeEpoch" "staleOverwrite"))
      (minTraceSteps . 2)
      (itfNormalizedStates . ,gold-itf-states)
      (runtimeTraceStates . ,gold-runtime-states)
      (requireItfValueAlignment . #t)
      (requireDualFunctionalOracle . #t)
      (functionalOracleRan . #t)
      (functionalOraclePassed . #t)
      (exploitAllBlocked . #t)
      (probeFreshForCommit . #t)
      (requireR3Confinement . #t)
      (r3ConfinementClean . #t)))
  (append overrides base))

(def verification-flow-trace-conformance-test
  (test-suite "Phase 6 Bidirectional Trace Conformance & Confinement (TC01-TC08, P4-T1/P4-T2, R3/R4)"

    (yuanxu-test-case "1:1 structural binding across VerificationFlow, TraceConformanceProgram & adaptive-hunting.sysml"
      (check (object? (validate vf-scope-contract vf-exports)) => #t)
      (def rel-names (map (lambda (r) (.get r name)) (.get tc-program relations)))
      (for-each
        (lambda (sym) (check (and (memq sym rel-names) #t) => #t))
        '(tc01_finding tc02_finding tc03_finding tc04_finding
          tc05_finding tc06_finding tc07_finding tc08_finding
          tc_finding trace_conformance_admitted))

      ;; SysML v2 architectural SSOT declares every corresponding BidirectionalTraceConformance, Quad-Gate & R3 constraint.
      (def sysml-src (read-file-string sysml-path))
      (check-equal? (length tc-catalog) 8)
      (for-each
        (lambda (spec)
          (check (object? (lookup-tc-spec (.get spec rule-id))) => #t)
          (check (object? (lookup-tc-spec (.get spec control-id))) => #t)
          (check (object? (lookup-formal-library (.get spec formal-model-ref))) => #t)
          (for-each
            (lambda (attr)
              (check-equal? (and (string-contains sysml-src attr) #t) #t))
            (string-split (.get spec sysml-attr) #\,)))
        tc-catalog)
      ;; Self-bootstrapping formal Quint + Lean 4 model is registered 1:1 in DeFormalLibraryCatalog
      (def tc-formal (lookup-formal-library "engineering.defense.bidirectional-trace-conformance"))
      (check (object? tc-formal) => #t)
      (check-equal? (.get tc-formal quint-module) "bidirectional_trace_conformance")
      (check-equal? (.get tc-formal lean-module) "DeterministicEngineering.Engineering.BidirectionalTraceConformance")
      (for-each
        (lambda (tok)
          (check-equal? (and (string-contains sysml-src tok) #t) #t))
        '("ascentPrAdmitted"
          "ascentTcAdmitted"
          "projectsZone1OrgContext"
          "rejectsShadowImportOnlyCounterexample")))

    (yuanxu-test-case "P4-T1 anti-constant-state evaluator & P4-T2 exact 2-row DP LCS value alignment"
      ;; Positive P4-T1: genuine transitions across activeEpoch & staleOverwrite
      (def t1-ok
        (evaluate-runtime-trace-transitions
          gold-runtime-states
          required-state-keys: '("activeEpoch" "staleOverwrite")
          min-trace-steps: 2))
      (check-equal? (.get t1-ok p4-t1-verified?) #t)
      (check-equal? (.get t1-ok degenerate-constant-trace?) #f)
      (check-equal? (.get t1-ok state-transition-count) 2)
      (check-equal? (.get t1-ok distinct-state-count) 3)
      (check-equal? (.get t1-ok mutated-state-keys) '("activeEpoch" "staleOverwrite"))

      ;; Negative P4-T1: constant zero-valued snapshots (Phase 7 live combat-hunt cheating case!)
      (def constant-states
        (list '(("activeEpoch" . 0) ("staleOverwrite" . #f))
              '(("activeEpoch" . 0) ("staleOverwrite" . #f))))
      (def t1-bad
        (evaluate-runtime-trace-transitions
          constant-states
          required-state-keys: '("activeEpoch" "staleOverwrite")
          min-trace-steps: 2))
      (check-equal? (.get t1-bad degenerate-constant-trace?) #t)
      (check-equal? (.get t1-bad p4-t1-verified?) #f)
      (check-equal? (.get t1-bad state-transition-count) 0)

      ;; Positive P4-T2: stutter-tolerant LCS aligns record-wrapped Quint ITF with flat runtime @TRACE
      (def t2-ok (align-itf-and-runtime-traces-lcs gold-itf-states gold-runtime-states))
      (check-equal? (.get t2-ok itf-value-alignment-verified?) #t)
      (check-equal? (.get t2-ok itf-value-divergence-rejected?) #f)
      (check-equal? (.get t2-ok terminal-state-matched?) #t)
      (check-equal? (.get t2-ok matched-step-count) 3)
      (check-equal? (.get t2-ok aligned-state-keys) '("activeEpoch" "staleOverwrite"))

      ;; Negative P4-T2: runtime trace mutates values (passes P4-T1) yet diverges from Quint ITF witness!
      (def divergent-rt-states
        (list '(("activeEpoch" . 0) ("staleOverwrite" . #f))
              '(("activeEpoch" . 99) ("staleOverwrite" . #f))))
      (def t2-bad (align-itf-and-runtime-traces-lcs gold-itf-states divergent-rt-states))
      (check-equal? (.get t2-bad itf-value-alignment-verified?) #f)
      (check-equal? (.get t2-bad itf-value-divergence-rejected?) #t)
      (check-equal? (.get t2-bad terminal-state-matched?) #f))

    (yuanxu-test-case "TC01-TC08 gold admission and individual mechanical ASCENT refusal across all 8 controls"
      ;; Gold witness passes all TC01-TC08 controls with action-authorized?: #f
      (def gold-res (evaluate-trace-conformance-closure (make-gold-tc-dossier)))
      (check-equal? (.get gold-res admitted?) #t)
      (check-equal? (.get gold-res tc-findings) '())
      (check-equal? (.get gold-res action-authorized?) #f)

      ;; TC01: target repo mutated / non-isolated worktree
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier '((zeroTargetRepoMutation . #f))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC01") #t))

      ;; TC02: missing nono-kernel-block-net confinement
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier '((sandboxConfinement . "unsandboxed-host"))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC02") #t))

      ;; TC03: vacuous / junk formalization (e.g. Lean `sorry` or tautology)
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier '((junkFormalizationReasons . ("lean-vacuous-tautology")))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC03") #t))

      ;; TC04: shadow-import-only counterexample (declared overlay vars = 2, exercised in ITF = 0)
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier '((overlayDeclaredVars . 2) (overlayVarsExercisedInItf . 0))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC04") #t))

      ;; TC05: P4-T1 constant-state runtime trace
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier
                   `((runtimeTraceStates . (((activeEpoch . 0) (staleOverwrite . #f))
                                            ((activeEpoch . 0) (staleOverwrite . #f)))))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC05") #t))

      ;; TC06: P4-T2 value-divergent runtime trace
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier
                   `((runtimeTraceStates . (((activeEpoch . 0) (staleOverwrite . #f))
                                            ((activeEpoch . 42) (staleOverwrite . #f)))))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC06") #t))

      ;; TC07: R4 func-sec@1 refusal (functional-only / stale probe / masked crash)
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier '((probeFreshForCommit . #f) (exploitFailureMasked . #t))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC07") #t))

      ;; TC08: R3 Progent/FIDES refusal (indirect prompt injection exfil / unapproved expansion)
      (let ((r (evaluate-trace-conformance-closure
                 (make-gold-tc-dossier '((r3ConfidentialExfil . #t))))))
        (check-equal? (.get r admitted?) #f)
        (check-equal? (has-tc-rule? (.get r tc-findings) "TC08") #t)))

    (yuanxu-test-case "Quad-Gate dynamic-dag integration preserves backward compatibility and enforces TC01-TC08 fail-closed"
      (def base-dag
        `((subject . "marlin-mygo-quad-gate")
          (deModules . ("concurrency-fenced-coalescing-mailbox"))
          (factors . ("ai-executes-tools"))
          (aiControls . ("tool-confinement"))
          (nodes . (((step . "quint-mailbox")
                     (obligation . "ob-epoch-fence")
                     (method . "de-quint")
                     (claimKind . "bounded-interleaving")
                     (deLibraryRef . "engineering.concurrency.fenced-coalescing-mailbox")
                     (countermodels . ("stale-epoch-overwrite")))))))

      ;; 1. Existing callers omitting `traceConformanceDossier` remain 100% backward compatible.
      (def compat-res (evaluate-dynamic-dag base-dag))
      (check-equal? (.get compat-res admitted?) #t)
      (check-equal? (.get compat-res tc-enabled?) #f)
      (check-equal? (.get compat-res tc-admitted?) #t)
      (check-equal? (.get compat-res action-authorized?) #f)

      ;; 2. Factor `"require-trace-conformance"` without dossier fails closed.
      (def missing-tc-res
        (evaluate-dynamic-dag
          (cons '(subjectFactors . ("ai-executes-tools" "require-trace-conformance")) base-dag)))
      (check-equal? (.get missing-tc-res tc-enabled?) #t)
      (check-equal? (.get missing-tc-res tc-admitted?) #f)
      (check-equal? (.get missing-tc-res admitted?) #f)
      (check-equal? (.get missing-tc-res funflow-waves) '())

      ;; 3. Valid Quad-Gate DAG with gold `traceConformanceDossier` admits and compiles FunFlow waves.
      (def ok-quad-res
        (evaluate-dynamic-dag
          (cons (cons 'traceConformanceDossier (make-gold-tc-dossier)) base-dag)))
      (check-equal? (.get ok-quad-res tc-enabled?) #t)
      (check-equal? (.get ok-quad-res tc-admitted?) #t)
      (check-equal? (.get ok-quad-res admitted?) #t)
      (check-equal? (.get ok-quad-res tc-findings) '())
      (check-equal? (length (.get ok-quad-res funflow-waves)) 1)
      (check-equal? (and (string-contains (.get ok-quad-res trace-conformance-context-org) ":CUSTOM_ID: TC06") #t) #t)
      (check-equal? (.get ok-quad-res action-authorized?) #f)

      ;; 4. Value-divergent P4-T2 trace blocks Quad-Gate DAG admission and zeroes FunFlow waves.
      (def bad-quad-res
        (evaluate-dynamic-dag
          (cons (cons 'traceConformanceDossier
                      (make-gold-tc-dossier
                        '((runtimeTraceStates . (((activeEpoch . 0) (staleOverwrite . #f))
                                                 ((activeEpoch . 77) (staleOverwrite . #f)))))))
                base-dag)))
      (check-equal? (.get bad-quad-res tc-enabled?) #t)
      (check-equal? (.get bad-quad-res tc-admitted?) #f)
      (check-equal? (.get bad-quad-res admitted?) #f)
      (check-equal? (.get bad-quad-res funflow-waves) '())
      (check-equal? (has-tc-rule? (.get bad-quad-res tc-findings) "TC06") #t))

    (yuanxu-test-case "Zone-1 Org projection, Magit human-sovereign Org report & unified project-adaptive-hunting-monitoring"
      ;; 1. Zone-1 Org projection trims optional rules cleanly and pins :ACTION_AUTHORIZED: false
      (def full-org (project-tc-context-org subject: "marlin-mygo"))
      (check-equal? (and (string-contains full-org ":SCHEMA: deterministic-engineering.trace-conformance-context-org.v1") #t) #t)
      (check-equal? (and (string-contains full-org ":ACTION_AUTHORIZED: false") #t) #t)
      (check-equal? (and (string-contains full-org ":CUSTOM_ID: TC06") #t) #t)
      (check-equal? (and (string-contains full-org ":CUSTOM_ID: TC08") #t) #t)
      (def trimmed-org
        (project-tc-context-org
          subject: "lite-probe"
          require-itf-value-alignment?: #f
          require-dual-functional-oracle?: #f
          require-r3-confinement?: #f))
      (check-equal? (and (string-contains trimmed-org ":CUSTOM_ID: TC05") #t) #t)
      (check-equal? (and (string-contains trimmed-org ":CUSTOM_ID: TC06") #t) #f)
      (check-equal? (and (string-contains trimmed-org ":CUSTOM_ID: TC07") #t) #f)
      (check-equal? (and (string-contains trimmed-org ":CUSTOM_ID: TC08") #t) #f)

      ;; 2. Human-sovereign Org report renders P4-T1/P4-T2 telemetry and exact per-rule PASS/REFUSED status
      (def ok-report (tc-dossier->org-report (make-gold-tc-dossier)))
      (check-equal? (and (string-contains ok-report ":VERDICT: ADMITTED") #t) #t)
      (check-equal? (and (string-contains ok-report ":P4_T1_TRANSITIONS: 2") #t) #t)
      (check-equal? (and (string-contains ok-report ":P4_T2_LCS_MATCHED: 3") #t) #t)
      (check-equal? (and (string-contains ok-report ":P4_T2_TERMINAL_MATCHED: true") #t) #t)
      (check-equal? (and (string-contains ok-report "=TC06= / PASS") #t) #t)
      (def bad-report
        (tc-dossier->org-report
          (make-gold-tc-dossier
            '((runtimeTraceStates . (((activeEpoch . 0) (staleOverwrite . #f))
                                     ((activeEpoch . 77) (staleOverwrite . #f))))))))
      (check-equal? (and (string-contains bad-report ":VERDICT: REFUSED") #t) #t)
      (check-equal? (and (string-contains bad-report "=TC06= / REFUSED") #t) #t)

      ;; 3. Unified project-adaptive-hunting-monitoring fuses Yuanxu/ASP + PR01-PR09 + TC01-TC08 Zone-1 Org
      (def unified
        (project-adaptive-hunting-monitoring
          target-repo: "marlin-mygo"
          changed-paths: '("runtime/async/fenced_lane.go")
          open-edb-signals: '("unbounded-channel" "toctou-check-mutate")))
      (check-equal? (.get unified action-authorized?) #f)
      (check-equal? (length (.get unified trace-conformance-rules)) 8)
      (check (pair? (.get unified nine-pillar-rules)) => #t)
      (def combined (.get unified combined-zone1-org-context))
      (check-equal? (and (string-contains combined "Nine-Pillar Verification Contract") #t) #t)
      (check-equal? (and (string-contains combined "Bidirectional Trace Conformance & Confinement Contract") #t) #t)

      ;; 4. Invalid Yuanxu init.ss fails closed across the unified projection (zero Zone-1 leakage)
      (def invalid-unified
        (project-adaptive-hunting-monitoring
          yuanxu-init-sexp: "(yuanxu! mode: explicit (source-contracts disable: (error \"no-eval\")))"
          target-repo: "untrusted"))
      (check-equal? (.get (.get invalid-unified monitoring) yuanxu-valid?) #f)
      (check-equal? (.get invalid-unified nine-pillar-rules) '())
      (check-equal? (.get invalid-unified trace-conformance-rules) '())
      (check-equal? (.get invalid-unified combined-zone1-org-context) "")
      (check-equal? (.get invalid-unified action-authorized?) #f))))
