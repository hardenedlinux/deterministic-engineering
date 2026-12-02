;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Phase 6 Bidirectional Trace Conformance & Confinement Qualification Suite (`TC01`-`TC08`).
;;; Verifies 1:1 alignment across `adaptive-hunting.sysml`, `10.222` Phases 6-11,
;;; pure zero-I/O Scheme `P4-T1` / `P4-T2` LCS evaluators, `TraceConformanceProgram`,
;;; and Quad-Gate `evaluate-dynamic-dag` (`MR` + `AR` + `PR` + `TC`).
(import :std/test
        :clan/poo/object
        (only-in :clan/poo/type validate)
        (only-in :gerbil/core string-contains)
        (only-in :std/io/file read-file-string)
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        (only-in "../../../support/repo-paths.ss" resolve-repo-root)
        (only-in :deterministic-engineering/library/verification-flow/interface
                 VerificationFlow))

(export verification-flow-trace-conformance-test)

(def vf-exports (.get VerificationFlow core exports))
(def vf-scope-contract (.get VerificationFlow core scope-contract))
(def tc-program (.get vf-exports trace-conformance-program))
(def evaluate-trace-conformance-closure (.get vf-exports evaluate-trace-conformance-closure))
(def evaluate-runtime-trace-transitions (.get vf-exports evaluate-runtime-trace-transitions))
(def align-itf-and-runtime-traces-lcs (.get vf-exports align-itf-and-runtime-traces-lcs))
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

      ;; SysML v2 architectural SSOT declares every corresponding BidirectionalTraceConformance & R3 constraint.
      (def sysml-src (read-file-string sysml-path))
      (for-each
        (lambda (tok)
          (check-equal? (and (string-contains sysml-src tok) #t) #t))
        '("runsOnlyInIsolatedWorktree"
          "enforcesNonoKernelBlockNet"
          "zeroTargetRepoMutation"
          "rejectsJunkFormalization"
          "rejectsConstantStateTraceProbe"
          "enforcesItfValueLevelAlignment"
          "enforcesDualFunctionalExploitOracle"
          "enforcesR3MonotonicArgumentConfinement")))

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
      (check-equal? (has-tc-rule? (.get bad-quad-res tc-findings) "TC06") #t))))
