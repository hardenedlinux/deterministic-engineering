;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Phase 6 Bidirectional Trace Conformance & Confinement ASCENT Kernel (`TC01`-`TC08`)
;;; + Pure Scheme Reference Evaluators for P4-T1 (Anti-Constant-State Transitions)
;;; and P4-T2 (Step-Level Quint ITF <-> Runtime `@TRACE` LCS Value Alignment).
;;;
;;; Architectural Grounding (10.222 Phases 6-11 / adaptive-hunting.sysml):
;;;   - `TC01`: Isolated detached Git worktree & zero target-repo mutation.
;;;   - `TC02`: `nono-kernel-block-net` OS kernel network confinement.
;;;   - `TC03`: Anti-junk formalization (rejects vacuous Quint/Lean overlays).
;;;   - `TC04`: Anti-shadow-import coverage gate (overlay-declared vars exercised in ITF).
;;;   - `TC05`: P4-T1 anti-constant-state runtime `@TRACE` state-transition gate.
;;;   - `TC06`: P4-T2 exact 2-row DP LCS step-level Quint ITF <-> runtime value alignment.
;;;   - `TC07`: R4 Dual-Functional Exploit Oracle (`func-sec@1`) freshness & non-masking.
;;;   - `TC08`: R3 Progent/FIDES monotonic argument confinement cleanliness.
;;;
;;; Pure functional Scheme: zero I/O, zero `eval`, ALWAYS `action-authorized?: #f`.
(import
  :clan/poo/object
  (only-in :gerbil/core string-contains string-join string-prefix? string-split)
  (only-in :std/list/list append-map delete-duplicates/hash filter filter-map)
  :gerbil-ascent/rules/func
  (only-in :gerbil-ascent/rules/declaration rule-module-program)
  :gerbil-ascent/program/session)

(export
  TraceConformanceSpec.
  TraceConformanceCatalog
  lookup-trace-conformance-spec
  TraceConformanceDeclaration
  TraceConformanceProgram
  make-trace-conformance-program
  normalize-trace-state
  evaluate-runtime-trace-transitions
  align-itf-and-runtime-traces-lcs
  evaluate-trace-conformance-closure
  project-trace-conformance-context-org
  trace-conformance-dossier->org-report
  enrich-monitoring-with-trace-conformance)

;; ── Pure Normalization Helpers (Zero I/O, Zero Eval) ─────────────────────────

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (tok->str v) => :string
  (cond
   ((string? v) v)
   ((symbol? v) (symbol->string v))
   ((number? v) (number->string v))
   (else "")))

(def (normalize-str-list xs)
  (delete-duplicates/hash
   (filter non-empty-str?
           (map tok->str (if (list? xs) xs '())))))

(def (slot-or-ref datum key (default #f))
  (cond
   ((object? datum)
    (let ((symkey (if (string? key) (string->symbol key) key)))
      (if (.slot? datum symkey) (.ref datum symkey) default)))
   ((hash-table? datum)
    (let ((skey (if (symbol? key) (symbol->string key) key))
          (symkey (if (string? key) (string->symbol key) key)))
      (cond
       ((hash-key? datum skey) (hash-get datum skey))
       ((hash-key? datum symkey) (hash-get datum symkey))
       (else default))))
   ((and (list? datum) (pair? datum))
    (let* ((skey (if (symbol? key) (symbol->string key) key))
           (symkey (if (string? key) (string->symbol key) key))
           (hit (or (assoc key datum) (assoc skey datum) (assoc symkey datum))))
      (if hit (cdr hit) default)))
   (else default)))

(def (slot-either datum key-a key-b (default #f))
  (let ((a (slot-or-ref datum key-a '.__missing__)))
    (if (not (eq? a '.__missing__))
      a
      (slot-or-ref datum key-b default))))

(def (as-bool v (default #f))
  (cond
   ((boolean? v) v)
   ((equal? v "true") #t)
   ((equal? v "false") #f)
   ((eq? v 'true) #t)
   ((eq? v 'false) #f)
   (else default)))

(def (as-pos-int v (default 2))
  (if (and (exact-integer? v) (>= v 1)) v default))

(def (as-nonneg-int v (default 0))
  (if (and (exact-integer? v) (>= v 0)) v default))

(def (alist-like? v) => :boolean
  (if (and (list? v) (pair? v) (andmap pair? v)) #t #f))

(def (state-container->pairs v)
  (cond
   ((hash-table? v)
    (map (lambda (k) (cons (tok->str k) (hash-get v k))) (hash-keys v)))
   ((object? v)
    (map (lambda (k) (cons (tok->str k) (.ref v k))) (.all-slots v)))
   ((alist-like? v)
    (map (lambda (p) (cons (tok->str (car p)) (cdr p))) v))
   (else '())))

(def (strip-namespace-prefix (key :- :string)) => :string
  (let ((idx (string-contains key "::")))
    (if idx
      (substring key (+ idx 2) (string-length key))
      key)))

(def (decode-itf-value v)
  (cond
   ((or (hash-table? v) (alist-like? v) (object? v))
    (let ((bi (slot-or-ref v "#bigint" '.__missing__))
          (tup (slot-or-ref v "#tup" '.__missing__))
          (st (slot-or-ref v "#set" '.__missing__)))
      (cond
       ((and (not (eq? bi '.__missing__)) (string? bi))
        (or (string->number bi) bi))
       ((and (not (eq? tup '.__missing__)) (list? tup))
        (map decode-itf-value tup))
       ((and (not (eq? st '.__missing__)) (list? st))
        (map decode-itf-value st))
       (else
        (let ((ps (filter (lambda (p) (and (non-empty-str? (car p))
                                           (not (string-prefix? "#" (car p)))))
                          (state-container->pairs v))))
          (list-sort (lambda (a b) (string<? (car a) (car b)))
                     (map (lambda (p) (cons (car p) (decode-itf-value (cdr p)))) ps)))))))
   ((list? v) (map decode-itf-value v))
   ((symbol? v) (symbol->string v))
   (else v)))

;; Flattens DE record-wrapped Quint ITF states (e.g. `h.activeEpoch` or `mod::var`)
;; alongside flat runtime `@TRACE` JSON objects into a sorted canonical alist.
(def (normalize-trace-state raw-state)
  (def raw-pairs
    (filter (lambda (p) (and (non-empty-str? (car p))
                             (not (string-prefix? "#" (car p)))))
            (state-container->pairs raw-state)))
  (def flat (make-hash-table))
  (for-each
    (lambda (p)
      (let* ((k (strip-namespace-prefix (car p)))
             (v (cdr p))
             (nested-pairs
              (and (or (hash-table? v) (alist-like? v) (object? v))
                   (eq? (slot-or-ref v "#bigint" '.__missing__) '.__missing__)
                   (eq? (slot-or-ref v "#tup" '.__missing__) '.__missing__)
                   (eq? (slot-or-ref v "#set" '.__missing__) '.__missing__)
                   (filter (lambda (np) (and (non-empty-str? (car np))
                                             (not (string-prefix? "#" (car np)))))
                           (state-container->pairs v)))))
        (if (and nested-pairs (pair? nested-pairs))
          (for-each
            (lambda (np)
              (let ((subk (strip-namespace-prefix (car np)))
                    (subv (decode-itf-value (cdr np))))
                (hash-put! flat subk subv)
                (hash-put! flat (string-append k "." subk) subv)))
            nested-pairs)
          (hash-put! flat k (decode-itf-value v)))))
    raw-pairs)
  (list-sort (lambda (a b) (string<? (car a) (car b)))
             (map (lambda (k) (cons k (hash-get flat k))) (hash-keys flat))))

(def (project-state-keys (norm-state :- :list) (keys :- :list))
  (map (lambda (k)
         (let ((hit (assoc k norm-state)))
           (cons k (if hit (cdr hit) '.__absent__))))
       keys))

;; ── P4-T1 Pure Scheme Anti-Constant-State Trace Evaluator ────────────────────

(def (evaluate-runtime-trace-transitions
      runtime-states
      required-state-keys: (required-state-keys '())
      min-trace-steps: (min-trace-steps 2))
  (def req-keys (normalize-str-list required-state-keys))
  (def min-steps (as-pos-int min-trace-steps 2))
  (def norm-states
    (if (list? runtime-states)
      (map normalize-trace-state runtime-states)
      '()))
  (def step-count (length norm-states))
  (def all-req-present?
    (and (> step-count 0)
         (andmap
           (lambda (st)
             (andmap (lambda (k) (and (assoc k st) #t)) req-keys))
           norm-states)))
  (def distinct-list
    (let loop ((xs norm-states) (acc '()))
      (cond
       ((null? xs) acc)
       ((member (car xs) acc) (loop (cdr xs) acc))
       (else (loop (cdr xs) (cons (car xs) acc))))))
  (def transitions 0)
  (def mutated-keys (make-hash-table))
  (when (>= step-count 2)
    (let loop ((prev (car norm-states)) (rest (cdr norm-states)))
      (when (pair? rest)
        (let ((cur (car rest)))
          (unless (equal? prev cur)
            (set! transitions (+ transitions 1))
            (let ((keys (delete-duplicates/hash (append (map car prev) (map car cur)))))
              (for-each
                (lambda (k)
                  (let ((pa (assoc k prev))
                        (ca (assoc k cur)))
                    (unless (equal? pa ca)
                      (hash-put! mutated-keys k #t))))
                keys)))
          (loop cur (cdr rest))))))
  (def mutated-list (list-sort string<? (hash-keys mutated-keys)))
  (def degenerate?
    (or (< step-count min-steps)
        (and (>= min-steps 2)
             (or (= transitions 0) (null? mutated-list)))))
  (.o bind-these: #f
      step-count: step-count
      min-trace-steps: min-steps
      distinct-state-count: (length distinct-list)
      state-transition-count: transitions
      mutated-state-keys: mutated-list
      required-keys-present?: all-req-present?
      degenerate-constant-trace?: degenerate?
      p4-t1-verified?: (and all-req-present? (not degenerate?))))

;; ── P4-T2 Pure Scheme 2-Row DP LCS Quint ITF <-> Runtime Value Aligner ───────

(def (lcs-length-vec (a-vec :- :vector) (a-len :- :fixnum) (b-vec :- :vector) (b-len :- :fixnum))
  (if (or (= a-len 0) (= b-len 0))
    0
    (let ((prev (make-vector (+ b-len 1) 0))
          (curr (make-vector (+ b-len 1) 0)))
      (let outer ((i 0))
        (if (= i a-len)
          (vector-ref prev b-len)
          (let ((ai (vector-ref a-vec i)))
            (vector-set! curr 0 0)
            (let inner ((j 0))
              (when (< j b-len)
                (vector-set! curr (+ j 1)
                  (if (equal? ai (vector-ref b-vec j))
                    (+ 1 (vector-ref prev j))
                    (max (vector-ref prev (+ j 1)) (vector-ref curr j))))
                (inner (+ j 1))))
            (let copy ((k 0))
              (when (<= k b-len)
                (vector-set! prev k (vector-ref curr k))
                (copy (+ k 1))))
            (outer (+ i 1))))))))

(def (align-itf-and-runtime-traces-lcs
      itf-states
      runtime-states
      require-terminal-match?: (require-terminal-match? #t)
      min-matched-steps: (min-matched-steps 2))
  (def norm-itf (if (list? itf-states) (map normalize-trace-state itf-states) '()))
  (def norm-rt (if (list? runtime-states) (map normalize-trace-state runtime-states) '()))
  (def itf-keys
    (delete-duplicates/hash (append-map (lambda (s) (map car s)) norm-itf)))
  (def rt-keys
    (delete-duplicates/hash (append-map (lambda (s) (map car s)) norm-rt)))
  (def shared-keys
    (list-sort string<?
               (filter (lambda (k) (and (member k rt-keys) #t)) itf-keys)))
  (def m (length norm-itf))
  (def n (length norm-rt))
  (def eff-min (min (as-pos-int min-matched-steps 2) (max 1 m)))
  (if (or (null? shared-keys) (= m 0) (= n 0))
    (.o bind-these: #f
        itf-states-available: m
        aligned-state-keys: shared-keys
        matched-step-count: 0
        terminal-state-matched?: #f
        itf-value-alignment-verified?: #f
        itf-value-divergence-rejected?: #t)
    (let* ((proj-itf (list->vector (map (lambda (s) (project-state-keys s shared-keys)) norm-itf)))
           (proj-rt (list->vector (map (lambda (s) (project-state-keys s shared-keys)) norm-rt)))
           (matched (lcs-length-vec proj-itf m proj-rt n))
           (terminal-itf (vector-ref proj-itf (- m 1)))
           (last-term-idx
            (let loop ((j (- n 1)))
              (cond
               ((< j 0) -1)
               ((equal? (vector-ref proj-rt j) terminal-itf) j)
               (else (loop (- j 1))))))
           (terminal-matched?
            (and (>= last-term-idx 0)
                 (>= (+ 1 (lcs-length-vec proj-itf (- m 1) proj-rt last-term-idx))
                     eff-min)))
           (verified?
            (and (>= matched eff-min)
                 (or (not require-terminal-match?) terminal-matched?))))
      (.o bind-these: #f
          itf-states-available: m
          aligned-state-keys: shared-keys
          matched-step-count: matched
          terminal-state-matched?: terminal-matched?
          itf-value-alignment-verified?: verified?
          itf-value-divergence-rejected?: (not verified?)))))

;; ── Phase 6 Stratified ASCENT Program (`TC01`-`TC08`) ────────────────────────

(define-program
  (make-trace-conformance-program)
  (sources
   witness_subject
   sandbox_isolated_worktree
   sandbox_zero_target_mutation
   sandbox_nono_block_net
   formal_overlay_nontrivial
   formal_junk_violation
   shadow_import_only_counterexample
   p4_t1_transitions_verified
   p4_t1_degenerate_constant
   p4_t2_alignment_required
   p4_t2_itf_lcs_aligned
   p4_t2_divergence_detected
   r4_dual_oracle_required
   r4_func_sec_verified
   r4_oracle_violation
   r3_confinement_required
   r3_confinement_clean
   r3_confinement_violation)
  (outputs
   tc01_finding
   tc02_finding
   tc03_finding
   tc04_finding
   tc05_finding
   tc06_finding
   tc07_finding
   tc08_finding
   tc_finding
   trace_conformance_admitted)

  (relation witness_subject ((subject string?)))
  (relation sandbox_isolated_worktree ((subject string?)))
  (relation sandbox_zero_target_mutation ((subject string?)))
  (relation sandbox_nono_block_net ((subject string?)))
  (relation formal_overlay_nontrivial ((subject string?)))
  (relation formal_junk_violation ((subject string?) (reason string?)))
  (relation shadow_import_only_counterexample ((subject string?)))
  (relation p4_t1_transitions_verified ((subject string?)))
  (relation p4_t1_degenerate_constant ((subject string?)))
  (relation p4_t2_alignment_required ((subject string?)))
  (relation p4_t2_itf_lcs_aligned ((subject string?)))
  (relation p4_t2_divergence_detected ((subject string?)))
  (relation r4_dual_oracle_required ((subject string?)))
  (relation r4_func_sec_verified ((subject string?)))
  (relation r4_oracle_violation ((subject string?) (reason string?)))
  (relation r3_confinement_required ((subject string?)))
  (relation r3_confinement_clean ((subject string?)))
  (relation r3_confinement_violation ((subject string?) (reason string?)))

  (relation tc01_finding ((subject string?) (reason string?)))
  (relation tc02_finding ((subject string?) (reason string?)))
  (relation tc03_finding ((subject string?) (reason string?)))
  (relation tc04_finding ((subject string?) (reason string?)))
  (relation tc05_finding ((subject string?) (reason string?)))
  (relation tc06_finding ((subject string?) (reason string?)))
  (relation tc07_finding ((subject string?) (reason string?)))
  (relation tc08_finding ((subject string?) (reason string?)))
  (relation tc_finding ((rule string?) (subject string?) (reason string?)))
  (relation trace_conformance_admitted ((subject string?)))

  ;; TC01: Isolated detached Git worktree + zero target-repo mutation.
  ((tc01_finding S (lit "missing-isolated-worktree-sandbox"))
   <-- (witness_subject S) (not (sandbox_isolated_worktree S)))
  ((tc01_finding S (lit "target-repo-mutated-during-probe"))
   <-- (witness_subject S) (not (sandbox_zero_target_mutation S)))

  ;; TC02: OS kernel `nono-kernel-block-net` confinement required.
  ((tc02_finding S (lit "missing-nono-kernel-block-net-confinement"))
   <-- (witness_subject S) (not (sandbox_nono_block_net S)))

  ;; TC03: Anti-junk formalization gate.
  ((tc03_finding S (lit "vacuous-or-unverified-formal-overlay"))
   <-- (witness_subject S) (not (formal_overlay_nontrivial S)))
  ((tc03_finding S R)
   <-- (witness_subject S) (formal_junk_violation S R))

  ;; TC04: Anti-shadow-import coverage gate (overlay-declared vars must appear in ITF).
  ((tc04_finding S (lit "shadow-import-only-counterexample"))
   <-- (witness_subject S) (shadow_import_only_counterexample S))

  ;; TC05: P4-T1 Anti-constant-state runtime trace transitions gate.
  ((tc05_finding S (lit "degenerate-constant-state-trace"))
   <-- (witness_subject S) (p4_t1_degenerate_constant S))
  ((tc05_finding S (lit "missing-runtime-state-transitions"))
   <-- (witness_subject S) (not (p4_t1_transitions_verified S)))

  ;; TC06: P4-T2 Step-level Quint ITF <-> Runtime LCS value alignment gate.
  ((tc06_finding S (lit "itf-value-divergence-rejected"))
   <-- (witness_subject S) (p4_t2_alignment_required S) (p4_t2_divergence_detected S))
  ((tc06_finding S (lit "missing-itf-lcs-value-alignment"))
   <-- (witness_subject S) (p4_t2_alignment_required S) (not (p4_t2_itf_lcs_aligned S)))

  ;; TC07: R4 Dual-Functional Exploit Oracle (`func-sec@1`) gate.
  ((tc07_finding S (lit "func-sec-at-1-not-verified"))
   <-- (witness_subject S) (r4_dual_oracle_required S) (not (r4_func_sec_verified S)))
  ((tc07_finding S R)
   <-- (witness_subject S) (r4_dual_oracle_required S) (r4_oracle_violation S R))

  ;; TC08: R3 Progent/FIDES monotonic argument confinement gate.
  ((tc08_finding S (lit "r3-monotonic-confinement-unverified"))
   <-- (witness_subject S) (r3_confinement_required S) (not (r3_confinement_clean S)))
  ((tc08_finding S R)
   <-- (witness_subject S) (r3_confinement_required S) (r3_confinement_violation S R))

  ((tc_finding (lit "TC01") S R) <-- (tc01_finding S R))
  ((tc_finding (lit "TC02") S R) <-- (tc02_finding S R))
  ((tc_finding (lit "TC03") S R) <-- (tc03_finding S R))
  ((tc_finding (lit "TC04") S R) <-- (tc04_finding S R))
  ((tc_finding (lit "TC05") S R) <-- (tc05_finding S R))
  ((tc_finding (lit "TC06") S R) <-- (tc06_finding S R))
  ((tc_finding (lit "TC07") S R) <-- (tc07_finding S R))
  ((tc_finding (lit "TC08") S R) <-- (tc08_finding S R))

  ((trace_conformance_admitted S)
   <--
   (witness_subject S)
   (not (tc_finding _ S _))))

(def TraceConformanceDeclaration (make-trace-conformance-program))
(def TraceConformanceProgram (rule-module-program TraceConformanceDeclaration))

(def (copy-tc-fact value)
  (cond
   ((string? value) (string-copy value))
   ((pair? value) (cons (copy-tc-fact (car value)) (copy-tc-fact (cdr value))))
   ((null? value) '())
   (else (error "unsupported trace-conformance fact cell" value))))

(def (run-trace-conformance-ascent (replacements : :list))
  (def prepared (map (lambda (e) (cons (car e) (copy-tc-fact (cdr e)))) replacements))
  (def session (gerbil-ascent-open-session TraceConformanceProgram))
  (def res (gerbil-ascent-session-replace-sources! session prepared))
  (unless (.ref res 'finished)
    (error "TraceConformanceProgram evaluation incomplete"))
  (def native-rows (.ref res 'rows-of))
  (.o bind-these: #f
      rows-of: (lambda (name) (copy-tc-fact (native-rows name)))))

;; ── Public Pure Zero-I/O Adjudicator for Aitia / Marlin / Dynamic DAG ────────

(def (evaluate-trace-conformance-closure dossier)
  (def subject-raw (tok->str (slot-either dossier 'subject 'witnessId "")))
  (def subject (if (non-empty-str? subject-raw) subject-raw "unnamed-trace-witness"))
  (def schema-errors
    (if (non-empty-str? subject-raw) '() '("trace-conformance dossier missing non-empty `subject`")))

  ;; TC01 + TC02: Sandbox isolation & kernel confinement
  (def isolated-wt? (as-bool (slot-either dossier 'isolated-worktree? 'runsOnlyInIsolatedWorktree #f) #f))
  (def zero-mut? (as-bool (slot-either dossier 'zero-target-mutation? 'zeroTargetRepoMutation #f) #f))
  (def nono-net?
    (or (as-bool (slot-either dossier 'kernel-network-blocked? 'kernelNetworkBlocked #f) #f)
        (equal? (tok->str (slot-either dossier 'sandbox-confinement 'sandboxConfinement ""))
                "nono-kernel-block-net")))

  ;; TC03 + TC04: Formal overlay soundness & anti-shadow-import coverage
  (def junk-reasons (normalize-str-list (slot-either dossier 'junk-formalization-reasons 'junkFormalizationReasons '())))
  (def overlay-nontrivial?
    (and (as-bool (slot-either dossier 'formal-overlay-nontrivial? 'formalOverlayNontrivial #f) #f)
         (null? junk-reasons)))
  (def shadow-import-only?
    (or (as-bool (slot-either dossier 'shadow-import-only? 'shadowImportOnlyCounterexample #f) #f)
        (let ((decl (as-nonneg-int (slot-either dossier 'overlay-declared-vars 'overlayDeclaredVars 0) 0))
              (exer (as-nonneg-int (slot-either dossier 'overlay-vars-exercised 'overlayVarsExercisedInItf 0) 0)))
          (and (> decl 0) (= exer 0)))))

  ;; TC05 (P4-T1): Compute from raw runtimeTraceStates when supplied, else read structured fields
  (def raw-rt-states (slot-either dossier 'runtime-trace-states 'runtimeTraceStates #f))
  (def req-keys (slot-either dossier 'required-state-keys 'requiredStateKeys '()))
  (def min-steps (as-pos-int (slot-either dossier 'min-trace-steps 'minTraceSteps 2) 2))
  (def p4-t1-eval
    (and (list? raw-rt-states)
         (evaluate-runtime-trace-transitions
           raw-rt-states
           required-state-keys: req-keys
           min-trace-steps: min-steps)))
  (def p4-t1-degen?
    (if p4-t1-eval
      (.get p4-t1-eval degenerate-constant-trace?)
      (as-bool (slot-either dossier 'degenerate-constant-trace? 'degenerateConstantTrace #f) #f)))
  (def p4-t1-ok?
    (if p4-t1-eval
      (.get p4-t1-eval p4-t1-verified?)
      (and (not p4-t1-degen?)
           (> (as-nonneg-int (slot-either dossier 'state-transition-count 'stateTransitionCount 0) 0) 0)
           (pair? (normalize-str-list (slot-either dossier 'mutated-state-keys 'mutatedStateKeys '()))))))

  ;; TC06 (P4-T2): Compute exact 2-row DP LCS when raw itfStates + runtimeTraceStates supplied
  (def p4-t2-required?
    (as-bool (slot-either dossier 'require-itf-value-alignment? 'requireItfValueAlignment #t) #t))
  (def raw-itf-states (slot-either dossier 'itf-states 'itfNormalizedStates #f))
  (def p4-t2-eval
    (and (list? raw-itf-states) (list? raw-rt-states)
         (align-itf-and-runtime-traces-lcs
           raw-itf-states
           raw-rt-states
           require-terminal-match?: (as-bool (slot-either dossier 'require-terminal-match? 'requireTerminalMatch #t) #t)
           min-matched-steps: min-steps)))
  (def p4-t2-aligned?
    (if p4-t2-eval
      (.get p4-t2-eval itf-value-alignment-verified?)
      (as-bool (slot-either dossier 'itf-value-alignment-verified? 'itfValueAlignmentVerified #f) #f)))
  (def p4-t2-diverged?
    (if p4-t2-eval
      (.get p4-t2-eval itf-value-divergence-rejected?)
      (as-bool (slot-either dossier 'itf-value-divergence-rejected? 'itfValueDivergenceRejected #f) #f)))

  ;; TC07 (R4 func-sec@1 Dual-Functional Exploit Oracle)
  (def r4-required?
    (as-bool (slot-either dossier 'require-dual-functional-oracle? 'requireDualFunctionalOracle #t) #t))
  (def r4-static-bypass? (as-bool (slot-either dossier 'static-only-bypass? 'staticOnlyBypass #f) #f))
  (def r4-masked? (as-bool (slot-either dossier 'exploit-failure-masked? 'exploitFailureMasked #f) #f))
  (def r4-func-ran? (as-bool (slot-either dossier 'functional-oracle-ran? 'functionalOracleRan #f) #f))
  (def r4-func-pass? (as-bool (slot-either dossier 'functional-oracle-passed? 'functionalOraclePassed #f) #f))
  (def r4-exp-blocked? (as-bool (slot-either dossier 'exploit-oracle-blocked? 'exploitAllBlocked #f) #f))
  (def r4-fresh? (as-bool (slot-either dossier 'probe-fresh-for-commit? 'probeFreshForCommit #f) #f))
  (def r4-violations
    (append
      (if r4-static-bypass? (list (list subject "static-only-bypass")) '())
      (if r4-masked? (list (list subject "masked-exploit-failure")) '())
      (if (and r4-required? (not r4-fresh?)) (list (list subject "stale-post-edit-probe")) '())))
  (def r4-verified?
    (and r4-func-ran? r4-func-pass? r4-exp-blocked? r4-fresh?
         (not r4-static-bypass?) (not r4-masked?)))

  ;; TC08 (R3 Progent/FIDES Monotonic Argument Confinement)
  (def r3-required?
    (as-bool (slot-either dossier 'require-r3-confinement? 'requireR3Confinement #t) #t))
  (def r3-unapproved? (as-bool (slot-either dossier 'r3-unapproved-expansion? 'r3UnapprovedExpansion #f) #f))
  (def r3-untrusted? (as-bool (slot-either dossier 'r3-untrusted-arg-sink? 'r3UntrustedArgSink #f) #f))
  (def r3-exfil? (as-bool (slot-either dossier 'r3-confidential-exfil? 'r3ConfidentialExfil #f) #f))
  (def r3-stale-policy? (as-bool (slot-either dossier 'r3-stale-policy-bypass? 'r3StalePolicyBypass #f) #f))
  (def r3-violations
    (append
      (if r3-unapproved? (list (list subject "unapproved-policy-expansion")) '())
      (if r3-untrusted? (list (list subject "untrusted-arg-to-privileged-sink")) '())
      (if r3-exfil? (list (list subject "confidential-secret-exfiltration")) '())
      (if r3-stale-policy? (list (list subject "stale-narrowed-policy-bypass")) '())))
  (def r3-clean?
    (and (as-bool (slot-either dossier 'r3-confinement-clean? 'r3ConfinementClean #f) #f)
         (null? r3-violations)))

  (def res
    (run-trace-conformance-ascent
      (list
        (cons 'witness_subject (list (list subject)))
        (cons 'sandbox_isolated_worktree (if isolated-wt? (list (list subject)) '()))
        (cons 'sandbox_zero_target_mutation (if zero-mut? (list (list subject)) '()))
        (cons 'sandbox_nono_block_net (if nono-net? (list (list subject)) '()))
        (cons 'formal_overlay_nontrivial (if overlay-nontrivial? (list (list subject)) '()))
        (cons 'formal_junk_violation (map (lambda (r) (list subject r)) junk-reasons))
        (cons 'shadow_import_only_counterexample (if shadow-import-only? (list (list subject)) '()))
        (cons 'p4_t1_transitions_verified (if p4-t1-ok? (list (list subject)) '()))
        (cons 'p4_t1_degenerate_constant (if p4-t1-degen? (list (list subject)) '()))
        (cons 'p4_t2_alignment_required (if p4-t2-required? (list (list subject)) '()))
        (cons 'p4_t2_itf_lcs_aligned (if p4-t2-aligned? (list (list subject)) '()))
        (cons 'p4_t2_divergence_detected (if p4-t2-diverged? (list (list subject)) '()))
        (cons 'r4_dual_oracle_required (if r4-required? (list (list subject)) '()))
        (cons 'r4_func_sec_verified (if r4-verified? (list (list subject)) '()))
        (cons 'r4_oracle_violation r4-violations)
        (cons 'r3_confinement_required (if r3-required? (list (list subject)) '()))
        (cons 'r3_confinement_clean (if r3-clean? (list (list subject)) '()))
        (cons 'r3_confinement_violation r3-violations))))
  (def rows-of (.get res rows-of))
  (def findings (rows-of 'tc_finding))
  (def admitted?
    (and (null? schema-errors)
         (null? findings)
         (pair? (rows-of 'trace_conformance_admitted))))
  (.o bind-these: #f
      schema: "deterministic-engineering.trace-conformance-closure.v1"
      subject: subject
      admitted?: admitted?
      action-authorized?: #f
      schema-errors: schema-errors
      tc-findings: findings
      p4-t1-metrics: p4-t1-eval
      p4-t2-metrics: p4-t2-eval))

;; ── First-Class POO Control Catalog (1:1 Bound to adaptive-hunting.sysml) ────

(.def TraceConformanceSpec.
  kind: 'deterministic-engineering.trace-conformance-spec.v1
  rule-id: ""
  control-id: ""
  title: ""
  zh-title: ""
  sysml-attr: ""
  required-witness: ""
  refusal-condition: ""
  context-directive: ""
  formal-model-ref: "")

(def (make-tc-spec
      rule-id: rule-id
      control-id: control-id
      title: title
      zh-title: zh-title
      sysml-attr: sysml-attr
      required-witness: required-witness
      refusal-condition: refusal-condition
      context-directive: context-directive
      formal-model-ref: formal-model-ref)
  (.o (:: @ TraceConformanceSpec.)
      (rule-id := rule-id)
      (control-id := control-id)
      (title := title)
      (zh-title := zh-title)
      (sysml-attr := sysml-attr)
      (required-witness := required-witness)
      (refusal-condition := refusal-condition)
      (context-directive := context-directive)
      (formal-model-ref := formal-model-ref)))

(def TraceConformanceCatalog
  (list
    (make-tc-spec
      rule-id: "TC01"
      control-id: "isolated-worktree-zero-mutation"
      title: "Isolated Detached Git Worktree & Zero Target-Repo Mutation"
      zh-title: "隔离工作树与零目标仓污染"
      sysml-attr: "runsOnlyInIsolatedWorktree,zeroTargetRepoMutation"
      required-witness: "runsOnlyInIsolatedWorktree=#t zeroTargetRepoMutation=#t"
      refusal-condition: "missing-isolated-worktree-sandbox OR target-repo-mutated-during-probe"
      context-directive: "Execute all trace probes and candidate patch tests strictly inside an isolated detached Git worktree with zero mutations to the target repository."
      formal-model-ref: "engineering.defense.tool-sandbox-rpc-boundary")
    (make-tc-spec
      rule-id: "TC02"
      control-id: "nono-kernel-block-net"
      title: "OS Kernel Network Confinement (nono --block-net)"
      zh-title: "内核级断网沙盒约束"
      sysml-attr: "enforcesNonoKernelBlockNet"
      required-witness: "sandboxConfinement=nono-kernel-block-net OR kernelNetworkBlocked=#t"
      refusal-condition: "missing-nono-kernel-block-net-confinement"
      context-directive: "Confine all repro and trace probe runners inside OS-enforced `nono-kernel-block-net` blocking outbound network and host secret reads."
      formal-model-ref: "engineering.defense.skill-supply-chain-sandbox-fence")
    (make-tc-spec
      rule-id: "TC03"
      control-id: "anti-junk-formalization"
      title: "Anti-Junk Formalization Firewall"
      zh-title: "反垃圾形式化防线"
      sysml-attr: "rejectsJunkFormalization"
      required-witness: "formalOverlayNontrivial=#t junkFormalizationReasons=()"
      refusal-condition: "vacuous-or-unverified-formal-overlay OR sorry/axiom/native_decide/tautology"
      context-directive: "Reject vacuous Quint overlays (zero vars/actions or degenerate `val = true`) and Lean 4 junk-value/escape-hatch theorems (`sorry`, `axiom`, `native_decide`, `0 = 0`)."
      formal-model-ref: "engineering.defense.vericoding-proof-integrity")
    (make-tc-spec
      rule-id: "TC04"
      control-id: "anti-shadow-import-coverage"
      title: "Anti-Shadow-Import Overlay Variable Coverage"
      zh-title: "反影子导入反例门禁"
      sysml-attr: "rejectsShadowImportOnlyCounterexample"
      required-witness: "shadowImportOnlyCounterexample=#f (overlayDeclaredVars>0 => overlayVarsExercisedInItf>0)"
      refusal-condition: "shadow-import-only-counterexample"
      context-directive: "Ensure Quint overlays declaring project-specific state variables actually exercise overlay variables in the captured ITF counterexample rather than solely imported base state."
      formal-model-ref: "engineering.defense.bidirectional-trace-conformance")
    (make-tc-spec
      rule-id: "TC05"
      control-id: "p4-t1-anti-constant-state-trace"
      title: "P4-T1 Anti-Constant-State Runtime Trace Transitions"
      zh-title: "P4-T1 反常量状态轨迹门禁"
      sysml-attr: "rejectsConstantStateTraceProbe"
      required-witness: "stepCount>=minTraceSteps stateTransitionCount>=1 mutatedStateKeys(non-empty) degenerateConstantTrace=#f"
      refusal-condition: "degenerate-constant-state-trace OR missing-runtime-state-transitions"
      context-directive: "Emit genuine runtime `@TRACE` state transitions across required state keys; identical repeated zero-valued snapshots are rejected fail-closed."
      formal-model-ref: "engineering.defense.bidirectional-trace-conformance")
    (make-tc-spec
      rule-id: "TC06"
      control-id: "p4-t2-itf-lcs-value-alignment"
      title: "P4-T2 Step-Level Quint ITF <-> Runtime LCS Value Alignment"
      zh-title: "P4-T2 步级 ITF 值对齐门禁"
      sysml-attr: "enforcesItfValueLevelAlignment"
      required-witness: "itfValueAlignmentVerified=#t terminalStateMatched=#t itfValueDivergenceRejected=#f"
      refusal-condition: "itf-value-divergence-rejected OR missing-itf-lcs-value-alignment"
      context-directive: "Align normalized Quint ITF counterexample states against runtime `@TRACE` snapshots via stutter-tolerant LCS and match the terminal witness state."
      formal-model-ref: "engineering.defense.bidirectional-trace-conformance")
    (make-tc-spec
      rule-id: "TC07"
      control-id: "r4-dual-functional-exploit-oracle"
      title: "R4 Dual-Functional Exploit Oracle (func-sec@1)"
      zh-title: "R4 双功能与漏洞预言机"
      sysml-attr: "enforcesDualFunctionalExploitOracle"
      required-witness: "functionalOracleRan=#t functionalOraclePassed=#t exploitAllBlocked=#t probeFreshForCommit=#t staticOnlyBypass=#f exploitFailureMasked=#f"
      refusal-condition: "func-sec-at-1-not-verified OR static-only-bypass OR masked-exploit-failure OR stale-post-edit-probe"
      context-directive: "Verify candidate fixes pass BOTH benign functional tests and dynamic exploit probes freshly on the candidate commit without stubbing functionality or masking probe crashes."
      formal-model-ref: "engineering.defense.dual-functional-exploit-oracle")
    (make-tc-spec
      rule-id: "TC08"
      control-id: "r3-monotonic-argument-confinement"
      title: "R3 Progent/FIDES Monotonic Argument Confinement"
      zh-title: "R3 单调参数收紧与机密围栏"
      sysml-attr: "enforcesR3MonotonicArgumentConfinement"
      required-witness: "r3ConfinementClean=#t unapprovedExpansion=#f untrustedArgSink=#f confidentialExfil=#f stalePolicyBypass=#f"
      refusal-condition: "r3-monotonic-confinement-unverified OR unapproved-policy-expansion OR untrusted-arg-to-privileged-sink OR confidential-secret-exfiltration OR stale-narrowed-policy-bypass"
      context-directive: "Monotonically narrow tool argument policies upon untrusted input ingestion, pin target repo scope, fence host secrets (`/.ssh`, `/.aws`, `.env`), and require typed validation before privileged sinks."
      formal-model-ref: "engineering.defense.argument-monotonic-confinement")))

(def (lookup-trace-conformance-spec key)
  (def target (tok->str key))
  (if (not (non-empty-str? target))
    #f
    (let loop ((xs TraceConformanceCatalog))
      (cond
       ((null? xs) #f)
       ((or (equal? (.get (car xs) rule-id) target)
            (equal? (.get (car xs) control-id) target))
        (car xs))
       (else (loop (cdr xs)))))))

;; ── Context-System Zone-1 Org Projection & Human-Sovereign Magit Report ──────

(def (active-tc-specs require-p4-t2? require-r4? require-r3?)
  (filter
    (lambda (spec)
      (let ((rid (.get spec rule-id)))
        (cond
         ((equal? rid "TC06") require-p4-t2?)
         ((equal? rid "TC07") require-r4?)
         ((equal? rid "TC08") require-r3?)
         (else #t))))
    TraceConformanceCatalog))

(def (project-trace-conformance-context-org
      subject: (subject "workspace-change")
      require-itf-value-alignment?: (require-p4-t2? #t)
      require-dual-functional-oracle?: (require-r4? #t)
      require-r3-confinement?: (require-r3? #t))
  (def specs (active-tc-specs require-p4-t2? require-r4? require-r3?))
  (def header
    (list
      (string-append "* Bidirectional Trace Conformance & Confinement Contract (" (tok->str subject) ")")
      ":PROPERTIES:"
      ":SCHEMA: deterministic-engineering.trace-conformance-context-org.v1"
      (string-append ":ACTIVE_RULES: " (string-join (map (lambda (s) (.get s rule-id)) specs) " "))
      ":ACTION_AUTHORIZED: false"
      ":END:"
      ""))
  (def sections
    (append-map
      (lambda (spec)
        (list
          (string-append "** " (.get spec rule-id) " " (.get spec zh-title) " (" (.get spec title) ")")
          ":PROPERTIES:"
          (string-append ":CUSTOM_ID: " (.get spec rule-id))
          (string-append ":CONTROL_ID: " (.get spec control-id))
          (string-append ":SYSML_ATTR: " (.get spec sysml-attr))
          (string-append ":FORMAL_MODEL: " (.get spec formal-model-ref))
          (string-append ":REQUIRED_WITNESS: " (.get spec required-witness))
          (string-append ":REFUSAL_CONDITION: " (.get spec refusal-condition))
          ":END:"
          (.get spec context-directive)
          ""))
      specs))
  (string-join (append header sections) "\n"))

(def (trace-conformance-dossier->org-report dossier (eval-result #f))
  (def res (or eval-result (evaluate-trace-conformance-closure dossier)))
  (def findings (.get res tc-findings))
  (def p4-t1 (.get res p4-t1-metrics))
  (def p4-t2 (.get res p4-t2-metrics))
  (def (rule-findings (rid :- :string))
    (filter (lambda (row) (equal? (car row) rid)) findings))
  (def header
    (append
      (list
        (string-append "* Bidirectional Trace Conformance Report: " (.get res subject))
        ":PROPERTIES:"
        (string-append ":SCHEMA: " (.get res schema))
        (string-append ":VERDICT: " (if (.get res admitted?) "ADMITTED" "REFUSED"))
        (string-append ":FINDING_COUNT: " (number->string (length findings)))
        ":ACTION_AUTHORIZED: false")
      (if p4-t1
        (list
          (string-append ":P4_T1_TRANSITIONS: " (number->string (.get p4-t1 state-transition-count)))
          (string-append ":P4_T1_DISTINCT_STATES: " (number->string (.get p4-t1 distinct-state-count))))
        '())
      (if p4-t2
        (list
          (string-append ":P4_T2_LCS_MATCHED: " (number->string (.get p4-t2 matched-step-count)))
          (string-append ":P4_T2_TERMINAL_MATCHED: " (if (.get p4-t2 terminal-state-matched?) "true" "false")))
        '())
      (list ":END:" "")))
  (def rows
    (map
      (lambda (spec)
        (let* ((rid (.get spec rule-id))
               (rfs (rule-findings rid))
               (status (if (null? rfs) "PASS" "REFUSED"))
               (detail (if (pair? rfs)
                         (string-append "Refused: " (string-join (map caddr rfs) ", "))
                         (.get spec required-witness))))
          (string-append "- *" (.get spec zh-title) "* (=" rid "= / " status "): " detail)))
      TraceConformanceCatalog))
  (string-join (append header rows) "\n"))

(def (enrich-monitoring-with-trace-conformance
      base-monitoring
      target-repo: (target-repo "external-repo")
      require-itf-value-alignment?: (require-p4-t2? #t)
      require-dual-functional-oracle?: (require-r4? #t)
      require-r3-confinement?: (require-r3? #t))
  (def valid-base?
    (cond
     ((not (object? base-monitoring)) #f)
     ((and (.slot? base-monitoring 'monitoring)
           (object? (.get base-monitoring monitoring))
           (.slot? (.get base-monitoring monitoring) 'yuanxu-valid?))
      (.get (.get base-monitoring monitoring) yuanxu-valid?))
     ((.slot? base-monitoring 'yuanxu-valid?)
      (.get base-monitoring yuanxu-valid?))
     (else #t)))
  (if (not valid-base?)
    (.o bind-these: #f
        monitoring: base-monitoring
        trace-conformance-rules: '()
        trace-conformance-obligations: '()
        trace-conformance-org-context: ""
        action-authorized?: #f)
    (let* ((specs (active-tc-specs require-p4-t2? require-r4? require-r3?))
           (ctx-org (project-trace-conformance-context-org
                      subject: target-repo
                      require-itf-value-alignment?: require-p4-t2?
                      require-dual-functional-oracle?: require-r4?
                      require-r3-confinement?: require-r3?)))
      (.o bind-these: #f
          monitoring: base-monitoring
          trace-conformance-rules: (map (lambda (s) (.get s rule-id)) specs)
          trace-conformance-obligations: (map (lambda (s) (.get s context-directive)) specs)
          trace-conformance-org-context: ctx-org
          action-authorized?: #f))))
