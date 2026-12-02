#!/usr/bin/env gxi
;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Canonical Yuanxu + Functional Fun-Flow Verification Execution Control Plane (Thin CLI Facade).
;;; Modularized into cohesive <500-line Scheme submodules under `t/harness/funflow-exec/`:
;;;   - `funflow-exec/utils.ss`: Gerbil 0.19 native stdlib helpers, lstat guards, S-expr extractors
;;;   - `funflow-exec/discovery.ss`: zero-hardcoding Yuanxu/polyglot/Lean/package discovery
;;;   - `funflow-exec/engine.ss`: query algebra, parallel waves, Fun-Flow DAG & atomic cache
(import
  :std/encoding/json
  (only-in :std/source this-source-file)
  (only-in :clan/poo/object .o .get)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           flow->dag-runtime-manifest
           execution-plan-node-ids
           make-runtime-adapter
           make-adapter-result
           execution-request-name
           execution-request-plan-id
           execution-request-node-id
           make-local-eager-strategy
           make-cached-local-eager-strategy
           make-runner
           runner-plan
           runner-run
           run-result-receipt
           validate-replay-report
           replay-report-valid?
           replay-report-status
           replay-report-reasons)
  "funflow-exec/utils.ss"
  "funflow-exec/discovery.ss"
  "funflow-exec/engine.ss")
(export
  discover-all-units
  filter-units
  compile-units->funflow
  parse-cli-args
  run-funflow-cli
  main)

(def (repo-root-dir)
  (path-normalize (path-expand "../.." (path-directory (this-source-file)))))

(def (print-inventory units)
  (def by-mount (make-hash-table))
  (def by-kind (make-hash-table))
  (def by-domain (make-hash-table))
  (def (inc! tbl k) (hash-put! tbl k (+ 1 (or (hash-get tbl k) 0))))
  (for-each
    (lambda (u)
      (inc! by-mount (.get u mount))
      (inc! by-kind (symbol->string (.get u kind)))
      (inc! by-domain (.get u domain)))
    units)
  (displayln "=== Deterministic Engineering Yuanxu + Fun-Flow Verification Graph (" (length units) " units) ===")
  (displayln "\nBy Mount (discovered from init.ss + filesystem grammar):")
  (for-each (lambda (k) (displayln "  " k " : " (hash-get by-mount k)))
            (sort-strings (hash-keys by-mount)))
  (displayln "\nBy Language / Kind:")
  (for-each (lambda (k) (displayln "  " k " : " (hash-get by-kind k)))
            (sort-strings (hash-keys by-kind)))
  (displayln "\nBy Domain:")
  (for-each (lambda (k) (displayln "  " k " : " (hash-get by-domain k)))
            (sort-strings (hash-keys by-domain))))

(def (ascii-digits-only? s)
  (and (string? s)
       (> (string-length s) 0)
       (let ((len (string-length s)))
         (let loop ((i 0))
           (or (= i len)
               (let ((c (string-ref s i)))
                 (and (char>=? c #\0) (char<=? c #\9) (loop (+ i 1)))))))))

;; Fail-closed CLI flag parser (BUG-R21 / BUG-R62: unknown/typo, empty & non-ASCII-digit flags throw).
(def (parse-cli-args args)
  (def list-only? #f)
  (def plan-only? #f)
  (def impact? #f)
  (def include-external? #f)
  (def tag-groups '())
  (def all-tags '())
  (def mounts '())
  (def langs '())
  (def domains '())
  (def modules '())
  (def only '())
  (def skip '())
  (def changed-files '())
  (def cache-dir #f)
  (def report-path #f)
  (def jobs 1)
  (def limit #f)
  (for-each
    (lambda (a)
      (cond
       ((or (equal? a "--list") (equal? a "list")) (set! list-only? #t))
       ((equal? a "run") (void))
       ((equal? a "--plan") (set! plan-only? #t))
       ((equal? a "--impact") (set! impact? #t))
       ((equal? a "--include-external") (set! include-external? #t))
       ((string-prefix? "--tag=" a)
        (set! tag-groups (cons (split-csv (substring a 6 (string-length a))) tag-groups)))
       ((string-prefix? "--all-tags=" a)
        (set! all-tags (append all-tags (split-csv (substring a 11 (string-length a))))))
       ((string-prefix? "--mount=" a)
        (set! mounts (append mounts (split-csv (substring a 8 (string-length a))))))
       ((string-prefix? "--lang=" a)
        (set! langs (append langs (split-csv (substring a 7 (string-length a))))))
       ((string-prefix? "--domain=" a)
        (set! domains (append domains (split-csv (substring a 9 (string-length a))))))
       ((string-prefix? "--module=" a)
        (set! modules (append modules (split-csv (substring a 9 (string-length a))))))
       ((string-prefix? "--only=" a)
        (set! only (append only (split-csv (substring a 7 (string-length a))))))
       ((string-prefix? "--skip=" a)
        (set! skip (append skip (split-csv (substring a 7 (string-length a))))))
       ((string-prefix? "--changed=" a)
        (set! impact? #t)
        (set! changed-files
          (append changed-files
                  (map strip-dot-slash (split-csv (substring a 10 (string-length a)))))))
       ((string-prefix? "--cache=" a)
        (let ((v (substring a 8 (string-length a))))
          (when (= (string-length v) 0)
            (error "Invalid empty --cache value" a))
          (set! cache-dir v)))
       ((string-prefix? "--report=" a)
        (let ((v (substring a 9 (string-length a))))
          (when (= (string-length v) 0)
            (error "Invalid empty --report value" a))
          (set! report-path v)))
       ((string-prefix? "--jobs=" a)
        (let* ((raw (substring a 7 (string-length a)))
               (n (and (ascii-digits-only? raw) (string->number raw))))
          (unless (and (exact-integer? n) (> n 0))
            (error "Invalid --jobs value (expected positive integer)" a))
          (set! jobs n)))
       ((string-prefix? "--limit=" a)
        (let* ((raw (substring a 8 (string-length a)))
               (n (and (ascii-digits-only? raw) (string->number raw))))
          (unless (and (exact-integer? n) (>= n 0))
            (error "Invalid --limit value (expected non-negative integer)" a))
          (set! limit n)))
       (else
        (error "Unknown Fun-Flow CLI argument (fail-closed typo guard)" a))))
    args)
  (.o bind-these: #f
      list-only?: list-only?
      plan-only?: plan-only?
      impact?: impact?
      include-external?: include-external?
      tag-groups: (reverse tag-groups)
      all-tags: all-tags
      mounts: mounts
      langs: langs
      domains: domains
      modules: modules
      only: only
      skip: skip
      changed-files: changed-files
      cache-dir: cache-dir
      report-path: report-path
      jobs: jobs
      limit: limit))

(def (run-funflow-cli repo-root args)
  (def t0 (real-time))
  (def opts (parse-cli-args args))
  (def all-units (discover-all-units repo-root))

  (when (.get opts list-only?)
    (print-inventory all-units)
    (exit 0))

  (def selected (filter-units repo-root all-units opts))
  (when (null? selected)
    (if (.get opts impact?)
      (begin
        (displayln "FUNFLOW-IMPACT-OK affected=0 total=" (length all-units))
        (exit 0))
      (error "Fun-Flow query matched 0 verification units" args)))

  (def cache-dir (.get opts cache-dir))
  (def cache-tbl (load-exec-cache repo-root cache-dir))
  (def digests (make-hash-table))
  (def cached-units '())
  (def pending-units '())

  (for-each
    (lambda (u)
      (def uid (.get u id))
      (def dig (sha256-of-unit repo-root u))
      (hash-put! digests uid dig)
      (def hit (and cache-dir (hash-get cache-tbl uid)))
      (if (and (hash-table? hit) (equal? (hash-get hit "digest") dig))
        (set! cached-units (cons u cached-units))
        (set! pending-units (cons u pending-units))))
    selected)
  (set! cached-units (reverse cached-units))
  (set! pending-units (reverse pending-units))

  (def dag-flow (compile-units->funflow 'de-verification-flow selected))
  (def dag-manifest (flow->dag-runtime-manifest dag-flow "funflow-exec-req"))
  (def strategy
    (if cache-dir (make-cached-local-eager-strategy) (make-local-eager-strategy)))
  (def waves (partition-conflict-free-waves pending-units (.get opts jobs)))

  (when (.get opts plan-only?)
    (let ()
      (def plan-runner
        (make-runner strategy
          (make-runtime-adapter 'de-funflow-planner '(external)
            (lambda (req) (make-adapter-result (list 'plan (execution-request-name req)) 'ok 'planned #f #f))
            (lambda (rid) (make-adapter-result rid 'ok #f #f #f))
            (lambda (req) (make-adapter-result (list 'put (execution-request-name req)) 'ok #f #f #f))
            (lambda (h) (make-adapter-result (list 'get h) 'ok #f h #f)))))
      (def plan (runner-plan plan-runner dag-flow))
      (def dt-ms (inexact->exact (round (* 1000.0 (- (real-time) t0)))))
      (displayln "=== Fun-Flow DAG Plan (schema=" (cdr (assoc 'schema dag-manifest))
                 " nodes=" (length (execution-plan-node-ids plan))
                 " selected=" (length selected) "/" (length all-units)
                 " cached=" (length cached-units)
                 " pending=" (length pending-units)
                 " waves=" (length waves)
                 " jobs=" (.get opts jobs) ") ===")
      (for-each
        (lambda (u)
          (displayln "  [CACHE-HIT] " (.get u id) " (" (substring (hash-get digests (.get u id)) 0 12) ")"))
        cached-units)
      (let loop ((ws waves) (idx 1))
        (unless (null? ws)
          (displayln "  [WAVE " idx "] (" (length (car ws)) " units): "
                     (str-join (map (lambda (u) (.get u id)) (car ws)) ", "))
          (loop (cdr ws) (+ idx 1))))
      (displayln "FUNFLOW-PLAN-OK (" dt-ms "ms)")
      (exit 0)))

  (def precomputed (make-hash-table))
  (def any-failed? #f)
  (for-each
    (lambda (wave)
      (unless any-failed?
        (let ()
          (def (run-one u)
            (def uid (.get u id))
            (def ut0 (real-time))
            (displayln "▶ [funflow] " uid)
            (let-values (((code out) (exec-bash-captured repo-root (.get u script) (.get u timeout-sec))))
              (def dt (inexact->exact (round (* 1000.0 (- (real-time) ut0)))))
              (def ok? (= code 0))
              (def summary (last-nonempty-line out (if ok? "OK" (string-append "exit " (number->string code)))))
              (unless ok?
                (displayln "✗ [funflow] FAILED " uid " (exit=" code ", " dt "ms):\n" out))
              (list uid ok? code dt summary)))
          (def results
            (if (> (length wave) 1)
              (let ((threads (map (lambda (u) (spawn run-one u)) wave)))
                (map thread-join! threads))
              (map run-one wave)))
          (for-each
            (lambda (r)
              (hash-put! precomputed (car r) r)
              (unless (cadr r) (set! any-failed? #t)))
            results))))
    waves)

  (def executed-ids '())
  (def cached-ids '())
  (def failed-ids '())
  (def outcome-hashes '())

  (def adapter
    (make-runtime-adapter 'de-funflow-exec '(external)
      (lambda (request)
        (def uid (symbol->string (execution-request-name request)))
        (def dig (or (hash-get digests uid) ""))
        (def pre (hash-get precomputed uid))
        (def cached-hit (and (not pre) cache-dir (hash-get cache-tbl uid)))
        (cond
         (cached-hit
          (set! cached-ids (cons uid cached-ids))
          (let ((detail (or (hash-get cached-hit "detail") "cached pass")))
            (set! outcome-hashes
              (cons (hash ("id" uid) ("status" "cached") ("digest" dig) ("durationMs" 0) ("detail" detail))
                    outcome-hashes))
            (make-adapter-result
              (list 'funflow-exec uid 'cache-hit)
              'ok
              (list 'cached uid dig detail)
              (list 'funflow-artifact (execution-request-plan-id request) (execution-request-node-id request))
              #f)))
         (pre
          (let ((ok? (cadr pre))
                (dt (cadddr pre))
                (summary (car (cddddr pre))))
            (if ok?
              (begin
                (set! executed-ids (cons uid executed-ids))
                (when cache-dir
                  (hash-put! cache-tbl uid (hash ("digest" dig) ("detail" summary)))))
              (set! failed-ids (cons uid failed-ids)))
            (set! outcome-hashes
              (cons (hash ("id" uid) ("status" (if ok? "pass" "fail")) ("digest" dig)
                          ("durationMs" dt) ("detail" summary))
                    outcome-hashes))
            (make-adapter-result
              (list 'funflow-exec uid 'executed)
              (if ok? 'ok 'failed)
              (list (if ok? 'pass 'fail) uid dig summary)
              (list 'funflow-artifact (execution-request-plan-id request) (execution-request-node-id request))
              (if ok? #f summary))))
         (else
          (set! failed-ids (cons uid failed-ids))
          (make-adapter-result
            (list 'funflow-exec uid 'skipped-after-failure)
            'failed
            (list 'skipped uid dig "aborted by fail-fast wave")
            #f
            "aborted by fail-fast wave"))))
      (lambda (rid) (make-adapter-result rid 'ok #f #f #f))
      (lambda (req) (make-adapter-result (list 'store-put (execution-request-name req)) 'ok #f #f #f))
      (lambda (h) (make-adapter-result (list 'store-get h) 'ok #f h #f))))

  (def runner (make-runner strategy adapter))
  (def plan (runner-plan runner dag-flow))
  (def run-res (runner-run runner dag-flow '()))
  (def root-receipt (run-result-receipt run-res))
  (def replay-rep (validate-replay-report plan root-receipt))
  (def replay-valid? (replay-report-valid? replay-rep))

  (when (and cache-dir (null? failed-ids))
    (save-exec-cache! repo-root cache-dir cache-tbl))

  (def wall-ms (inexact->exact (round (* 1000.0 (- (real-time) t0)))))
  (when (.get opts report-path)
    (let ((abs-rep (path-expand (.get opts report-path) repo-root)))
      (write-funflow-json-atomic!
        abs-rep
        (hash ("schema" "deterministic-engineering.funflow-exec-report.v1")
              ("funflowManifestSchema" (symbol->string (cdr (assoc 'schema dag-manifest))))
              ("planNodeCount" (length (execution-plan-node-ids plan)))
              ("replayValid" replay-valid?)
              ("replayStatus" (symbol->string (replay-report-status replay-rep)))
              ("totalDiscovered" (length all-units))
              ("selectedCount" (length selected))
              ("executedCount" (length executed-ids))
              ("cachedCount" (length cached-ids))
              ("failedCount" (length failed-ids))
              ("waveCount" (length waves))
              ("durationMs" wall-ms)
              ("outcomes" (reverse outcome-hashes)))
        "--report file")))

  (unless (and (null? failed-ids) replay-valid?)
    (displayln "✗ FUNFLOW-EXEC-FAILED failed=" (length failed-ids)
               " replayStatus=" (replay-report-status replay-rep)
               " reasons=" (replay-report-reasons replay-rep))
    (exit 1))

  (displayln "✓ FUNFLOW-EXEC-OK selected=" (length selected)
             " executed=" (length executed-ids)
             " cached=" (length cached-ids)
             " waves=" (length waves)
             " planNodes=" (length (execution-plan-node-ids plan))
             " replayValid=" replay-valid?
             " (" wall-ms "ms)"))

(def (main . args)
  (run-funflow-cli (repo-root-dir) args))
