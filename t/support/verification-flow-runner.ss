;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; M5 Ops Runtime Adapter & End-to-End Multi-Method Verification Runner CLI Facade (10.154).
;;; Delegates implementation cleanly to cohesive submodules under `t/support/verification-flow/`:
;;;   - `verification-flow/engine-ops.ss`: SysML v2 cache & hardened POSIX-quoted engine drivers
;;;   - `verification-flow/cache-and-attestation.ss`: Input closure, toolchain probes, signed cache & Trust Store
;;;   - `verification-flow/pipeline.ss`: Parallel frontier waves, Fun-Flow Runner, Fleet & reuse predictor
;;;   - `verification-flow/ai-governance-cli.ss`: AI-SE patch/diff admission & Security Posture Matrix
(import
  :std/encoding/json
  :std/misc/process
  :clan/poo/object
  (only-in :std/source this-source-file)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           replay-report-valid?
           replay-report-status)
  :deterministic-engineering/library/verification-flow/func
  "verification-flow/engine-ops.ss"
  "verification-flow/cache-and-attestation.ss"
  "verification-flow/pipeline.ss"
  "verification-flow/ai-governance-cli.ss")
(export
  load-compiled-sysml-subjects
  make-process-tree-verification-subject
  make-backpressure-memory-verification-subject
  make-lease-fencing-verification-subject
  default-process-tree-step-mutability
  default-backpressure-step-mutability
  compute-step-input-digests
  compute-step-toolchain-fingerprints
  sha256-of-string
  ed25519-sign-string
  ensure-cache-signing-keypair!
  make-ed25519-trust-store
  write-ed25519-trust-store-json
  load-ed25519-trust-store-json
  verify-verification-report-attestation
  verify-report-with-pinned-key
  verify-report-with-trust-store
  verify-fleet-report-with-pinned-key
  verify-fleet-report-with-trust-store
  load-verification-cache
  save-verification-cache!
  dispatch-verification-operation
  make-real-verification-runtime-adapter
  run-multi-method-verification-pipeline
  run-multi-method-fleet
  run-impacted-multi-method-fleet
  predict-fleet-reuse-plan
  run-check-ai-patch-verdict
  run-check-ai-diff-verdict
  run-verify-ai-diff-pipeline
  run-ai-security-posture-report
  format-ai-security-posture-markdown
  main)

(def (main mode-or-output . rest)
  (def repo-root (path-normalize (path-expand "../.." (path-directory (this-source-file)))))
  (cond
   ((equal? mode-or-output "--ai-security-posture")
    (let* ((json? (and (member "--json" rest) #t))
           (md? (and (member "--markdown" rest) #t))
           (res (run-ai-security-posture-report repo-root))
           (p (.get res posture))
           (ok? (.get res ok?)))
      (cond
       (json?
        (write-json (current-output-port) (.get res json-doc))
        (newline))
       (md?
        (display (format-ai-security-posture-markdown p)))
       (else
        (displayln (if ok? "AI-SECURITY-POSTURE-OK " "AI-SECURITY-POSTURE-FAILED ")
                   "subjects=" (.get p total-subjects)
                   " (eng=" (.get p engineering-subjects)
                   ",ai=" (.get p ai-security-subjects) ")"
                   " engines=" (.get p total-engines)
                   " countermodels=" (.get p total-countermodels)
                   " leanTheorems=" (.get p total-lean-theorems)
                   " stepUpSubjects=" (length (.get p stepup-required-subjects))
                   " arFindings=" (.get p ar-findings-count))))
      (unless ok? (exit 1))))
   ((equal? mode-or-output "--verify-ai-diff")
    (unless (pair? rest)
      (error "usage: --verify-ai-diff <output-dir> [<cache-dir>] [--json] [--require-no-stepup] [--base <ref>] [--file <path>]..."))
    (let* ((output-dir (car rest))
           (tail1 (cdr rest))
           (has-cache? (and (pair? tail1)
                            (not (and (> (string-length (car tail1)) 0)
                                      (char=? (string-ref (car tail1) 0) #\-)))))
           (cache-dir (and has-cache? (car tail1)))
           (flag-args (if has-cache? (cdr tail1) tail1))
           (res (run-verify-ai-diff-pipeline repo-root output-dir cache-dir flag-args))
           (opts (.get res opts))
           (ok? (.get res ok?)))
      (if (.get opts json?)
        (begin
          (write-json (current-output-port) (.get res json-doc))
          (newline))
        (displayln (if ok? "AI-DIFF-VERIFY-OK " "AI-DIFF-VERIFY-REFUSED ")
                   "receipt=" (or (.get res receipt-path) "none")
                   " nextAction=" (hash-get (.get res json-doc) "nextAction")
                   " executed=" (hash-get (.get res json-doc) "executed")
                   " reused=" (hash-get (.get res json-doc) "reused")))
      (unless ok? (exit 1))))
   ((equal? mode-or-output "--check-ai-diff")
    (let* ((res (run-check-ai-diff-verdict repo-root rest))
           (opts (.get res opts))
           (ok? (.get res ok?)))
      (if (.get opts json?)
        (begin
          (write-json (current-output-port) (.get res json-doc))
          (newline))
        (displayln (if ok? "AI-DIFF-ADMISSION-OK " "AI-DIFF-ADMISSION-REFUSED ")
                   "admitted=" (.get res admitted?)
                   " touchedGovernanceCore=" (.get res touched-governance-core?)
                   " requiresHumanStepUp=" (.get res requires-human-stepup?)
                   " affectedSubjects=" (length (.get res subject-verdicts))))
      (unless ok? (exit 1))))
   ((equal? mode-or-output "--check-ai-patch")
    (unless (pair? rest)
      (error "usage: --check-ai-patch <subject-key|identity> [--json] [--require-no-stepup] [--file <path>]..."))
    (let* ((res (run-check-ai-patch-verdict repo-root (car rest) (cdr rest)))
           (opts (.get res opts))
           (ok? (.get res ok?)))
      (if (.get opts json?)
        (begin
          (write-json (current-output-port) (.get res json-doc))
          (newline))
        (displayln (if ok? "AI-PATCH-ADMISSION-OK " "AI-PATCH-ADMISSION-REFUSED ")
                   (.get res subject-key)
                   " admitted=" (.get res admitted?)
                   " requiresHumanStepUp=" (.get res requires-human-stepup?)
                   " affected=" (.get res affected-steps)
                   " reusable=" (.get res reusable-steps)
                   " findings=" (.get res ar-findings)))
      (unless ok? (exit 1))))
   ((equal? mode-or-output "--verify-report")
    (unless (and (pair? rest) (pair? (cdr rest)))
      (error "usage: --verify-report <report.json> <trust-store.json>"))
    (let* ((report-path (path-expand (car rest) repo-root))
           (store-path (path-expand (cadr rest) repo-root))
           (ts (load-ed25519-trust-store-json store-path)))
      (unless (verify-report-with-trust-store report-path ts)
        (error "offline report verification failed (invalid signature, revoked key, or un-admitted report)"
               report-path))
      (displayln "MULTI-METHOD-VERIFY-REPORT-OK " report-path)))
   ((equal? mode-or-output "--verify-fleet")
    (unless (and (pair? rest) (pair? (cdr rest)))
      (error "usage: --verify-fleet <fleet-report.json> <trust-store.json>"))
    (let* ((fleet-path (path-expand (car rest) repo-root))
           (store-path (path-expand (cadr rest) repo-root))
           (ts (load-ed25519-trust-store-json store-path)))
      (unless (verify-fleet-report-with-trust-store fleet-path ts)
        (error "offline fleet verification failed (invalid Merkle signature, revoked key, or tampered child report)"
               fleet-path))
      (displayln "MULTI-METHOD-VERIFY-FLEET-OK " fleet-path)))
   ((equal? mode-or-output "--impact")
    (let* ((files (if (pair? rest)
                    rest
                    (filter (lambda (ln) (> (string-length ln) 0))
                            (string-split
                              (run-process '("git" "-c" "core.quotepath=false" "diff" "--name-only" "-z" "HEAD" "--")
                                           directory: repo-root)
                              #\nul))))
           (projected (project-sysml-model repo-root))
           (impact (changed-files->affected-frontier projected files)))
      (for-each
        (lambda (s)
          (when (pair? (.get s affected-steps))
            (displayln "AFFECTED " (.get s subject-key)
                       " direct=" (.get s direct-steps)
                       " transitive=" (.get s affected-steps))))
        impact)
      (displayln "MULTI-METHOD-IMPACT-OK changed-files=" (length files)
                 " affected-subjects=" (length (filter (lambda (s) (pair? (.get s affected-steps))) impact)))))
   ((equal? mode-or-output "--plan")
    (let* ((cache-dir (and (pair? rest) (> (string-length (car rest)) 0) (car rest)))
           (plan (predict-fleet-reuse-plan repo-root cache-dir: cache-dir)))
      (for-each
        (lambda (s)
          (displayln "SUBJECT " (.get s subject-key)
                     " pending=" (.get s pending)
                     " reusable=" (.get s reusable)))
        (.get plan subjects))
      (displayln "MULTI-METHOD-PLAN-OK pending=" (.get plan total-pending)
                 " reusable=" (.get plan total-reusable))))
   ((equal? mode-or-output "--fleet-bundle")
    (let* ((output-dir (car rest))
           (cache-dir (and (pair? (cdr rest)) (> (string-length (cadr rest)) 0) (cadr rest)))
           (raw-subs (and (pair? (cdr rest)) (pair? (cddr rest)) (> (string-length (caddr rest)) 0) (caddr rest)))
           (sub-keys (and raw-subs
                          (map string->symbol
                               (filter (lambda (s) (> (string-length s) 0))
                                       (string-split raw-subs #\,)))))
           (res (run-multi-method-fleet repo-root output-dir
                  cache-dir: cache-dir
                  subject-keys: sub-keys
                  emit-bundles?: #t)))
      (unless (.get res all-admitted?)
        (error "multi-method fleet bundle verification refused admission" (.get res fleet-report-path)))
      (displayln "MULTI-METHOD-FLEET-BUNDLE-OK " (.get res fleet-bundle-path)
                 " trust=" (.get res trust-bundle-path)
                 " dsse=" (.get res dsse-statement-path)
                 " subjects=" (length (.get res subject-keys))
                 " executed=" (.get res total-executed)
                 " reused=" (.get res total-reused)
                 " sysmlSha256=" (.get res sysml-sha256))))
   ((equal? mode-or-output "--fleet")
    (let* ((output-dir (car rest))
           (cache-dir (and (pair? (cdr rest)) (> (string-length (cadr rest)) 0) (cadr rest)))
           (res (run-multi-method-fleet repo-root output-dir cache-dir: cache-dir)))
      (unless (.get res all-admitted?)
        (error "multi-method fleet verification refused admission" (.get res fleet-report-path)))
      (displayln "MULTI-METHOD-FLEET-OK " (.get res fleet-report-path)
                 " subjects=" (length (.get res subject-keys))
                 " executed=" (.get res total-executed)
                 " reused=" (.get res total-reused))))
   ((and (string? mode-or-output)
         (> (string-length mode-or-output) 0)
         (char=? (string-ref mode-or-output 0) #\-))
    (error "unknown verification-flow-runner option" mode-or-output))
   (else
    (let* ((output-dir mode-or-output)
           (cache-dir (and (pair? rest) (> (string-length (car rest)) 0) (car rest)))
           (subject-key
             (if (and (pair? rest) (pair? (cdr rest)) (> (string-length (cadr rest)) 0))
               (string->symbol (cadr rest))
               'process-tree-reclamation))
           (outcome
             (run-multi-method-verification-pipeline repo-root
               subject-key: subject-key
               output-dir: output-dir
               cache-dir: cache-dir))
           (er-res (.get outcome er-result))
           (admitted ((.ref er-res 'rows-of) 'verification_admitted))
           (er-findings ((.ref er-res 'rows-of) 'er_finding)))
      (unless (and (replay-report-valid? (.get outcome replay-report))
                   (null? er-findings)
                   (pair? admitted))
        (error "multi-method verification pipeline refused admission"
               (list (replay-report-status (.get outcome replay-report))
                     er-findings
                     admitted)))
      (displayln "MULTI-METHOD-VERIFICATION-OK " (.get outcome report-path))))))
