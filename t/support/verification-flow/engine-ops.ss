;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Verification Runner — SysML v2 Model Cache & Hardened Engine Drivers (10.154).
;;; Enforces strict path-containment (`safe-relative-child-path?`), identifier allowlisting
;;; (`safe-identifier-token?`), and POSIX single-quote shell escaping (`posix-shell-quote`)
;;; before spawning Quint/Apalache, Lean 4/LeanPoo, Clippy/CBMC, or Rust OS Oracle subprocesses.
(import
  :std/encoding/json
  :std/misc/ports
  :std/misc/process
  (only-in :std/string/misc string-trim)
  :clan/poo/object
  (only-in :std/source this-source-file)
  (only-in :clan/poo/type validate)
  (only-in :deterministic-engineering/library/verification-flow/attestation
           safe-relative-child-path?
           safe-identifier-token?
           posix-shell-quote)
  :deterministic-engineering/library/verification-flow/types
  :deterministic-engineering/library/verification-flow/func
  :deterministic-engineering/library/verification-flow/rules
  :deterministic-engineering/library/verification-flow/sysml-compiler
  "../offline-verifier/crypto.ss")
(export
  runner-repo-root
  sysml-spec-path
  validate-sysml-strict-cached
  project-sysml-model
  load-sysml-projected
  load-compiled-sysml-subjects
  make-process-tree-verification-subject
  make-backpressure-memory-verification-subject
  make-lease-fencing-verification-subject
  exec-bash-captured
  assert-safe-rel-path!
  assert-contained-repo-path!
  assert-safe-token!
  verify-lean-axioms-output
  dispatch-verification-operation)

(def runner-repo-root
  (path-normalize (path-expand "../../.." (path-directory (this-source-file)))))

(def (sysml-spec-path (repo-root runner-repo-root))
  (path-expand
    "docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml"
    repo-root))

(def *sysml-strict-validated-cache* (make-hash-table))
(def *sysml-projected-cache* (make-hash-table))

(def (validate-sysml-strict-cached (repo-root runner-repo-root))
  (def sysml-path (sysml-spec-path repo-root))
  (def cur-sha (sha256-file sysml-path))
  (def cached (hash-get *sysml-strict-validated-cache* sysml-path))
  (unless (equal? cached cur-sha)
    (let ((strict-out (run-process (list "sysml" "-validate" "-strict" sysml-path))))
      (unless (string-contains strict-out "no errors")
        (error "OpenSysML strict validation failed" strict-out))
      (hash-put! *sysml-strict-validated-cache* sysml-path cur-sha)))
  cur-sha)

(def (project-sysml-model (repo-root runner-repo-root))
  (def sysml-path (sysml-spec-path repo-root))
  (def cur-sha (sha256-file sysml-path))
  (def cached (hash-get *sysml-projected-cache* sysml-path))
  (if (and (pair? cached) (equal? (car cached) cur-sha))
    (cdr cached)
    (let* ((json-text (run-process (list "sysml" "-convert" "api-json" sysml-path)))
           (parsed (call-with-input-string json-text (cut read-json <> object-as-hash: #t)))
           (projected (sysml-api-json->governance-facts parsed)))
      (hash-put! *sysml-projected-cache* sysml-path (cons cur-sha projected))
      projected)))

(def (load-sysml-projected (repo-root runner-repo-root))
  (project-sysml-model repo-root))

(def (load-compiled-sysml-subjects (repo-root runner-repo-root))
  (sysml-projected->compiled-subjects (load-sysml-projected repo-root)))

(def (make-process-tree-verification-subject)
  (.get (compile-sysml-subject-by-key (load-sysml-projected) 'process-tree-reclamation) subject))

(def (make-backpressure-memory-verification-subject)
  (.get (compile-sysml-subject-by-key (load-sysml-projected) 'backpressure-memory) subject))

(def (make-lease-fencing-verification-subject)
  (.get (compile-sysml-subject-by-key (load-sysml-projected) 'lease-fencing-token) subject))

;; ── Hardened Subprocess Execution & POSIX waitpid Decoding ──

(def (exec-bash-captured cwd script)
  ;; Change directory inside the forked bash child using POSIX single-quote escaping
  ;; so concurrent green-thread spawns are race-free and cwd cannot inject shell syntax.
  (def full-script (string-append "cd " (posix-shell-quote cwd) "\n" script))
  (def proc
    (open-process
      (list path: "/bin/bash"
            arguments: (list "-euo" "pipefail" "-c" full-script)
            stdin-redirection: #f
            stdout-redirection: #t
            stderr-redirection: #t)))
  (def output (read-all-as-string proc))
  (def raw-status (process-status proc))
  (close-port proc)
  (def exit-code
    (if (= (bitwise-and raw-status #x7f) 0)
      (arithmetic-shift raw-status -8)
      (+ 128 (bitwise-and raw-status #x7f))))
  (values exit-code output))

(def (last-nonempty-line text fallback)
  (def lines
    (filter (lambda (ln) (> (string-length ln) 0))
            (string-split text #\newline)))
  (if (pair? lines)
    (car (reverse lines))
    fallback))

(def (assert-safe-rel-path! label rel)
  (unless (safe-relative-child-path? rel)
    (error (string-append "Refusing unsafe or non-contained relative path for " label) rel))
  rel)

;; POSIX lstat segment-by-segment symlink containment inside `repo-root`.
;; Ensures every intermediate component is a real directory and the leaf matches `expected-type`
;; ('regular or 'directory), blocking symlink escapes out of `repo-root`.
(def (assert-contained-repo-path! repo-root label rel expected-type)
  (assert-safe-rel-path! label rel)
  (let loop ((segs (string-split rel #\/)) (acc repo-root))
    (if (null? segs)
      (error (string-append "Empty relative path for " label) rel)
      (let* ((seg (car segs))
             (rest (cdr segs))
             (cur (path-expand seg acc))
             (ftype (with-catch (lambda (_) #f)
                      (lambda () (file-info-type (file-info cur #f))))))
        (if (null? rest)
          (if (eq? ftype expected-type)
            cur
            (error (string-append "Refusing missing, symlinked, or wrong-type repo path for " label)
                   rel ftype expected-type))
          (if (eq? ftype 'directory)
            (loop rest cur)
            (error (string-append "Refusing symlinked or non-directory intermediate path for " label)
                   rel cur ftype)))))))

(def (assert-safe-token! label tok)
  (unless (safe-identifier-token? tok)
    (error (string-append "Refusing unsafe identifier/module token for " label) tok))
  tok)

;; Standard Lean 4 trusted axioms ONLY (BUG-R23):
;; Rejects `sorryAx`, custom axioms (`axiom evil : False`), `Lean.ofReduceBool`,
;; `Lean.trustCompiler`, malformed brackets, AND truncated/missing `#print axioms` output.
(def +lean-allowed-standard-axioms+
  '("propext" "Classical.choice" "Quot.sound"))

(def (verify-lean-axioms-output out theorems)
  (and (string? out)
       (list? theorems)
       (pair? theorems)
       (andmap (lambda (t) (and (string? t) (> (string-length t) 0))) theorems)
       (let ((verified-thms (make-hash-table))
             (bad? #f))
         (for-each
           (lambda (raw-line)
             (let ((line (string-trim raw-line)))
               (cond
                ((string-contains line " depends on axioms: [")
                 => (lambda (idx)
                      (let* ((prefix-len 21) ;; (string-length " depends on axioms: [")
                             (open-pos (+ idx prefix-len))
                             (len (string-length line))
                             (name-raw (substring line 0 idx))
                             (name (if (and (>= (string-length name-raw) 2)
                                            (char=? (string-ref name-raw 0) #\')
                                            (char=? (string-ref name-raw (- (string-length name-raw) 1)) #\'))
                                     (substring name-raw 1 (- (string-length name-raw) 1))
                                     #f)))
                        (if (or (not name)
                                (<= len open-pos)
                                (not (char=? (string-ref line (- len 1)) #\])))
                          (set! bad? #t)
                          (let* ((inner (substring line open-pos (- len 1)))
                                 (axioms (filter (lambda (a) (> (string-length a) 0))
                                                 (map string-trim (string-split inner #\,)))))
                            (if (or (null? axioms)
                                    (not (andmap (lambda (ax) (member ax +lean-allowed-standard-axioms+))
                                                 axioms)))
                              (set! bad? #t)
                              (hash-put! verified-thms name #t)))))))
                ((string-contains line " does not depend on any axioms")
                 => (lambda (idx)
                      (let* ((suffix-len 30) ;; (string-length " does not depend on any axioms")
                             (name-raw (substring line 0 idx))
                             (name (if (and (= (+ idx suffix-len) (string-length line))
                                            (>= (string-length name-raw) 2)
                                            (char=? (string-ref name-raw 0) #\')
                                            (char=? (string-ref name-raw (- (string-length name-raw) 1)) #\'))
                                     (substring name-raw 1 (- (string-length name-raw) 1))
                                     #f)))
                        (if name
                          (hash-put! verified-thms name #t)
                          (set! bad? #t)))))
                ((string-contains line "sorryAx")
                 (set! bad? #t)))))
           (string-split out #\newline))
         (and (not bad?)
              (andmap (lambda (thm) (hash-key? verified-thms thm)) theorems)))))

(def (subject-itf-artifact-dir repo-root subdir)
  (assert-safe-rel-path! "itf-subdir" subdir)
  (path-expand (string-append ".data/verification-artifacts/" subdir "/itf-traces") repo-root))

(def (run-quint-op repo-root step-name payload)
  (def qfile (assert-safe-rel-path! "quint-file" (alist-ref payload 'quint-file "")))
  (assert-contained-repo-path! repo-root "quint-file" qfile 'regular)
  (def qmain (assert-safe-token! "quint-main" (alist-ref payload 'quint-main "concurrency_process_tree_reclamation")))
  (def itf-subdir (assert-safe-rel-path! "itf-subdir" (alist-ref payload 'itf-subdir "process-tree-reclamation")))
  (def verify? (alist-ref payload 'verify? #t))
  (def verify-flag (if verify? " --verify" ""))
  (def n-traces (alist-ref payload 'n-traces 20))
  (def max-samples (alist-ref payload 'max-samples 60))
  (def max-steps (alist-ref payload 'max-steps 24))
  (unless (and (exact-integer? n-traces) (>= n-traces 1)
               (exact-integer? max-samples) (>= max-samples 1)
               (exact-integer? max-steps) (>= max-steps 1))
    (error "Invalid numeric Quint trace parameters" (list n-traces max-samples max-steps)))
  (def n-str (number->string n-traces))
  (def itf-dir (subject-itf-artifact-dir repo-root itf-subdir))
  (def q-qfile (posix-shell-quote qfile))
  (def q-qmain (posix-shell-quote qmain))
  (def q-itf-dir (posix-shell-quote itf-dir))
  (def q-itf-out (posix-shell-quote (string-append itf-dir "/trace_{seq}.itf.json")))
  (def script
    (string-append
      "export PATH=\"$HOME/.bun/bin:$PATH\"\n"
      "tmp_log=\"$(mktemp)\"\n"
      "trap 'rm -f \"$tmp_log\"' EXIT\n"
      "rc=0\n"
      "bun packages/quint-modules-resolver/src/cli.ts run-plan " q-qfile verify-flag " >\"$tmp_log\" 2>&1 || rc=$?\n"
      "cat \"$tmp_log\"\n"
      "test \"$rc\" -eq 0\n"
      "bun packages/quint-modules-resolver/src/cli.ts mbt-audit " q-qfile "\n"
      "rm -rf " q-itf-dir " && mkdir -p " q-itf-dir "\n"
      "quint run " q-qfile " --main " q-qmain " --mbt "
      "--max-samples " (number->string max-samples)
      " --n-traces " n-str
      " --max-steps " (number->string max-steps)
      " --invariant safety --seed 0x154 "
      "--out-itf " q-itf-out " >/dev/null\n"
      "echo \"ITF-EXPORT-OK count=$(ls -1 " q-itf-dir "/*.itf.json | wc -l | tr -d ' ')\"\n"))
  (let-values (((code out) (exec-bash-captured repo-root script)))
    (def ok? (and (= code 0)
                  (and (string-contains out "PLAN-OK") #t)
                  (and (string-contains out "MBT-AUDIT-OK") #t)
                  (and (string-contains out "100.0%") #t)
                  (and (string-contains out (string-append "ITF-EXPORT-OK count=" n-str)) #t)))
    (validate VerificationRawReceiptType
      (.o step: step-name
          exit-code: (if ok? 0 (if (= code 0) 1 code))
          artifacts: (list (cons 'quint-file qfile)
                           (cons 'artifact 'itf-trace)
                           (cons 'itf-trace-dir itf-dir)
                           (cons 'itf-trace-count n-traces))
          summary: (if ok?
                     (string-append "Quint verify+mbt-audit+" n-str "-ITF-export passed: "
                                    (last-nonempty-line out "ITF-EXPORT-OK"))
                     (string-append "Quint verification/ITF export failed: "
                                    (last-nonempty-line out "non-zero exit")))))))

(def (theorem->module-name thm)
  (let loop ((i (- (string-length thm) 1)))
    (cond
     ((< i 0) #f)
     ((char=? (string-ref thm i) #\.) (substring thm 0 i))
     (else (loop (- i 1))))))

(def (unique-nonempty-strings xs)
  (def acc '())
  (for-each
    (lambda (s)
      (when (and (string? s) (> (string-length s) 0) (not (member s acc)))
        (set! acc (cons s acc))))
    xs)
  (reverse acc))

(def (run-lean-op repo-root step-name payload)
  (def lake-rel (assert-safe-rel-path! "lake-root" (alist-ref payload 'lake-root "packages/lean-models")))
  (def lake-root (assert-contained-repo-path! repo-root "lake-root" lake-rel 'directory))
  (def lean-mod (alist-ref payload 'lean-module ""))
  (when (and (string? lean-mod) (> (string-length lean-mod) 0))
    (assert-safe-token! "lean-module" lean-mod))
  (def theorems (alist-ref payload 'theorems '()))
  (unless (and (list? theorems) (pair? theorems))
    (error "run-lean-op requires a non-empty list of Lean theorem names" theorems))
  (for-each (lambda (thm) (assert-safe-token! "lean-theorem" thm)) theorems)
  (def target-mods
    (let ((mods (unique-nonempty-strings
                  (cons lean-mod (filter string? (map theorem->module-name theorems))))))
      (if (pair? mods) mods '("DeterministicEngineering"))))
  (for-each (lambda (m) (assert-safe-token! "lean-target-module" m)) target-mods)
  (def build-args (apply string-append (map (lambda (m) (string-append " " (posix-shell-quote m))) target-mods)))
  (def import-lines (apply string-append (map (lambda (m) (string-append "import " m "\n")) target-mods)))
  (def axiom-lines
    (apply string-append
      (map (lambda (thm) (string-append "#print axioms " thm "\n")) theorems)))
  (def script
    (string-append
      "export PATH=\"$HOME/.elan/bin:$PATH\"\n"
      "lake build" build-args "\n"
      "lake env lean --stdin <<'LEAN_EOF'\n"
      import-lines
      axiom-lines
      "LEAN_EOF\n"))
  (let-values (((code out) (exec-bash-captured lake-root script)))
    (def axioms-ok? (verify-lean-axioms-output out theorems))
    (def ok? (and (= code 0) axioms-ok?))
    (validate VerificationRawReceiptType
      (.o step: step-name
          exit-code: (if ok? 0 (if (= code 0) 1 code))
          artifacts: (list (cons 'lake-root lake-root)
                           (cons 'theorem-count (length theorems)))
          summary: (if ok?
                     (string-append "Lean 4 / LeanPoo lake build + strict standard-axioms verified ("
                                    (number->string (length theorems)) " theorems)")
                     (string-append "Lean 4 / LeanPoo check failed (build error, non-standard axiom, or missing theorem): "
                                    (last-nonempty-line out "lake error")))))))

(def (run-source-contract-op repo-root step-name payload)
  (def subj-rel (assert-safe-rel-path! "subject-dir" (alist-ref payload 'subject-dir "")))
  (def subj-dir (assert-contained-repo-path! repo-root "subject-dir" subj-rel 'directory))
  (def tool (alist-ref payload 'tool 'clippy))
  (cond
   ((eq? tool 'cbmc)
    (let* ((raw-files (alist-ref payload 'cbmc-files '()))
           (_check-nonempty
             (unless (and (list? raw-files) (pair? raw-files))
               (error "CBMC source-contract requires a non-empty cbmc-files list" raw-files)))
           (files (map (lambda (f)
                         (assert-safe-rel-path! "cbmc-file" f)
                         (assert-contained-repo-path! subj-dir "cbmc-file" f 'regular)
                         f)
                       raw-files))
           (files-arg (apply string-append (map (lambda (f) (string-append " " (posix-shell-quote f))) files)))
           (script
            (string-append
              "export PATH=\"/opt/homebrew/bin:/usr/local/bin:$PATH\"\n"
              "cbmc" files-arg " --bounds-check --pointer-check --unsigned-overflow-check\n")))
      (let-values (((code out) (exec-bash-captured subj-dir script)))
        (def ok? (and (= code 0) (and (string-contains out "VERIFICATION SUCCESSFUL") #t)))
        (validate VerificationRawReceiptType
          (.o step: step-name
              exit-code: (if ok? 0 (if (= code 0) 1 code))
              artifacts: (list (cons 'subject-dir subj-dir)
                               (cons 'tool 'cbmc)
                               (cons 'files files))
              summary: (if ok?
                         "CBMC C source-memory-ub proof (bounds/pointer/unsigned-overflow) VERIFICATION SUCCESSFUL"
                         (string-append "CBMC source-contract failed: "
                                        (last-nonempty-line out "cbmc error"))))))))
   ((eq? tool 'clippy)
    (let* ((offline-flag (if (alist-ref payload 'offline? #f) "--offline " ""))
           (script
            (string-append
              "CARGO_BIN=\"${RESOURCE_CARGO:-$(\"$HOME/.cargo/bin/rustup\" which cargo 2>/dev/null || command -v cargo)}\"\n"
              "export PATH=\"$(dirname \"$CARGO_BIN\"):$HOME/.cargo/bin:$PATH\"\n"
              "\"$CARGO_BIN\" clippy " offline-flag "--all-targets -- -D warnings\n")))
      (let-values (((code out) (exec-bash-captured subj-dir script)))
        (def ok? (= code 0))
        (validate VerificationRawReceiptType
          (.o step: step-name
              exit-code: code
              artifacts: (list (cons 'subject-dir subj-dir) (cons 'tool 'clippy))
              summary: (if ok?
                         "Rust Clippy source-contract (-D warnings) passed"
                         (string-append "Clippy source-contract failed: "
                                        (last-nonempty-line out "clippy error"))))))))
   (else
    (error "Unsupported source-contract tool (expected 'cbmc or 'clippy)" tool))))

(def (verify-lifecycle-json-zero-leak json-path)
  (and (regular-non-symlink-file? json-path)
       (let* ((doc (with-catch (lambda (_) #f)
                     (lambda () (call-with-input-file json-path (cut read-json <> object-as-hash: #t)))))
              (cases (and (hash-table? doc) (hash-get doc "cases"))))
         (and (list? cases)
              (= (length cases) 6)
              (andmap
                (lambda (c)
                  (let* ((events (and (hash-table? c) (hash-get c "events")))
                         (finals (and (list? events)
                                      (filter (lambda (ev)
                                                (and (hash-table? ev)
                                                     (equal? (hash-get ev "event") "final")))
                                              events))))
                    (and (pair? finals)
                         (equal? (hash-get (car finals) "live") 0)
                         (equal? (hash-get (car finals) "available") 1))))
                cases)))))

(def (run-contained-oracle-op repo-root step-name payload)
  (def crate-rel (assert-safe-rel-path! "crate-dir" (alist-ref payload 'crate-dir "")))
  (def crate-dir (assert-contained-repo-path! repo-root "crate-dir" crate-rel 'directory))
  (def itf-subdir (assert-safe-rel-path! "itf-subdir" (alist-ref payload 'itf-subdir "process-tree-reclamation")))
  (def itf-dir (subject-itf-artifact-dir repo-root itf-subdir))
  (def mode (alist-ref payload 'oracle-mode 'cargo-test-itf))
  (def premise (alist-ref payload 'premise 'SpawnPreservesContainer))
  (if (eq? mode 'cargo-run-lifecycle-json)
    (let* ((obs-path (path-expand (string-append ".data/verification-artifacts/" itf-subdir "/rust-lifecycle.json")
                                  repo-root))
           (script
            (string-append
              "test -f " (posix-shell-quote (string-append itf-dir "/trace_0.itf.json")) "\n"
              "mkdir -p \"$(dirname " (posix-shell-quote obs-path) ")\"\n"
              "CARGO_BIN=\"${RESOURCE_CARGO:-$(\"$HOME/.cargo/bin/rustup\" which cargo 2>/dev/null || command -v cargo)}\"\n"
              "export PATH=\"$(dirname \"$CARGO_BIN\"):$HOME/.cargo/bin:$PATH\"\n"
              "\"$CARGO_BIN\" run --offline --quiet -- " (posix-shell-quote obs-path) " 64\n")))
      (let-values (((code out) (exec-bash-captured crate-dir script)))
        (def zero-leak? (and (= code 0)
                             (and (string-contains out "RUST-RESOURCE-LIFECYCLE-OBSERVED") #t)
                             (verify-lifecycle-json-zero-leak obs-path)))
        (validate VerificationRawReceiptType
          (.o step: step-name
              exit-code: (if zero-leak? 0 (if (= code 0) 1 code))
              artifacts: (list (cons 'crate-dir crate-dir)
                               (cons 'consumed-itf-dir itf-dir)
                               (cons 'lifecycle-report obs-path)
                               (cons 'premise premise))
              summary: (if zero-leak?
                         "Rust Tokio+Rayon 6/6 backpressure lifecycle cases (M01-M06) verified live=0, available=1"
                         (string-append "Rust backpressure lifecycle oracle failed: "
                                        (last-nonempty-line out "oracle error")))))))
    (let ((script
           (string-append
             "test -f " (posix-shell-quote (string-append itf-dir "/trace_0.itf.json")) "\n"
             "CARGO_BIN=\"${RESOURCE_CARGO:-$(\"$HOME/.cargo/bin/rustup\" which cargo 2>/dev/null || command -v cargo)}\"\n"
             "export PATH=\"$(dirname \"$CARGO_BIN\"):$HOME/.cargo/bin:$PATH\"\n"
             "export PTREE_ITF_TRACE_DIR=" (posix-shell-quote itf-dir) "\n"
             "\"$CARGO_BIN\" test -- --nocapture --test-threads=1\n")))
      (let-values (((code out) (exec-bash-captured crate-dir script)))
        (def ok? (and (= code 0)
                      (and (string-contains out "cgroup_v2::tests::synthetic_cgroup_v2_prefers_atomic_cgroup_kill_and_cleans_up ... ok") #t)
                      (and (string-contains out "http_1_post_shutdown_allows_gateway_to_drain_grandchild_cleanly ... ok") #t)
                      (and (string-contains out "mbt_4_online_os_process_driver_executes_live_quint_itf_actions_step_by_step ... ok") #t)
                      (and (string-contains out "control_5_darwin_setsid_pgid_escape_caught_by_pipe_eof_fate_sharing ... ok") #t)
                      (and (string-contains out "control_6_negative_control_untrusted_setsid_without_watchdog_falsifies_pgid_only_containment ... ok") #t)
                      (and (string-contains out "control_7_cgroup_v2_containment_kills_rogue_setsid_or_reports_pgid_fallback ... ok") #t)
                      (and (string-contains out "3 passed; 0 failed") #t)
                      (and (string-contains out "4 passed; 0 failed") #t)
                      (and (string-contains out "7 passed; 0 failed") #t)))
        (validate VerificationRawReceiptType
          (.o step: step-name
              exit-code: (if ok? 0 (if (= code 0) 1 code))
              artifacts: (list (cons 'crate-dir crate-dir)
                               (cons 'consumed-itf-dir itf-dir)
                               (cons 'premise premise))
              summary: (if ok?
                         "Rust ProcessTreeGuard 4/4 cgroup v2 unit + 3/3 HTTP /shutdown E2E + 4/4 live Quint ITF & online OS MBT + 7/7 OS SIGKILL/setsid/cgroup v2 controls passed"
                         (string-append "Rust HTTP / ITF MBT / OS SIGKILL oracle failed: "
                                        (last-nonempty-line out "cargo test error")))))))))

(def (dispatch-verification-operation repo-root step-name op payload)
  (cond
   ((eq? op 'run-quint-plan) (run-quint-op repo-root step-name payload))
   ((eq? op 'run-lean-lake-check) (run-lean-op repo-root step-name payload))
   ((eq? op 'run-source-contract) (run-source-contract-op repo-root step-name payload))
   ((eq? op 'run-contained-oracle) (run-contained-oracle-op repo-root step-name payload))
   (else
    (validate VerificationRawReceiptType
      (.o step: step-name
          exit-code: 2
          artifacts: '()
          summary: (string-append "Unsupported verification operation: "
                                  (symbol->string op)))))))
