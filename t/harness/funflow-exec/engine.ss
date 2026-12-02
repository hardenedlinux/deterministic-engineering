;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Fun-Flow Execution Control Plane — Query Algebra, Change-Impact Slicing,
;;; Parallel Frontier Waves, Fun-Flow DAG Compilation & Symlink-Hardened Atomic Cache (BUG-R19).
(import
  :std/crypto/random
  :std/encoding/hex
  :std/encoding/json
  :std/misc/ports
  (only-in :clan/poo/object .get .cc)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           Type.
           Fun
           AdapterResult
           adapter-result-status
           adapter-result-value
           make-external-task
           make-pure-task
           flow-compose)
  "utils.ss")
(export
  git-changed-files
  unit-matches-token?
  filter-units
  exec-bash-captured
  last-nonempty-line
  partition-conflict-free-waves
  FlowLedgerContract
  compile-units->funflow
  write-funflow-json-atomic!
  load-exec-cache
  save-exec-cache!)

(def (exec-bash-captured cwd script (timeout-sec 300))
  (unless (and (exact-integer? timeout-sec) (> timeout-sec 0))
    (error "exec-bash-captured expects a positive exact integer timeout-sec" timeout-sec))
  (def full-script
    (string-append
      "export PATH=\"$HOME/.bun/bin:$HOME/.elan/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"\n"
      "cd " (shell-quote cwd) "\n"
      script))
  (def wrapper
    (string-append
      "tmp_log=\"$(mktemp)\"\n"
      "trap 'rm -f \"$tmp_log\"' EXIT\n"
      "set +e\n"
      "if command -v timeout >/dev/null 2>&1; then\n"
      "  timeout --foreground --signal=TERM --kill-after=5s "
      (number->string timeout-sec) "s bash -euo pipefail -c "
      (shell-quote full-script) " </dev/null >\"$tmp_log\" 2>&1\n"
      "else\n"
      "  bash -euo pipefail -c " (shell-quote full-script) " </dev/null >\"$tmp_log\" 2>&1\n"
      "fi\n"
      "rc=$?\n"
      "cat \"$tmp_log\"\n"
      "exit $rc\n"))
  (def proc
    (open-process
      (list path: "/bin/bash"
            arguments: (list "-c" wrapper)
            stdin-redirection: #t
            stdout-redirection: #t
            stderr-redirection: #t)))
  (close-output-port proc)
  (def output (read-all-as-string proc))
  (def raw-status (process-status proc))
  (close-port proc)
  (def exit-code
    (if (= (bitwise-and raw-status #x7f) 0)
      (arithmetic-shift raw-status -8)
      (+ 128 (bitwise-and raw-status #x7f))))
  (values exit-code output))

(def (git-changed-files repo-root)
  (def (entries-of cmd-str)
    (let-values (((code out) (exec-bash-captured repo-root cmd-str 30)))
      (unless (= code 0)
        (error "git change-impact command failed" cmd-str code out))
      (filter (lambda (s) (> (string-length s) 0))
              (map strip-dot-slash
                   (string-split out #\nul)))))
  (dedup-sorted-strings
    (append (entries-of "git -c core.quotepath=false diff --name-only -z HEAD --")
            (entries-of "git -c core.quotepath=false ls-files --others --exclude-standard -z"))))

(def (unit-matches-token? u tok)
  (or (equal? (symbol->string (.get u kind)) tok)
      (equal? (.get u domain) tok)
      (equal? (.get u mount) tok)
      (equal? (.get u module) tok)
      (equal? (.get u id) tok)
      (and (member tok (.get u tags)) #t)
      (and (member (string-append "step:" tok) (.get u tags)) #t)
      (and (member (string-append "lang:" tok) (.get u tags)) #t)))

(def (filter-units repo-root units opts)
  (def changed-files
    (if (.get opts impact?)
      (let ((explicit (.get opts changed-files)))
        (if (pair? explicit) explicit (git-changed-files repo-root)))
      #f))
  (def changed-tbl (make-hash-table))
  (when changed-files
    (for-each (lambda (p) (hash-put! changed-tbl p #t)) changed-files))

  (def matched
    (filter
      (lambda (u)
        (and (or (.get opts include-external?) (not (member "requires:env" (.get u tags))))
             (or (null? (.get opts mounts)) (and (member (.get u mount) (.get opts mounts)) #t))
             (or (null? (.get opts langs)) (and (member (symbol->string (.get u kind)) (.get opts langs)) #t))
             (or (null? (.get opts domains)) (and (member (.get u domain) (.get opts domains)) #t))
             (or (null? (.get opts modules)) (and (member (.get u module) (.get opts modules)) #t))
             (andmap (lambda (group) (ormap (lambda (t) (unit-matches-token? u t)) group))
                     (.get opts tag-groups))
             (andmap (lambda (t) (unit-matches-token? u t)) (.get opts all-tags))
             (or (null? (.get opts only)) (ormap (lambda (t) (unit-matches-token? u t)) (.get opts only)))
             (not (ormap (lambda (t) (unit-matches-token? u t)) (.get opts skip)))
             (or (not changed-files)
                 (ormap (lambda (inp) (hash-key? changed-tbl inp)) (.get u inputs)))))
      units))
  (def lim (.get opts limit))
  (when (and lim (not (and (exact-integer? lim) (>= lim 0))))
    (error "filter-units expects #f or a non-negative exact integer limit" lim))
  (if (and lim (< lim (length matched)))
    (list-take matched lim)
    matched))

(def (last-nonempty-line text fallback)
  (def lines
    (filter (lambda (ln) (> (string-length (str-trim ln)) 0))
            (string-split text #\newline)))
  (if (pair? lines) (car (reverse lines)) fallback))

(def (partition-conflict-free-waves units max-jobs)
  (unless (and (exact-integer? max-jobs) (> max-jobs 0))
    (error "Invalid max-jobs (expected positive integer >= 1)" max-jobs))
  (let loop ((remaining units) (waves '()))
    (if (null? remaining)
      (reverse waves)
      (let ((used (make-hash-table)))
        (let pick ((rest remaining) (wave '()) (deferred '()))
          (if (null? rest)
            (loop (reverse deferred) (cons (reverse wave) waves))
            (let* ((u (car rest))
                   (ck (.get u conflict-key))
                   (conflict? (and ck (hash-key? used ck))))
              (if (and (not conflict?) (< (length wave) max-jobs))
                (begin
                  (when ck (hash-put! used ck #t))
                  (pick (cdr rest) (cons u wave) deferred))
                (pick (cdr rest) wave (cons u deferred))))))))))

(def FlowLedgerContract
  (.cc Type. sexp: 'FunflowVerificationLedger
    '.element? list?))

(def (compile-units->funflow flow-name units)
  (def steps '())
  (for-each
    (lambda (u)
      (def uid (.get u id))
      (def usym (string->symbol uid))
      (def admit-sym (string->symbol (string-append uid "::admit")))
      (def ext-task
        (make-external-task usym 'exec-verification-unit (list 'unit uid)
                            (Fun AdapterResult <- FlowLedgerContract)))
      (def admit-task
        (make-pure-task admit-sym (Fun FlowLedgerContract <- AdapterResult)
                        (lambda (res)
                          (list (list uid (adapter-result-status res) (adapter-result-value res))))))
      (set! steps (cons admit-task (cons ext-task steps))))
    units)
  (flow-compose flow-name (reverse steps) (Fun FlowLedgerContract <- FlowLedgerContract)))

(def *funflow-cache-schema* "deterministic-engineering.funflow-exec-cache.v1")

;; Symlink-hardened, random-temp-file crash-safe atomic JSON writer (BUG-R19 / BUG-R41 / BUG-R43 / BUG-R61).
(def (write-funflow-json-atomic! target-path payload label)
  (let* ((parent-dir (strip-trailing-slash (path-directory target-path)))
         (tmp-file (string-append target-path "." (hex-encode (random-bytes 8)) ".tmp"))
         (tft (lstat-file-type target-path))
         (pft (lstat-file-type parent-dir)))
    (when (and (not (member parent-dir '("/" "/tmp" "/var")))
               pft
               (not (eq? pft 'directory)))
      (error (string-append "Refusing symlinked or non-directory " label " parent directory") parent-dir))
    (when (and tft (not (eq? tft 'regular)))
      (error (string-append "Refusing symlink or non-regular path for " label) target-path))
    (create-directory* parent-dir)
    (with-catch
      (lambda (e)
        (with-catch (lambda (_) (void)) (lambda () (delete-file tmp-file)))
        (raise e))
      (lambda ()
        (call-with-output-file tmp-file
          (lambda (port)
            (write-json port payload)
            (newline port)))
        (rename-file tmp-file target-path)))))

;; Symlink-hardened, schema-validated cache loader (BUG-R19).
(def (load-exec-cache repo-root cache-dir)
  (def tbl (make-hash-table))
  (when cache-dir
    (let* ((abs-dir (path-expand cache-dir repo-root))
           (cfile (path-expand "funflow-exec-cache.v1.json" abs-dir)))
      (assert-not-symlink-path! abs-dir "--cache directory")
      (assert-not-symlink-path! cfile "--cache file")
      (when (regular-non-symlink-file? cfile)
        (with-catch
          (lambda (_) (void))
          (lambda ()
            (let* ((doc (call-with-input-file cfile (cut read-json <> object-as-hash: #t)))
                   (schema (and (hash-table? doc) (hash-get doc "schema")))
                   (entries (and (equal? schema *funflow-cache-schema*) (hash-get doc "entries"))))
              (when (hash-table? entries)
                (hash-for-each (lambda (k v) (hash-put! tbl k v)) entries))))))))
  tbl)

;; Symlink-hardened, crash-safe atomic rename cache writer (BUG-R19 / BUG-R43).
(def (save-exec-cache! repo-root cache-dir cache-tbl)
  (when cache-dir
    (let* ((abs-dir (path-expand cache-dir repo-root))
           (cfile (path-expand "funflow-exec-cache.v1.json" abs-dir)))
      (assert-not-symlink-path! abs-dir "--cache directory")
      (write-funflow-json-atomic!
        cfile
        (hash ("schema" *funflow-cache-schema*)
              ("entries" cache-tbl))
        "--cache file"))))
