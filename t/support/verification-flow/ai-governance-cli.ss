;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Verification Runner — AI-SE Patch/Diff Admission & Security Posture CLI Engines (10.154).
;;; Enforces fail-closed git revision option-injection checks (`--base`), hostile-path
;;; reporting, and pure AR01-AR05 posture aggregation.
(import
  :std/encoding/json
  :std/misc/process
  (only-in :std/string/misc string-any)
  :clan/poo/object
  :deterministic-engineering/library/verification-flow/rules
  (only-in "../offline-verifier/crypto.ss"
           assert-fresh-non-symlink-dir-path!
           write-json-file-atomic!)
  "engine-ops.ss"
  "pipeline.ss")
(export
  run-check-ai-patch-verdict
  run-check-ai-diff-verdict
  run-verify-ai-diff-pipeline
  run-ai-security-posture-report
  format-ai-security-posture-markdown)

(def (split-colon-parts s expected-n label)
  (unless (string? s)
    (error (string-append "invalid non-string " label " argument") s))
  (def parts (string-split s #\:))
  (unless (and (= (length parts) expected-n)
               (andmap (lambda (p) (> (string-length p) 0)) parts))
    (error (string-append "invalid " label " format (expected "
                          (number->string expected-n) " non-empty colon-separated fields)")
           s))
  parts)

;; Blocks git option injection (e.g. `--base --output=/tmp/pwned` or whitespace/control/NUL).
(def (assert-safe-git-ref! ref)
  (unless (and (string? ref)
               (> (string-length ref) 0)
               (not (char=? (string-ref ref 0) #\-))
               (not (string-any (lambda (c)
                                  (let ((code (char->integer c)))
                                    (or (char-whitespace? c) (< code 32) (= code 127))))
                                ref)))
    (error "Refusing unsafe git --base revision (option injection or control characters blocked)" ref))
  ref)

(def (assert-nonempty-flag-arg! label val)
  (unless (and (string? val) (> (string-length val) 0))
    (error (string-append label " requires a non-empty string argument") val))
  val)

(def (parse-check-ai-patch-args subject-arg raw-args)
  (let loop ((xs raw-args)
             (json? #f)
             (require-no-stepup? #f)
             (files '())
             (touch-deps '())
             (sec-deps '())
             (claim-reuse '())
             (role-bindings '())
             (extra-steps '()))
    (cond
     ((null? xs)
      (.o bind-these: #f
          subject-arg: subject-arg
          json?: json?
          require-no-stepup?: require-no-stepup?
          files: (reverse files)
          touch-deps: (reverse touch-deps)
          sec-deps: (reverse sec-deps)
          claim-reuse: (reverse claim-reuse)
          role-bindings: (reverse role-bindings)
          extra-steps: (reverse extra-steps)))
     ((equal? (car xs) "--json")
      (loop (cdr xs) #t require-no-stepup? files touch-deps sec-deps claim-reuse role-bindings extra-steps))
     ((equal? (car xs) "--require-no-stepup")
      (loop (cdr xs) json? #t files touch-deps sec-deps claim-reuse role-bindings extra-steps))
     ((and (equal? (car xs) "--file") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup?
            (cons (assert-nonempty-flag-arg! "--file" (cadr xs)) files)
            touch-deps sec-deps claim-reuse role-bindings extra-steps))
     ((and (equal? (car xs) "--touch-dep") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup?
            files (cons (split-colon-parts (cadr xs) 2 "--touch-dep") touch-deps)
            sec-deps claim-reuse role-bindings extra-steps))
     ((and (equal? (car xs) "--sec-dep") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup?
            files touch-deps (cons (split-colon-parts (cadr xs) 2 "--sec-dep") sec-deps)
            claim-reuse role-bindings extra-steps))
     ((and (equal? (car xs) "--claim-reuse") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup?
            files touch-deps sec-deps
            (cons (assert-nonempty-flag-arg! "--claim-reuse" (cadr xs)) claim-reuse)
            role-bindings extra-steps))
     ((and (equal? (car xs) "--role-binding") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup?
            files touch-deps sec-deps claim-reuse
            (cons (split-colon-parts (cadr xs) 2 "--role-binding") role-bindings) extra-steps))
     ((and (equal? (car xs) "--extra-step") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup?
            files touch-deps sec-deps claim-reuse role-bindings
            (cons (split-colon-parts (cadr xs) 4 "--extra-step") extra-steps)))
     (else
      (error "unknown or incomplete --check-ai-patch argument" (car xs))))))

(def (resolve-subject-spec-by-key-or-id projected key-or-id)
  (let loop ((specs (.get projected subject-specs)))
    (cond
     ((null? specs)
      (error "unknown subject key or identity in SysML v2 specification" key-or-id))
     ((or (equal? (.get (car specs) subject-key) key-or-id)
          (equal? (.get (car specs) identity) key-or-id))
      (car specs))
     (else (loop (cdr specs))))))

(def (run-check-ai-patch-verdict repo-root subject-arg raw-args)
  (validate-sysml-strict-cached repo-root)
  (let* ((opts (parse-check-ai-patch-args subject-arg raw-args))
         (projected (project-sysml-model repo-root))
         (spec (resolve-subject-spec-by-key-or-id projected (.get opts subject-arg)))
         (skey (.get spec subject-key))
         (sid (.get spec identity))
         (touched-rows (map (lambda (p) (list sid (car p) (cadr p))) (.get opts touch-deps)))
         (sec-rows (.get opts sec-deps))
         (role-rows (map (lambda (p) (list sid (car p) (cadr p))) (.get opts role-bindings)))
         (extra-step-rows
           (map (lambda (p) (list (car p) sid (cadr p) (caddr p) (cadddr p)))
                (.get opts extra-steps)))
         (verdict
           (evaluate-ai-patch-admission
             projected
             sid
             (.get opts files)
             touched-dep-rows: touched-rows
             step-security-dep-rows: sec-rows
             claimed-reuse-steps: (.get opts claim-reuse)
             extra-role-bindings: role-rows
             extra-flow-steps: extra-step-rows))
         (admitted? (.get verdict admitted?))
         (stepup? (.get verdict requires-human-stepup?))
         (ok? (and admitted? (or (not (.get opts require-no-stepup?)) (not stepup?))))
         (findings (.get verdict ar-findings))
         (affected (.get verdict affected-steps))
         (reusable (.get verdict reusable-steps))
         (doc (make-hash-table)))
    (hash-put! doc "schema" "de.ai-se.patch-admission-verdict.v1")
    (hash-put! doc "ok" ok?)
    (hash-put! doc "subjectKey" skey)
    (hash-put! doc "subjectId" sid)
    (hash-put! doc "admitted" admitted?)
    (hash-put! doc "requiresHumanStepUp" stepup?)
    (hash-put! doc "arFindings"
               (map (lambda (r)
                      (let ((f (make-hash-table)))
                        (hash-put! f "rule" (car r))
                        (hash-put! f "subject" (cadr r))
                        (hash-put! f "target" (caddr r))
                        f))
                    findings))
    (hash-put! doc "affectedSteps" affected)
    (hash-put! doc "reusableSteps" reusable)
    (.o bind-these: #f
        opts: opts
        ok?: ok?
        admitted?: admitted?
        requires-human-stepup?: stepup?
        subject-key: skey
        subject-id: sid
        ar-findings: findings
        affected-steps: affected
        reusable-steps: reusable
        json-doc: doc)))

(def (parse-check-ai-diff-args raw-args)
  (let loop ((xs raw-args)
             (json? #f)
             (require-no-stepup? #f)
             (base-ref "HEAD")
             (files '())
             (role-bindings '())
             (extra-steps '()))
    (cond
     ((null? xs)
      (.o bind-these: #f
          json?: json?
          require-no-stepup?: require-no-stepup?
          base-ref: base-ref
          files: (reverse files)
          role-bindings: (reverse role-bindings)
          extra-steps: (reverse extra-steps)))
     ((equal? (car xs) "--json")
      (loop (cdr xs) #t require-no-stepup? base-ref files role-bindings extra-steps))
     ((equal? (car xs) "--require-no-stepup")
      (loop (cdr xs) json? #t base-ref files role-bindings extra-steps))
     ((and (equal? (car xs) "--base") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup? (assert-safe-git-ref! (cadr xs)) files role-bindings extra-steps))
     ((and (equal? (car xs) "--file") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup? base-ref
            (cons (assert-nonempty-flag-arg! "--file" (cadr xs)) files) role-bindings extra-steps))
     ((and (equal? (car xs) "--role-binding") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup? base-ref files
            (cons (split-colon-parts (cadr xs) 3 "--role-binding") role-bindings) extra-steps))
     ((and (equal? (car xs) "--extra-step") (pair? (cdr xs)))
      (loop (cddr xs) json? require-no-stepup? base-ref files role-bindings
            (cons (split-colon-parts (cadr xs) 5 "--extra-step") extra-steps)))
     (else
      (error "unknown or incomplete --check-ai-diff argument" (car xs))))))

(def (run-check-ai-diff-verdict repo-root raw-args)
  (validate-sysml-strict-cached repo-root)
  (let* ((opts (parse-check-ai-diff-args raw-args))
         (projected (project-sysml-model repo-root))
         (changed-files
           (if (pair? (.get opts files))
             (.get opts files)
             (let ((safe-ref (assert-safe-git-ref! (.get opts base-ref))))
               (filter (lambda (ln) (> (string-length ln) 0))
                       (string-split
                         (run-process (list "git" "-c" "core.quotepath=false" "diff" "--name-only" "-z" safe-ref "--")
                                      directory: repo-root)
                         #\nul)))))
         (extra-steps-rows
           (map (lambda (p) (list (cadr p) (car p) (caddr p) (cadddr p) (list-ref p 4)))
                (.get opts extra-steps)))
         (verdict
           (evaluate-ai-changeset-admission
             projected
             changed-files
             extra-role-bindings: (.get opts role-bindings)
             extra-flow-steps: extra-steps-rows))
         (admitted? (.get verdict admitted?))
         (hostile-paths (.get verdict hostile-paths))
         (stepup? (.get verdict requires-human-stepup?))
         (gov-core? (.get verdict touched-governance-core?))
         (ok? (and admitted? (or (not (.get opts require-no-stepup?)) (not stepup?))))
         (sub-verdicts (.get verdict subject-verdicts))
         (doc (make-hash-table)))
    (hash-put! doc "schema" "de.ai-se.changeset-admission-verdict.v1")
    (hash-put! doc "ok" ok?)
    (hash-put! doc "admitted" admitted?)
    (hash-put! doc "hostilePaths" hostile-paths)
    (hash-put! doc "touchedGovernanceCore" gov-core?)
    (hash-put! doc "requiresHumanStepUp" stepup?)
    (hash-put! doc "changedFiles" changed-files)
    (hash-put! doc "affectedSubjectCount" (length sub-verdicts))
    (hash-put! doc "totalAffectedSteps" (.get verdict total-affected-steps))
    (hash-put! doc "totalReusableSteps" (.get verdict total-reusable-steps))
    (hash-put! doc "subjects"
               (map (lambda (sv)
                      (let ((s (make-hash-table)))
                        (hash-put! s "subjectKey" (.get sv subject-key))
                        (hash-put! s "subjectId" (.get sv subject-id))
                        (hash-put! s "admitted" (.get sv admitted?))
                        (hash-put! s "requiresHumanStepUp" (.get sv requires-human-stepup?))
                        (hash-put! s "affectedSteps" (.get sv affected-steps))
                        (hash-put! s "reusableSteps" (.get sv reusable-steps))
                        (hash-put! s "arFindings"
                                   (map (lambda (r)
                                          (let ((f (make-hash-table)))
                                            (hash-put! f "rule" (car r))
                                            (hash-put! f "subject" (cadr r))
                                            (hash-put! f "target" (caddr r))
                                            f))
                                        (.get sv ar-findings)))
                        s))
                    sub-verdicts))
    (.o bind-these: #f
        opts: opts
        ok?: ok?
        admitted?: admitted?
        hostile-paths: hostile-paths
        touched-governance-core?: gov-core?
        requires-human-stepup?: stepup?
        subject-verdicts: sub-verdicts
        json-doc: doc)))

(def (run-verify-ai-diff-pipeline repo-root output-dir cache-dir raw-args)
  (def diff-res (run-check-ai-diff-verdict repo-root raw-args))
  (def gate-ok? (.get diff-res ok?))
  (def admitted? (.get diff-res admitted?))
  (def hostile-paths (.get diff-res hostile-paths))
  (def gov-core? (.get diff-res touched-governance-core?))
  (def stepup? (.get diff-res requires-human-stepup?))
  (def sub-verdicts (.get diff-res subject-verdicts))
  (def affected-keys
    (map (lambda (sv) (string->symbol (.get sv subject-key))) sub-verdicts))
  (def resolved-out (path-expand output-dir repo-root))
  (def doc (make-hash-table))
  (hash-put! doc "schema" "de.ai-se.diff-verify-receipt.v1")
  (hash-put! doc "gateAdmitted" admitted?)
  (hash-put! doc "hostilePaths" hostile-paths)
  (hash-put! doc "touchedGovernanceCore" gov-core?)
  (hash-put! doc "requiresHumanStepUp" stepup?)
  (hash-put! doc "affectedSubjectKeys" (map symbol->string affected-keys))
  (hash-put! doc "diffVerdict" (.get diff-res json-doc))
  (cond
   ((not gate-ok?)
    (hash-put! doc "ok" #f)
    (hash-put! doc "executed" 0)
    (hash-put! doc "reused" 0)
    (hash-put! doc "nextAction"
               (cond
                ((pair? hostile-paths) "blocked-by-hostile-path")
                (admitted? "human-approver-stepup-required")
                (else "blocked-by-ar01-ar05-governance")))
    (.o bind-these: #f
        ok?: #f
        opts: (.get diff-res opts)
        receipt-path: #f
        json-doc: doc))
   ((null? affected-keys)
    (assert-fresh-non-symlink-dir-path! resolved-out "fresh output directory required for --verify-ai-diff")
    (create-directory* resolved-out)
    (hash-put! doc "ok" #t)
    (hash-put! doc "executed" 0)
    (hash-put! doc "reused" 0)
    (hash-put! doc "nextAction"
               (if stepup? "human-approver-cosign-required" "no-formal-subjects-impacted"))
    (let ((rpath (path-expand "ai-diff-receipt.v1.json" resolved-out)))
      (write-json-file-atomic! rpath doc)
      (.o bind-these: #f
          ok?: #t
          opts: (.get diff-res opts)
          receipt-path: rpath
          json-doc: doc)))
   (else
    (let* ((fleet-res
             (run-multi-method-fleet repo-root output-dir
               cache-dir: (and cache-dir (> (string-length cache-dir) 0) cache-dir)
               subject-keys: affected-keys
               fleet-id: "ai-diff-verify"
               emit-bundles?: #t))
           (all-ok? (.get fleet-res all-admitted?)))
      (hash-put! doc "ok" all-ok?)
      (hash-put! doc "executed" (.get fleet-res total-executed))
      (hash-put! doc "reused" (.get fleet-res total-reused))
      (hash-put! doc "sysmlSha256" (.get fleet-res sysml-sha256))
      (hash-put! doc "fleetBundlePath" (or (.get fleet-res fleet-bundle-path) ""))
      (hash-put! doc "trustBundlePath" (or (.get fleet-res trust-bundle-path) ""))
      (hash-put! doc "dsseStatementPath" (or (.get fleet-res dsse-statement-path) ""))
      (hash-put! doc "nextAction"
                 (if (not all-ok?)
                   "formal-verification-failed"
                   (if stepup?
                     "human-approver-cosign-required"
                     "ready-for-policy-gate")))
      (let ((rpath (path-expand "ai-diff-receipt.v1.json" resolved-out)))
        (write-json-file-atomic! rpath doc)
        (.o bind-these: #f
            ok?: all-ok?
            opts: (.get diff-res opts)
            receipt-path: rpath
            fleet-result: fleet-res
            json-doc: doc))))))

(def (run-ai-security-posture-report repo-root)
  (def projected (project-sysml-model repo-root))
  (def posture (project-ai-security-posture projected))
  (def domains-ht (make-hash-table))
  (for-each (lambda (kv) (hash-put! domains-ht (car kv) (cdr kv)))
            (.get posture domains))
  (def doc
    (hash ("schema" "de.ai-se.security-posture-matrix.v1")
          ("ok" (.get posture all-admitted?))
          ("allAdmitted" (.get posture all-admitted?))
          ("totalSubjects" (.get posture total-subjects))
          ("engineeringSubjects" (.get posture engineering-subjects))
          ("aiSecuritySubjects" (.get posture ai-security-subjects))
          ("totalEngines" (.get posture total-engines))
          ("totalCountermodels" (.get posture total-countermodels))
          ("totalLeanTheorems" (.get posture total-lean-theorems))
          ("arFindingsCount" (.get posture ar-findings-count))
          ("admittedCount" (.get posture admitted-count))
          ("domains" domains-ht)
          ("stepUpRequiredSubjects" (.get posture stepup-required-subjects))
          ("subjects"
           (map (lambda (s)
                  (hash ("subjectKey" (.get s subject-key))
                        ("subjectId" (.get s subject-id))
                        ("domain" (.get s domain))
                        ("engineCount" (.get s engine-count))
                        ("countermodelCount" (.get s countermodel-count))
                        ("leanTheoremCount" (.get s lean-theorem-count))
                        ("aiControls" (.get s ai-controls))
                        ("requiresHumanStepUp" (.get s requires-human-stepup?))
                        ("admitted" (.get s admitted?))))
                (.get posture subjects)))))
  (.o bind-these: #f
      ok?: (.get posture all-admitted?)
      posture: posture
      json-doc: doc))

(def (format-ai-security-posture-markdown posture)
  (call-with-output-string
    (lambda (p)
      (display "# AI Security & Multi-Method Verification Posture Matrix (10.154)\n\n" p)
      (display "- **Status**: " p)
      (display (if (.get posture all-admitted?) "ADMITTED (0 AR01-AR05 findings)" "BLOCKED") p)
      (display "\n- **Total Zero-Glue Subjects**: " p)
      (display (.get posture total-subjects) p)
      (display " (" p)
      (display (.get posture engineering-subjects) p)
      (display " Engineering + " p)
      (display (.get posture ai-security-subjects) p)
      (display " AI-Security)\n- **Verification Engines**: " p)
      (display (.get posture total-engines) p)
      (display "\n- **Quint Guard-Pruning Countermodels**: " p)
      (display (.get posture total-countermodels) p)
      (display "\n- **Wired LeanPoo Theorems**: " p)
      (display (.get posture total-lean-theorems) p)
      (display "\n- **Human Step-Up Required Surfaces**: " p)
      (display (length (.get posture stepup-required-subjects)) p)
      (display "\n\n## Domain Coverage\n\n| Domain | Subjects |\n|---|---:|\n" p)
      (for-each
        (lambda (kv)
          (display "| `" p)
          (display (car kv) p)
          (display "` | " p)
          (display (cdr kv) p)
          (display " |\n" p))
        (.get posture domains))
      (display "\n## Human Step-Up Escalation Surfaces (`ai-mutates-host-or-governance`)\n\n" p)
      (for-each
        (lambda (skey)
          (display "- `" p)
          (display skey p)
          (display "`\n" p))
        (.get posture stepup-required-subjects)))))
