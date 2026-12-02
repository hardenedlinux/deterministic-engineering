;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Ultra-Lightweight Standalone Air-Gapped Offline Attestation Verifier CLI Facade (10.154).
;;; Delegates implementation cleanly to cohesive submodules under `t/support/offline-verifier/`:
;;;   - `offline-verifier/crypto.ss`: SHA-256, POSIX lstat containment, CSPRNG tempfile Ed25519, Trust Store
;;;   - `offline-verifier/policy.ss`: Audit policy manifest, DSSE v1 signed policies, anti-rollback, monotonic merge
;;;   - `offline-verifier/verify.ss`: Report, 2-level Merkle Fleet, Cache, Fleet-Bundle, in-toto & DSSE v1 verification
(import
  :std/encoding/json
  :deterministic-engineering/library/verification-flow/attestation
  "offline-verifier/crypto.ss"
  "offline-verifier/policy.ss"
  "offline-verifier/verify.ss")
(export
  sha256-file
  sha256-str
  inline-pem-string?
  regular-non-symlink-file?
  ed25519-sign-raw
  ed25519-verify-raw
  load-trust-store-json-lite
  load-audit-policy-json
  load-signed-audit-policy-json
  assert-policy-freshness-and-version!
  sign-audit-policy-offline
  merge-audit-policy-strict
  export-trust-bundle-offline
  pack-fleet-bundle-offline
  resolve-contained-child-report-path
  verify-report-doc-offline
  verify-report-offline
  verify-fleet-offline
  inspect-fleet-bundle-verified
  build-intoto-verification-statement
  emit-intoto-verification-statement!
  inspect-dsse-statement-verified
  verify-dsse-statement-offline
  cosign-dsse-statement-offline
  verify-fleet-bundle-offline
  verify-cache-offline
  main)

(def (emit-json-result! ok? mode target-path store-path detail-or-reason (extra-pairs '()))
  (def doc
    (hash ("schema" "de.attestation.offline-verify-result.v1")
          ("ok" (and ok? #t))
          ("mode" mode)
          ("target" target-path)
          ("trustStore" store-path)))
  (hash-put! doc (if ok? "detail" "reason") detail-or-reason)
  (for-each (lambda (p) (hash-put! doc (car p) (cdr p))) extra-pairs)
  (write-json (current-output-port) doc)
  (newline))

(def (parse-role-binding raw)
  (let* ((len (if (string? raw) (string-length raw) 0))
         (idx (and (string? raw) (string-index raw #\=))))
    (unless (and idx (> idx 0) (< (+ idx 1) len))
      (error "--role requires <keyId>=<role> format" raw))
    (cons (substring raw 0 idx) (substring raw (+ idx 1) len))))

(def (parse-export-bundle-args rest)
  (let loop ((xs rest) (revoked '()) (roles '()) (pubs '()))
    (cond
     ((null? xs) (values (reverse pubs) (reverse revoked) (reverse roles)))
     ((equal? (car xs) "--revoke")
      (unless (pair? (cdr xs))
        (error "--revoke requires a keyId argument"))
      (loop (cddr xs) (cons (cadr xs) revoked) roles pubs))
     ((equal? (car xs) "--role")
      (unless (pair? (cdr xs))
        (error "--role requires a <keyId>=<role> argument"))
      (loop (cddr xs) revoked (cons (parse-role-binding (cadr xs)) roles) pubs))
     (else
      (loop (cdr xs) revoked roles (cons (car xs) pubs))))))

(def (ascii-digits-only? str)
  (and (string? str)
       (> (string-length str) 0)
       (let ((len (string-length str)))
         (let loop ((i 0))
           (or (= i len)
               (let ((c (string-ref str i)))
                 (and (char>=? c #\0) (char<=? c #\9) (loop (+ i 1)))))))))

(def (parse-nonneg-int-flag flag-name raw)
  (let ((n (and (ascii-digits-only? raw) (string->number raw))))
    (unless (and (exact-integer? n) (>= n 0))
      (error (string-append flag-name " requires a non-negative integer") raw))
    n))

(def (extract-global-cli-flags args)
  (let loop ((xs args) (json? #f) (max-age #f) (now-ep #f) (max-skew 60)
             (exp-sysml #f) (exp-cnt #f) (req-subs '()) (emit-stmt #f) (min-sigs #f)
             (req-signers '()) (req-roles '()) (policy-path #f) (signed-policy-path #f)
             (req-policy-roles '()) (min-pol-ver #f) (pos '()))
    (cond
     ((null? xs)
      (values json? max-age now-ep max-skew exp-sysml exp-cnt (reverse req-subs) emit-stmt min-sigs
              (reverse req-signers) (reverse req-roles) policy-path signed-policy-path
              (reverse req-policy-roles) min-pol-ver (reverse pos)))
     ((equal? (car xs) "--json")
      (loop (cdr xs) #t max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--max-age-seconds")
      (unless (pair? (cdr xs)) (error "--max-age-seconds requires an integer argument"))
      (loop (cddr xs) json? (parse-nonneg-int-flag "--max-age-seconds" (cadr xs)) now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--now-epoch")
      (unless (pair? (cdr xs)) (error "--now-epoch requires an integer argument"))
      (loop (cddr xs) json? max-age (parse-nonneg-int-flag "--now-epoch" (cadr xs)) max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--max-future-skew-seconds")
      (unless (pair? (cdr xs)) (error "--max-future-skew-seconds requires an integer argument"))
      (loop (cddr xs) json? max-age now-ep (parse-nonneg-int-flag "--max-future-skew-seconds" (cadr xs)) exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--expected-sysml-sha256")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--expected-sysml-sha256 requires a non-empty digest argument"))
      (loop (cddr xs) json? max-age now-ep max-skew (cadr xs) exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--expected-subject-count")
      (unless (pair? (cdr xs)) (error "--expected-subject-count requires an integer argument"))
      (let ((n (parse-nonneg-int-flag "--expected-subject-count" (cadr xs))))
        (unless (>= n 1) (error "--expected-subject-count must be >= 1" n))
        (loop (cddr xs) json? max-age now-ep max-skew exp-sysml n req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos)))
     ((equal? (car xs) "--require-subject")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--require-subject requires a non-empty subjectKey argument"))
      (let ((next-req (if (member (cadr xs) req-subs) req-subs (cons (cadr xs) req-subs))))
        (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt next-req emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos)))
     ((equal? (car xs) "--emit-statement")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--emit-statement requires a non-empty output file path"))
      (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs (cadr xs) min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--min-signatures")
      (unless (pair? (cdr xs)) (error "--min-signatures requires an integer argument"))
      (let ((n (parse-nonneg-int-flag "--min-signatures" (cadr xs))))
        (unless (>= n 1) (error "--min-signatures must be >= 1" n))
        (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt n req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos)))
     ((equal? (car xs) "--require-signer")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--require-signer requires a non-empty keyId argument"))
      (let ((next-signers (if (member (cadr xs) req-signers) req-signers (cons (cadr xs) req-signers))))
        (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs next-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos)))
     ((equal? (car xs) "--require-role")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--require-role requires a non-empty role name"))
      (let ((next-roles (if (member (cadr xs) req-roles) req-roles (cons (cadr xs) req-roles))))
        (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers next-roles policy-path signed-policy-path req-policy-roles min-pol-ver pos)))
     ((equal? (car xs) "--policy")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--policy requires a non-empty policy manifest path"))
      (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles (cadr xs) signed-policy-path req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--signed-policy")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--signed-policy requires a non-empty signed policy envelope path"))
      (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path (cadr xs) req-policy-roles min-pol-ver pos))
     ((equal? (car xs) "--require-policy-role")
      (unless (and (pair? (cdr xs)) (string? (cadr xs)) (> (string-length (cadr xs)) 0))
        (error "--require-policy-role requires a non-empty role name"))
      (let ((next-proles (if (member (cadr xs) req-policy-roles) req-policy-roles (cons (cadr xs) req-policy-roles))))
        (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path next-proles min-pol-ver pos)))
     ((equal? (car xs) "--min-policy-version")
      (unless (pair? (cdr xs)) (error "--min-policy-version requires an integer argument"))
      (let ((n (parse-nonneg-int-flag "--min-policy-version" (cadr xs))))
        (unless (>= n 1) (error "--min-policy-version must be >= 1" n))
        (loop (cddr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles n pos)))
     (else
      (loop (cdr xs) json? max-age now-ep max-skew exp-sysml exp-cnt req-subs emit-stmt min-sigs req-signers req-roles policy-path signed-policy-path req-policy-roles min-pol-ver (cons (car xs) pos))))))

(def (fail-cli! json-mode? mode target store msg)
  (if json-mode?
    (begin
      (emit-json-result! #f mode target store msg)
      (exit 1))
    (error msg target)))

(def (main . args)
  (let-values (((json-mode? max-age-sec now-ep max-skew-sec raw-expected-sysml-sha
                 raw-expected-sub-cnt raw-req-subs emit-stmt-path raw-min-sigs raw-req-signers
                 raw-req-roles policy-path signed-policy-path req-policy-roles min-pol-ver clean-args)
                (extract-global-cli-flags args)))
  (when (and policy-path signed-policy-path)
    (fail-cli! json-mode? "policy-load" signed-policy-path policy-path
      "Cannot combine --policy and --signed-policy"))
  (def loaded-policy
    (if policy-path
      (with-catch
        (lambda (e)
          (fail-cli! json-mode? "policy-load" policy-path policy-path
            (string-append "audit policy load failed: " (error-message e))))
        (lambda ()
          (let ((p (load-audit-policy-json policy-path)))
            (assert-policy-freshness-and-version! p min-pol-ver now-ep)
            p)))
      #f))
  (let-values (((expected-sysml-sha expected-sub-cnt req-subs min-sigs req-signers req-roles)
                (with-catch
                  (lambda (e)
                    (fail-cli! json-mode? "policy-merge" (or policy-path "") (or policy-path "")
                      (string-append "audit policy merge failed: " (error-message e))))
                  (lambda ()
                    (merge-audit-policy-strict
                      loaded-policy raw-expected-sysml-sha raw-expected-sub-cnt
                      raw-req-subs raw-min-sigs raw-req-signers raw-req-roles)))))
  (when (null? clean-args)
    (error "usage: [--json] --verify-report|--verify-fleet|--verify-fleet-bundle|--verify-dsse-statement|--verify-cache <artifact.json> <trust-store.json>" args))
  (def mode (car clean-args))
  (cond
   ((equal? mode "--export-trust-bundle")
    (unless (>= (length clean-args) 3)
      (error "usage: [--json] --export-trust-bundle <out.json> [--revoke <keyId>]... <pub1.pem>..." args))
    (let ((out-path (cadr clean-args)))
      (with-catch
        (lambda (e)
          (fail-cli! json-mode? "export-trust-bundle" out-path out-path
            (string-append "export-trust-bundle failed: " (error-message e))))
        (lambda ()
          (let-values (((pub-paths revoked-ids role-bindings) (parse-export-bundle-args (cddr clean-args))))
            (let* ((res (export-trust-bundle-offline out-path pub-paths revoked-ids role-bindings))
                   (active (car res))
                   (revoked (cdr res)))
              (if json-mode?
                (emit-json-result! #t "export-trust-bundle" out-path out-path
                  "exported-inline-pem-trust-bundle"
                  (list (cons "inlinePem" #t)
                        (cons "activeKeyIds" active)
                        (cons "revokedKeyIds" revoked)))
                (displayln "MULTI-METHOD-EXPORT-TRUST-BUNDLE-OK " out-path
                           " active=" (length active)
                           " revoked=" (length revoked)))))))))
   ((equal? mode "--pack-fleet-bundle")
    (unless (= (length clean-args) 3)
      (error "usage: [--json] --pack-fleet-bundle <fleet-report.json> <out-bundle.json>" args))
    (let ((fleet-path (list-ref clean-args 1))
          (out-path (list-ref clean-args 2)))
      (with-catch
        (lambda (e)
          (fail-cli! json-mode? "pack-fleet-bundle" fleet-path out-path
            (string-append "pack-fleet-bundle failed: " (error-message e))))
        (lambda ()
          (let ((n (pack-fleet-bundle-offline fleet-path out-path)))
            (if json-mode?
              (emit-json-result! #t "pack-fleet-bundle" fleet-path out-path
                "packed-fleet-evidence-bundle"
                (list (cons "subjects" n)))
              (displayln "MULTI-METHOD-PACK-FLEET-BUNDLE-OK " out-path " subjects=" n)))))))
   ((equal? mode "--cosign-dsse-statement")
    (unless (= (length clean-args) 6)
      (error "usage: [--json] --cosign-dsse-statement <in.dsse.json> <priv.pem> <pub.pem> <trust-store.json> <out.dsse.json>" args))
    (let ((in-dsse (list-ref clean-args 1))
          (priv-pem (list-ref clean-args 2))
          (pub-pem (list-ref clean-args 3))
          (store-path (list-ref clean-args 4))
          (out-dsse (list-ref clean-args 5)))
      (with-catch
        (lambda (e)
          (fail-cli! json-mode? "cosign-dsse-statement" in-dsse store-path
            (string-append "cosign-dsse-statement failed: " (error-message e))))
        (lambda ()
          (let* ((tp (load-trust-store-json-lite store-path))
                 (res (cosign-dsse-statement-offline in-dsse priv-pem pub-pem tp out-dsse
                        expected-sysml-sha256: expected-sysml-sha
                        expected-subject-count: expected-sub-cnt
                        required-subjects: req-subs)))
            (if json-mode?
              (emit-json-result! #t "cosign-dsse-statement" out-dsse store-path
                "cosigned-dsse-v1-intoto-statement"
                (list (cons "cosignerKeyId" (hash-get res "cosignerKeyId"))
                      (cons "verifiedKeyIds" (hash-get res "verifiedKeyIds"))
                      (cons "signatureCount" (hash-get res "signatureCount"))))
              (displayln "MULTI-METHOD-COSIGN-DSSE-STATEMENT-OK " out-dsse
                         " cosigner=" (hash-get res "cosignerKeyId")
                         " verified=" (length (hash-get res "verifiedKeyIds")))))))))
   ((equal? mode "--sign-policy")
    (unless (= (length clean-args) 6)
      (error "usage: [--json] --sign-policy <in-policy.json> <priv.pem> <pub.pem> <trust-store.json> <out-policy.dsse.json>" args))
    (let ((in-pol (list-ref clean-args 1))
          (priv-pem (list-ref clean-args 2))
          (pub-pem (list-ref clean-args 3))
          (store-path (list-ref clean-args 4))
          (out-dsse (list-ref clean-args 5)))
      (with-catch
        (lambda (e)
          (fail-cli! json-mode? "sign-policy" in-pol store-path
            (string-append "sign-policy failed: " (error-message e))))
        (lambda ()
          (let* ((tp (load-trust-store-json-lite store-path))
                 (res (sign-audit-policy-offline in-pol priv-pem pub-pem tp out-dsse)))
            (if json-mode?
              (emit-json-result! #t "sign-policy" out-dsse store-path
                "signed-dsse-v1-audit-policy"
                (list (cons "signerKeyId" (hash-get res "signerKeyId"))
                      (cons "verifiedKeyIds" (hash-get res "verifiedKeyIds"))
                      (cons "verifiedRoles" (hash-get res "verifiedRoles"))))
              (displayln "MULTI-METHOD-SIGN-POLICY-OK " out-dsse
                         " signer=" (hash-get res "signerKeyId"))))))))
   ((equal? mode "--check-governance-core-diff")
    (let loop ((xs (cdr clean-args)) (files '()) (fail-on-stepup? #f))
      (cond
       ((null? xs)
        (let* ((ordered (reverse files))
               (hostile (filter (lambda (p) (not (canonicalize-repo-relative-path p))) ordered))
               (touched (filter (lambda (p) (governance-core-path-match? p)) ordered))
               (touched? (pair? touched))
               (has-hostile? (pair? hostile))
               (req-stepup? (or touched? has-hostile?))
               (blocked? (or has-hostile? (and fail-on-stepup? req-stepup?)))
               (next-action (cond
                             (has-hostile? "reject-hostile-path")
                             (touched? "require-human-stepup-cosign")
                             (else "ready-for-policy-gate"))))
          (if json-mode?
            (begin
              (emit-json-result! (not blocked?) "check-governance-core-diff"
                (if (pair? ordered) (car ordered) "") ""
                (if has-hostile?
                  "hostile-repo-escaping-or-invalid-path-detected"
                  (if touched?
                    "governance-core-modified-human-stepup-required"
                    "no-governance-core-files-modified"))
                (list (cons "checkedFiles" ordered)
                      (cons "touchedGovernanceCore" touched?)
                      (cons "touchedGovernanceCoreFiles" touched)
                      (cons "hostilePaths" hostile)
                      (cons "requiresHumanStepUp" req-stepup?)
                      (cons "failOnStepupRequired" fail-on-stepup?)
                      (cons "nextAction" next-action)))
              (when blocked? (exit 1)))
            (begin
              (displayln "MULTI-METHOD-GOVERNANCE-CORE-DIFF"
                         " touched=" touched?
                         " hostile=" (length hostile)
                         " nextAction=" next-action)
              (when blocked? (exit 1))))))
       ((equal? (car xs) "--fail-on-stepup-required")
        (loop (cdr xs) files #t))
       ((equal? (car xs) "--file")
        (unless (pair? (cdr xs))
          (error "--file requires a file path argument"))
        (loop (cddr xs) (cons (cadr xs) files) fail-on-stepup?))
       ((and (string? (car xs))
             (> (string-length (car xs)) 0)
             (char=? (string-ref (car xs) 0) #\-))
        (fail-cli! json-mode? "check-governance-core-diff" (car xs) ""
          (string-append "Unknown --check-governance-core-diff option (fail-closed typo guard): "
                         (car xs))))
       (else
        (loop (cdr xs) (cons (car xs) files) fail-on-stepup?)))))
   ((equal? mode "--verify-trust-store")
    (unless (= (length clean-args) 2)
      (error "usage: [--json] --verify-trust-store <trust-store.json>" args))
    (let* ((store-path (cadr clean-args))
           (trust-pair
             (with-catch
               (lambda (e)
                 (fail-cli! json-mode? "verify-trust-store" store-path store-path
                   (string-append "trust-store load failed: " (error-message e))))
               (lambda () (load-trust-store-json-lite store-path))))
           (trusted (trust-pair-trusted trust-pair))
           (revoked (sort-by (trust-pair-revoked trust-pair) string<?))
           (key-roles (trust-pair-key-roles trust-pair))
           (active (sort-by (filter (lambda (kid) (not (member kid revoked))) (map car trusted)) string<?)))
      (if (pair? active)
        (if json-mode?
          (emit-json-result! #t "verify-trust-store" store-path store-path
            "trust-store-valid-with-active-keys"
            (append
              (list (cons "activeKeyIds" active) (cons "revokedKeyIds" revoked))
              (if (> (hash-length key-roles) 0) (list (cons "keyRoles" key-roles)) '())))
          (displayln "MULTI-METHOD-VERIFY-TRUST-STORE-OK " store-path
                     " active=" (length active) " revoked=" (length revoked)))
        (if json-mode?
          (begin
            (emit-json-result! #f "verify-trust-store" store-path store-path
              "trust-store has zero active unrevoked keys"
              (list (cons "activeKeyIds" '()) (cons "revokedKeyIds" revoked)))
            (exit 1))
          (error "trust-store has zero active unrevoked keys" store-path)))))
   (else
    (unless (= (length clean-args) 3)
      (error "usage: [--json] --verify-report|--verify-fleet|--verify-cache <artifact.json> <trust-store.json>" args))
    (let* ((target-path (list-ref clean-args 1))
           (store-path (list-ref clean-args 2))
           (trust-pair
             (with-catch
               (lambda (e)
                 (fail-cli! json-mode? mode target-path store-path
                   (string-append "trust-store load failed: " (error-message e))))
               (lambda () (load-trust-store-json-lite store-path)))))
      (def signed-policy-meta #f)
      (when signed-policy-path
        (let ((sp-res
                (with-catch
                  (lambda (e)
                    (fail-cli! json-mode? "signed-policy-load" signed-policy-path store-path
                      (string-append "signed audit policy failed: " (error-message e))))
                  (lambda ()
                    (let ((res (load-signed-audit-policy-json signed-policy-path trust-pair
                                 required-policy-roles: req-policy-roles)))
                      (assert-policy-freshness-and-version! (hash-get res "policy") min-pol-ver now-ep)
                      res)))))
          (set! signed-policy-meta sp-res)
          (let-values (((m-sha m-cnt m-subs m-min m-signers m-roles)
                        (with-catch
                          (lambda (e)
                            (fail-cli! json-mode? "policy-merge" signed-policy-path store-path
                              (string-append "signed audit policy merge failed: " (error-message e))))
                          (lambda ()
                            (merge-audit-policy-strict
                              (hash-get sp-res "policy") raw-expected-sysml-sha raw-expected-sub-cnt
                              raw-req-subs raw-min-sigs raw-req-signers raw-req-roles)))))
            (set! expected-sysml-sha m-sha)
            (set! expected-sub-cnt m-cnt)
            (set! req-subs m-subs)
            (set! min-sigs m-min)
            (set! req-signers m-signers)
            (set! req-roles m-roles))))
      (cond
       ((equal? mode "--verify-report")
        (if (verify-report-offline target-path trust-pair)
          (if json-mode?
            (emit-json-result! #t "verify-report" target-path store-path "authentic-admitted-report")
            (displayln "MULTI-METHOD-VERIFY-REPORT-OK " target-path))
          (fail-cli! json-mode? "verify-report" target-path store-path "offline report verification failed")))
       ((equal? mode "--verify-fleet")
        (if (verify-fleet-offline target-path trust-pair
              expected-sysml-sha256: expected-sysml-sha
              expected-subject-count: expected-sub-cnt
              required-subjects: req-subs)
          (if json-mode?
            (emit-json-result! #t "verify-fleet" target-path store-path "authentic-2-level-merkle-fleet"
              (append
                (if expected-sysml-sha (list (cons "expectedSysmlSha256" expected-sysml-sha)) '())
                (if expected-sub-cnt (list (cons "expectedSubjectCount" expected-sub-cnt)) '())
                (if (pair? req-subs) (list (cons "requiredSubjects" (sort-by req-subs string<?))) '())))
            (displayln "MULTI-METHOD-VERIFY-FLEET-OK " target-path))
          (fail-cli! json-mode? "verify-fleet" target-path store-path "offline fleet verification failed")))
       ((equal? mode "--verify-fleet-bundle")
        (let ((summary (inspect-fleet-bundle-verified target-path trust-pair
                         expected-sysml-sha256: expected-sysml-sha
                         expected-subject-count: expected-sub-cnt
                         required-subjects: req-subs)))
          (if summary
            (let ((stmt-err #f))
              (when emit-stmt-path
                (with-catch
                  (lambda (e) (set! stmt-err (error-message e)))
                  (lambda () (emit-intoto-verification-statement! emit-stmt-path summary))))
              (if stmt-err
                (fail-cli! json-mode? "verify-fleet-bundle" target-path store-path
                  (string-append "statement export failed: " stmt-err))
                (if json-mode?
                  (emit-json-result! #t "verify-fleet-bundle" target-path store-path
                    "authentic-self-contained-fleet-bundle"
                    (append
                      (if expected-sysml-sha (list (cons "expectedSysmlSha256" expected-sysml-sha)) '())
                      (if expected-sub-cnt (list (cons "expectedSubjectCount" expected-sub-cnt)) '())
                      (if (pair? req-subs) (list (cons "requiredSubjects" (sort-by req-subs string<?))) '())
                      (if emit-stmt-path (list (cons "statementPath" emit-stmt-path)) '())
                      (list (cons "fleetId" (hash-get summary "fleetId"))
                            (cons "sysmlSha256" (hash-get summary "sysmlSha256"))
                            (cons "fleetPayloadSha256" (hash-get summary "fleetPayloadSha256"))
                            (cons "rootKeyId" (hash-get summary "rootKeyId"))
                            (cons "subjectCount" (hash-get summary "subjectCount"))
                            (cons "verifiedSubjects" (hash-get summary "verifiedSubjects")))))
                  (displayln "MULTI-METHOD-VERIFY-FLEET-BUNDLE-OK " target-path
                             (if emit-stmt-path (string-append " statement=" emit-stmt-path) "")))))
            (fail-cli! json-mode? "verify-fleet-bundle" target-path store-path
              "offline fleet bundle verification failed"))))
       ((equal? mode "--verify-dsse-statement")
        (let ((summary (inspect-dsse-statement-verified target-path trust-pair
                         expected-sysml-sha256: expected-sysml-sha
                         expected-subject-count: expected-sub-cnt
                         required-subjects: req-subs
                         min-signatures: min-sigs
                         required-signers: req-signers
                         required-roles: req-roles)))
          (if summary
            (if json-mode?
              (let ((vroles (hash-get summary "verifiedRoles")))
                (emit-json-result! #t "verify-dsse-statement" target-path store-path
                  "authentic-dsse-v1-intoto-statement"
                  (append
                    (if expected-sysml-sha (list (cons "expectedSysmlSha256" expected-sysml-sha)) '())
                    (if expected-sub-cnt (list (cons "expectedSubjectCount" expected-sub-cnt)) '())
                    (if (pair? req-subs) (list (cons "requiredSubjects" (sort-by req-subs string<?))) '())
                    (if (> min-sigs 1) (list (cons "minSignatures" min-sigs)) '())
                    (if (pair? req-signers) (list (cons "requiredSigners" (sort-by req-signers string<?))) '())
                    (if (pair? req-roles) (list (cons "requiredRoles" (sort-by req-roles string<?))) '())
                    (if policy-path (list (cons "policyPath" policy-path)) '())
                    (if signed-policy-path
                      (let* ((sp-pol (hash-get signed-policy-meta "policy"))
                             (sp-ver (and (hash-table? sp-pol) (hash-get sp-pol "policyVersion")))
                             (sp-na (and (hash-table? sp-pol) (hash-get sp-pol "notAfterEpoch"))))
                        (append
                          (list (cons "signedPolicyPath" signed-policy-path)
                                (cons "policySignerKeyIds" (hash-get signed-policy-meta "verifiedKeyIds")))
                          (if (pair? (hash-get signed-policy-meta "verifiedRoles"))
                            (list (cons "policySignerRoles" (hash-get signed-policy-meta "verifiedRoles")))
                            '())
                          (if sp-ver (list (cons "policyVersion" sp-ver)) '())
                          (if sp-na (list (cons "policyNotAfterEpoch" sp-na)) '())))
                      (append
                        (if (and (hash-table? loaded-policy) (hash-get loaded-policy "policyVersion"))
                          (list (cons "policyVersion" (hash-get loaded-policy "policyVersion")))
                          '())
                        (if (and (hash-table? loaded-policy) (hash-get loaded-policy "notAfterEpoch"))
                          (list (cons "policyNotAfterEpoch" (hash-get loaded-policy "notAfterEpoch")))
                          '())))
                    (if (or (pair? vroles) (pair? req-roles)) (list (cons "verifiedRoles" vroles)) '())
                    (list (cons "fleetId" (hash-get summary "fleetId"))
                          (cons "sysmlSha256" (hash-get summary "sysmlSha256"))
                          (cons "fleetPayloadSha256" (hash-get summary "fleetPayloadSha256"))
                          (cons "rootKeyId" (hash-get summary "rootKeyId"))
                          (cons "verifiedKeyIds" (hash-get summary "verifiedKeyIds"))
                          (cons "subjectCount" (hash-get summary "subjectCount"))
                          (cons "verifiedSubjects" (hash-get summary "verifiedSubjects"))))))
              (displayln "MULTI-METHOD-VERIFY-DSSE-STATEMENT-OK " target-path))
            (fail-cli! json-mode? "verify-dsse-statement" target-path store-path
              "offline DSSE v1 in-toto statement verification failed"))))
       ((equal? mode "--verify-cache")
        (let* ((eff-now (or now-ep (inexact->exact (floor (time->seconds (current-time))))))
               (n (verify-cache-offline target-path trust-pair
                    max-age-seconds: max-age-sec
                    now-epoch: eff-now
                    max-future-skew-seconds: max-skew-sec)))
          (if n
            (if json-mode?
              (emit-json-result! #t "verify-cache" target-path store-path "all-cache-witnesses-verified"
                (if max-age-sec
                  (list (cons "entries" n)
                        (cons "maxAgeSeconds" max-age-sec)
                        (cons "nowEpoch" eff-now))
                  (list (cons "entries" n))))
              (displayln "MULTI-METHOD-VERIFY-CACHE-OK " target-path " entries=" n))
            (fail-cli! json-mode? "verify-cache" target-path store-path
              "offline cache verification failed"))))
       (else
        (error "usage: [--json] --verify-report|--verify-fleet|--verify-fleet-bundle|--verify-dsse-statement|--verify-cache <artifact.json> <trust-store.json>"
               mode)))))))))
