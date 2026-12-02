;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Offline Attestation Verifier — Report, Fleet, Cache, Bundle & DSSE v1 Verification (10.154).
;;; Enforces 2-level Merkle binding, POSIX lstat containment, witness freshness windows,
;;; and strict AI/Human/Policy Role-SoD (blocking single-key dual-role collusion).
(import
  :std/encoding/base64
  :std/encoding/json
  :std/misc/ports
  :deterministic-engineering/library/verification-flow/attestation
  "crypto.ss")
(export
  verify-report-doc-offline
  verify-report-offline
  verify-fleet-offline
  verify-cache-offline
  pack-fleet-bundle-offline
  inspect-fleet-bundle-verified
  build-intoto-verification-statement
  emit-intoto-verification-statement!
  verify-fleet-bundle-offline
  inspect-dsse-statement-verified
  verify-dsse-statement-offline
  cosign-dsse-statement-offline)

(def *intoto-dsse-payload-type* "application/vnd.in-toto+json")
(def *intoto-statement-type* "https://in-toto.io/Statement/v1")
(def *intoto-predicate-type*
  "https://deterministic-engineering.hardenedlinux.org/attestation/fleet-verification-summary/v1")
(def *intoto-sysml-subject-name* "sysml:10.154-multi-method-funflow-runnable-architecture")

(def (read-json-file-safe path)
  (with-catch (lambda (_) #f)
    (lambda () (call-with-input-file path (cut read-json <> object-as-hash: #t)))))

(def (non-empty-string? x)
  (and (string? x) (> (string-length x) 0)))

(def (str-or-empty x)
  (if (string? x) x ""))

(def (valid-string-map-or-absent? ht key)
  (or (not (hash-key? ht key))
      (let ((m (hash-get ht key)))
        (and (hash-table? m)
             (let ((ok? #t))
               (hash-for-each
                 (lambda (k v)
                   (unless (and (string? k) (string? v))
                     (set! ok? #f)))
                 m)
               ok?)))))

(def (verify-report-doc-offline doc trust-pair)
  (and (hash-table? doc)
       (let* ((trusted (trust-pair-trusted trust-pair))
              (revoked (trust-pair-revoked trust-pair))
              (att (hash-get doc "attestation"))
              (kid (and (hash-table? att) (hash-get att "keyId")))
              (pub (trust-store-alist-key-admitted? trusted revoked kid))
              (adm (hash-get doc "verificationAdmitted"))
              (ev (and (hash-key? doc "evidence") (hash-get doc "evidence"))))
         (and pub
              (equal? (hash-get att "algorithm") "Ed25519")
              (eq? (hash-get doc "replayValid") #t)
              (equal? (hash-get doc "mrFindings") '())
              (equal? (hash-get doc "mrOpenPremises") '())
              (equal? (hash-get doc "erFindings") '())
              (list? adm)
              (pair? adm)
              (andmap (lambda (r) (or (string? r) (and (pair? r) (string? (car r))))) adm)
              (or (not (hash-key? doc "evidence"))
                  (and (list? ev) (andmap hash-table? ev)))
              (valid-string-map-or-absent? doc "toolchainFingerprints")
              (let* ((sig (hash-get att "signature"))
                     (expected-sha (hash-get att "payloadSha256"))
                     (admitted-flat (map (lambda (r) (if (pair? r) (car r) r)) adm))
                     (ev-rows
                       (map (lambda (e)
                              (list (str-or-empty (hash-get e "step"))
                                    (str-or-empty (hash-get e "obligation"))
                                    (str-or-empty (hash-get e "method"))
                                    (str-or-empty (hash-get e "claimKind"))
                                    (str-or-empty (hash-get e "outcome"))
                                    (str-or-empty (hash-get e "detail"))))
                            (if (list? ev) ev '())))
                     (tc-pairs (hash->string-alist (hash-get doc "toolchainFingerprints")))
                     (canonical
                       (canonical-report-signing-payload
                         (str-or-empty (hash-get doc "subject"))
                         (str-or-empty (hash-get doc "requestId"))
                         (str-or-empty (hash-get doc "replayStatus"))
                         #t
                         admitted-flat
                         ev-rows
                         tc-pairs)))
                (and (string? expected-sha)
                     (string? sig)
                     (equal? (sha256-str canonical) expected-sha)
                     (ed25519-verify-raw pub canonical sig)))))))

(def (verify-report-offline report-path trust-pair)
  (and (regular-non-symlink-file? report-path)
       (verify-report-doc-offline (read-json-file-safe report-path) trust-pair)))

(def (fleet-subject-coverage-ok? subjects expected-subject-count required-subjects)
  (let loop ((xs subjects) (seen '()))
    (if (null? xs)
      (and (or (not expected-subject-count)
               (and (exact-integer? expected-subject-count)
                    (>= expected-subject-count 1)
                    (= (length seen) expected-subject-count)))
           (andmap (lambda (req) (and (member req seen) #t)) required-subjects))
      (let* ((s (car xs))
             (skey (and (hash-table? s) (hash-get s "subjectKey"))))
        (and (string? skey)
             (> (string-length skey) 0)
             (not (member skey seen))
             (loop (cdr xs) (cons skey seen)))))))

(def (verify-fleet-offline
       fleet-report-path
       trust-pair
       expected-sysml-sha256: (expected-sysml-sha256 #f)
       expected-subject-count: (expected-subject-count #f)
       required-subjects: (required-subjects '()))
  (and (regular-non-symlink-file? fleet-report-path)
       (let* ((trusted (trust-pair-trusted trust-pair))
              (revoked (trust-pair-revoked trust-pair))
              (doc (read-json-file-safe fleet-report-path))
              (att (and (hash-table? doc) (hash-get doc "attestation")))
              (subjects (and (hash-table? doc) (hash-get doc "subjects")))
              (kid (and (hash-table? att) (hash-get att "keyId")))
              (fleet-pub (trust-store-alist-key-admitted? trusted revoked kid)))
         (and fleet-pub
              (equal? (hash-get doc "schema") "deterministic-engineering.multi-method-fleet-report.v1")
              (or (not (hash-key? doc "allAdmitted"))
                  (eq? (hash-get doc "allAdmitted") #t))
              (or (not expected-sysml-sha256)
                  (equal? (hash-get doc "sysmlSha256") expected-sysml-sha256))
              (list? subjects)
              (pair? subjects)
              (fleet-subject-coverage-ok? subjects expected-subject-count required-subjects)
              (andmap (lambda (s)
                        (and (hash-table? s)
                             (eq? (hash-get s "replayValid") #t)
                             (eq? (hash-get s "admitted") #t)
                             (string? (hash-get s "subjectId"))
                             (> (string-length (hash-get s "subjectId")) 0)))
                      subjects)
              (equal? (hash-get att "algorithm") "Ed25519")
              (let* ((expected-sha (hash-get att "payloadSha256"))
                     (sig (hash-get att "signature"))
                     (fleet-dir (path-directory fleet-report-path))
                     (entries
                       (map (lambda (s)
                              (list (str-or-empty (hash-get s "subjectKey"))
                                    (hash-get s "subjectId")
                                    (str-or-empty (hash-get s "reportPayloadSha256"))
                                    #t
                                    #t))
                            subjects))
                     (canonical
                       (canonical-fleet-signing-payload
                         (str-or-empty (hash-get doc "fleetId"))
                         (str-or-empty (hash-get doc "sysmlSha256"))
                         entries))
                     (seen-rels '()))
                (and (string? expected-sha)
                     (string? sig)
                     (equal? (sha256-str canonical) expected-sha)
                     (ed25519-verify-raw fleet-pub canonical sig)
                     (andmap
                       (lambda (s)
                         (let* ((rel (hash-get s "reportRelativePath"))
                                (child-path (and (string? rel)
                                                 (not (member rel seen-rels))
                                                 (resolve-contained-child-report-path fleet-dir rel)))
                                (expected-child-sha (hash-get s "reportPayloadSha256"))
                                (expected-sub-id (hash-get s "subjectId")))
                           (when (and child-path (string? rel))
                             (set! seen-rels (cons rel seen-rels)))
                           (and child-path
                                (verify-report-offline child-path trust-pair)
                                (let* ((cdoc (read-json-file-safe child-path))
                                       (catt (and (hash-table? cdoc) (hash-get cdoc "attestation"))))
                                  (and (hash-table? catt)
                                       (equal? (hash-get catt "payloadSha256") expected-child-sha)
                                       (equal? (hash-get cdoc "subject") expected-sub-id))))))
                       subjects)))))))

(def (verify-cache-offline
       cache-path
       trust-pair
       max-age-seconds: (max-age-seconds #f)
       now-epoch: (now-epoch #f)
       max-future-skew-seconds: (max-future-skew-seconds 60))
  (def effective-now
    (or now-epoch (inexact->exact (floor (time->seconds (current-time))))))
  (and (regular-non-symlink-file? cache-path)
       (let* ((trusted (trust-pair-trusted trust-pair))
              (revoked (trust-pair-revoked trust-pair))
              (doc (read-json-file-safe cache-path))
              (entries (and (hash-table? doc) (hash-get doc "entries"))))
         (and (hash-table? entries)
              (let ((all-ok? #t)
                    (count 0))
                (hash-for-each
                  (lambda (step-str rec)
                    (set! count (+ count 1))
                    (unless (and (hash-table? rec)
                                 (valid-string-map-or-absent? rec "inputDigests")
                                 (let* ((obl (str-or-empty (hash-get rec "obligation")))
                                        (meth (str-or-empty (hash-get rec "method")))
                                        (ck (str-or-empty (hash-get rec "claimKind")))
                                        (out (str-or-empty (hash-get rec "outcome")))
                                        (det (str-or-empty (hash-get rec "detail")))
                                        (tc (hash-get rec "toolchainFingerprint"))
                                        (issued (hash-get rec "issuedAtEpoch"))
                                        (kid (hash-get rec "keyId"))
                                        (sig (hash-get rec "signature"))
                                        (dig-pairs (hash->string-alist (hash-get rec "inputDigests")))
                                        (pub (trust-store-alist-key-admitted? trusted revoked kid)))
                                   (and pub
                                        (string? tc)
                                        (string? sig)
                                        (witness-epoch-fresh?
                                          issued effective-now max-age-seconds max-future-skew-seconds)
                                        (ed25519-verify-raw
                                          pub
                                          (canonical-witness-signing-payload
                                            step-str obl meth ck out det tc dig-pairs
                                            (if (exact-integer? issued) (number->string issued) ""))
                                          sig))))
                      (set! all-ok? #f)))
                  entries)
                (and all-ok? (> count 0) count))))))

(def (pack-fleet-bundle-offline fleet-report-path out-path)
  (unless (regular-non-symlink-file? fleet-report-path)
    (error "Fleet report file not found or symlink" fleet-report-path))
  (assert-safe-statement-output-path! out-path)
  (def fleet-doc (call-with-input-file fleet-report-path (cut read-json <> object-as-hash: #t)))
  (def subjects (and (hash-table? fleet-doc) (hash-get fleet-doc "subjects")))
  (unless (and (list? subjects) (pair? subjects))
    (error "Invalid or empty fleet report subjects" fleet-report-path))
  (def fleet-dir (path-directory fleet-report-path))
  (def child-reports (make-hash-table))
  (for-each
    (lambda (s)
      (unless (hash-table? s)
        (error "Malformed subject entry in fleet report"))
      (let* ((rel (hash-get s "reportRelativePath"))
             (child-path (resolve-contained-child-report-path fleet-dir rel)))
        (unless (and child-path (string? rel))
          (error "Refusing to pack uncontained/symlink/missing child report" rel))
        (when (hash-key? child-reports rel)
          (error "Duplicate child reportRelativePath in fleet report" rel))
        (let* ((cdoc (call-with-input-file child-path (cut read-json <> object-as-hash: #t)))
               (catt (and (hash-table? cdoc) (hash-get cdoc "attestation"))))
          (unless (and (hash-table? catt)
                       (equal? (hash-get catt "payloadSha256")
                               (hash-get s "reportPayloadSha256")))
            (error "Child report Merkle payloadSha256 mismatch while packing" rel))
          (hash-put! child-reports rel cdoc))))
    subjects)
  (def bundle
    (hash ("schema" "de.attestation.fleet-evidence-bundle.v1")
          ("fleetReport" fleet-doc)
          ("childReports" child-reports)))
  (write-json-file-atomic! out-path bundle)
  (length subjects))

(def (inspect-fleet-bundle-verified
       bundle-path
       trust-pair
       expected-sysml-sha256: (expected-sysml-sha256 #f)
       expected-subject-count: (expected-subject-count #f)
       required-subjects: (required-subjects '()))
  (and (regular-non-symlink-file? bundle-path)
       (let* ((trusted (trust-pair-trusted trust-pair))
              (revoked (trust-pair-revoked trust-pair))
              (bundle (read-json-file-safe bundle-path))
              (fleet-doc (and (hash-table? bundle)
                              (equal? (hash-get bundle "schema")
                                      "de.attestation.fleet-evidence-bundle.v1")
                              (hash-get bundle "fleetReport")))
              (child-reports (and (hash-table? bundle) (hash-get bundle "childReports")))
              (att (and (hash-table? fleet-doc) (hash-get fleet-doc "attestation")))
              (subjects (and (hash-table? fleet-doc) (hash-get fleet-doc "subjects")))
              (kid (and (hash-table? att) (hash-get att "keyId")))
              (fleet-pub (trust-store-alist-key-admitted? trusted revoked kid)))
         (and fleet-pub
              (string? kid)
              (equal? (hash-get fleet-doc "schema") "deterministic-engineering.multi-method-fleet-report.v1")
              (or (not (hash-key? fleet-doc "allAdmitted"))
                  (eq? (hash-get fleet-doc "allAdmitted") #t))
              (or (not expected-sysml-sha256)
                  (equal? (hash-get fleet-doc "sysmlSha256") expected-sysml-sha256))
              (hash-table? child-reports)
              (list? subjects)
              (pair? subjects)
              (fleet-subject-coverage-ok? subjects expected-subject-count required-subjects)
              (andmap (lambda (s)
                        (and (hash-table? s)
                             (eq? (hash-get s "replayValid") #t)
                             (eq? (hash-get s "admitted") #t)
                             (string? (hash-get s "subjectId"))
                             (> (string-length (hash-get s "subjectId")) 0)))
                      subjects)
              (= (hash-length child-reports) (length subjects))
              (equal? (hash-get att "algorithm") "Ed25519")
              (let* ((expected-sha (hash-get att "payloadSha256"))
                     (sig (hash-get att "signature"))
                     (fleet-id (str-or-empty (hash-get fleet-doc "fleetId")))
                     (sysml-sha (str-or-empty (hash-get fleet-doc "sysmlSha256")))
                     (entries
                       (map (lambda (s)
                              (list (str-or-empty (hash-get s "subjectKey"))
                                    (hash-get s "subjectId")
                                    (str-or-empty (hash-get s "reportPayloadSha256"))
                                    #t
                                    #t))
                            subjects))
                     (canonical
                       (canonical-fleet-signing-payload fleet-id sysml-sha entries))
                     (seen-rels '())
                     (summaries '()))
                (and (string? expected-sha)
                     (string? sig)
                     (equal? (sha256-str canonical) expected-sha)
                     (ed25519-verify-raw fleet-pub canonical sig)
                     (andmap
                       (lambda (s)
                         (let* ((rel (and (hash-table? s) (hash-get s "reportRelativePath")))
                                (expected-child-sha (and (hash-table? s) (hash-get s "reportPayloadSha256")))
                                (expected-sub-id (and (hash-table? s) (hash-get s "subjectId")))
                                (cdoc (and (safe-relative-child-path? rel)
                                           (not (member rel seen-rels))
                                           (hash-key? child-reports rel)
                                           (hash-get child-reports rel))))
                           (when (and cdoc (string? rel))
                             (set! seen-rels (cons rel seen-rels)))
                           (and (hash-table? cdoc)
                                (verify-report-doc-offline cdoc trust-pair)
                                (let* ((catt (hash-get cdoc "attestation"))
                                       (ckid (and (hash-table? catt) (hash-get catt "keyId")))
                                       (cev (or (hash-get cdoc "evidence") '())))
                                  (and (hash-table? catt)
                                       (string? ckid)
                                       (equal? (hash-get catt "payloadSha256") expected-child-sha)
                                       (equal? (hash-get cdoc "subject") expected-sub-id)
                                       (begin
                                         (set! summaries
                                           (cons (hash ("subjectKey" (or (hash-get s "subjectKey") ""))
                                                       ("subjectId" expected-sub-id)
                                                       ("keyId" ckid)
                                                       ("evidenceCount" (if (list? cev) (length cev) 0)))
                                                 summaries))
                                         #t))))))
                       subjects)
                     (= (length seen-rels) (hash-length child-reports))
                     (let ((sorted-subs
                            (sort-by summaries
                                     (lambda (a b)
                                       (string<? (hash-get a "subjectKey")
                                                 (hash-get b "subjectKey"))))))
                       (hash ("fleetId" fleet-id)
                             ("sysmlSha256" sysml-sha)
                             ("fleetPayloadSha256" expected-sha)
                             ("rootKeyId" kid)
                             ("subjectCount" (length sorted-subs))
                             ("verifiedSubjects" sorted-subs)))))))))

(def (build-intoto-verification-statement summary)
  (def fleet-id (hash-get summary "fleetId"))
  (def sysml-sha (hash-get summary "sysmlSha256"))
  (def fleet-sha (hash-get summary "fleetPayloadSha256"))
  (hash ("_type" *intoto-statement-type*)
        ("subject"
         (list (hash ("name" *intoto-sysml-subject-name*)
                     ("digest" (hash ("sha256" sysml-sha))))
               (hash ("name" (string-append "fleet:" fleet-id))
                     ("digest" (hash ("sha256" fleet-sha))))))
        ("predicateType" *intoto-predicate-type*)
        ("predicate"
         (hash ("verifier" "de.offline-attestation-verifier.v1")
               ("fleetId" fleet-id)
               ("sysmlSha256" sysml-sha)
               ("fleetPayloadSha256" fleet-sha)
               ("rootKeyId" (hash-get summary "rootKeyId"))
               ("subjectCount" (hash-get summary "subjectCount"))
               ("verifiedSubjects" (hash-get summary "verifiedSubjects"))))))

(def (emit-intoto-verification-statement! out-path summary)
  (unless (hash-table? summary)
    (error "Refusing to emit in-toto statement without verified fleet summary"))
  (def stmt (build-intoto-verification-statement summary))
  (write-json-file-atomic! out-path stmt)
  stmt)

(def (verify-fleet-bundle-offline
       bundle-path
       trust-pair
       expected-sysml-sha256: (expected-sysml-sha256 #f)
       expected-subject-count: (expected-subject-count #f)
       required-subjects: (required-subjects '()))
  (and (inspect-fleet-bundle-verified bundle-path trust-pair
         expected-sysml-sha256: expected-sysml-sha256
         expected-subject-count: expected-subject-count
         required-subjects: required-subjects)
       #t))

(def (intoto-subject-digest-matches? subjects target-name expected-sha)
  (and (list? subjects)
       (string? expected-sha)
       (> (string-length expected-sha) 0)
       (let loop ((xs subjects))
         (if (null? xs)
           #f
           (let* ((s (car xs))
                  (nm (and (hash-table? s) (hash-get s "name")))
                  (dig (and (hash-table? s) (hash-get s "digest")))
                  (sha (and (hash-table? dig) (hash-get dig "sha256"))))
             (if (and (equal? nm target-name) (equal? sha expected-sha))
               #t
               (loop (cdr xs))))))))

(def (inspect-dsse-statement-verified
       dsse-path
       trust-pair
       expected-sysml-sha256: (expected-sysml-sha256 #f)
       expected-subject-count: (expected-subject-count #f)
       required-subjects: (required-subjects '())
       min-signatures: (min-signatures 1)
       required-signers: (required-signers '())
       required-roles: (required-roles '()))
  (and (regular-non-symlink-file? dsse-path)
       (exact-integer? min-signatures)
       (>= min-signatures 1)
       (let* ((trusted (trust-pair-trusted trust-pair))
              (revoked (trust-pair-revoked trust-pair))
              (key-roles (trust-pair-key-roles trust-pair))
              (env (with-catch (lambda (_) #f)
                     (lambda () (call-with-input-file dsse-path (cut read-json <> object-as-hash: #t)))))
              (ptype (and (hash-table? env) (hash-get env "payloadType")))
              (payload-b64 (and (hash-table? env) (hash-get env "payload")))
              (sigs (and (hash-table? env) (hash-get env "signatures"))))
         (and (equal? ptype *intoto-dsse-payload-type*)
              (string? payload-b64)
              (> (string-length payload-b64) 0)
              (list? sigs)
              (pair? sigs)
              (let* ((payload-bytes (with-catch (lambda (_) #f) (lambda () (base64-decode payload-b64))))
                     (canonical-b64? (and (u8vector? payload-bytes)
                                          (equal? (base64-encode payload-bytes) payload-b64)))
                     (payload-str (and canonical-b64?
                                       (with-catch (lambda (_) #f) (lambda () (utf8->string payload-bytes)))))
                     (pae (and (string? payload-str) (dsse-v1-pae ptype payload-str))))
                (and (string? pae)
                     (let ((verified-kids '()))
                       (for-each
                         (lambda (sig-entry)
                           (when (hash-table? sig-entry)
                             (let* ((kid (hash-get sig-entry "keyid"))
                                    (sig-b64 (hash-get sig-entry "sig"))
                                    (pub (trust-store-alist-key-admitted? trusted revoked kid)))
                               (when (and pub
                                          (string? kid)
                                          (string? sig-b64)
                                          (ed25519-verify-raw pub pae sig-b64)
                                          (not (member kid verified-kids)))
                                 (set! verified-kids (cons kid verified-kids))))))
                         sigs)
                       (let ((verified-roles (collect-verified-roles verified-kids key-roles))
                             (role-lookup (lambda (kid) (or (hash-get key-roles kid) '()))))
                         (and (>= (length verified-kids) min-signatures)
                              (andmap (lambda (kid) (not (forbidden-sod-role-collision? (role-lookup kid))))
                                      verified-kids)
                              (andmap (lambda (req) (and (member req verified-kids) #t)) required-signers)
                              (andmap (lambda (req) (and (member req verified-roles) #t)) required-roles)
                              (or (<= (length required-roles) 1)
                                  (can-assign-distinct-keys-to-roles? verified-kids role-lookup required-roles))
                              (let ((stmt (with-catch (lambda (_) #f)
                                            (lambda () (call-with-input-string payload-str
                                                         (cut read-json <> object-as-hash: #t))))))
                                (and (hash-table? stmt)
                                     (equal? (hash-get stmt "_type") *intoto-statement-type*)
                                     (equal? (hash-get stmt "predicateType") *intoto-predicate-type*)
                                     (let* ((subjects (hash-get stmt "subject"))
                                            (pred (hash-get stmt "predicate"))
                                            (fleet-id (and (hash-table? pred) (hash-get pred "fleetId")))
                                            (sysml-sha (and (hash-table? pred) (hash-get pred "sysmlSha256")))
                                            (fleet-sha (and (hash-table? pred) (hash-get pred "fleetPayloadSha256")))
                                            (root-kid (and (hash-table? pred) (hash-get pred "rootKeyId")))
                                            (sub-cnt (and (hash-table? pred) (hash-get pred "subjectCount")))
                                            (ver-subs (and (hash-table? pred) (hash-get pred "verifiedSubjects"))))
                                       (and (hash-table? pred)
                                            (equal? (hash-get pred "verifier") "de.offline-attestation-verifier.v1")
                                            (string? fleet-id) (> (string-length fleet-id) 0)
                                            (string? sysml-sha) (> (string-length sysml-sha) 0)
                                            (string? fleet-sha) (> (string-length fleet-sha) 0)
                                            (string? root-kid) (> (string-length root-kid) 0)
                                            (exact-integer? sub-cnt) (>= sub-cnt 1)
                                            (list? ver-subs) (= (length ver-subs) sub-cnt)
                                            (intoto-subject-digest-matches?
                                              subjects *intoto-sysml-subject-name* sysml-sha)
                                            (intoto-subject-digest-matches?
                                              subjects (string-append "fleet:" fleet-id) fleet-sha)
                                            (or (not expected-sysml-sha256)
                                                (equal? sysml-sha expected-sysml-sha256))
                                            (fleet-subject-coverage-ok?
                                              ver-subs expected-subject-count required-subjects)
                                            (andmap
                                              (lambda (s)
                                                (and (hash-table? s)
                                                     (non-empty-string? (hash-get s "subjectKey"))
                                                     (non-empty-string? (hash-get s "subjectId"))
                                                     (non-empty-string? (hash-get s "keyId"))
                                                     (let ((ec (hash-get s "evidenceCount")))
                                                       (and (exact-integer? ec) (>= ec 0)))))
                                              ver-subs)
                                            (hash ("fleetId" fleet-id)
                                                  ("sysmlSha256" sysml-sha)
                                                  ("fleetPayloadSha256" fleet-sha)
                                                  ("rootKeyId" root-kid)
                                                  ("verifiedKeyIds" (sort-by verified-kids string<?))
                                                  ("verifiedRoles" verified-roles)
                                                  ("subjectCount" sub-cnt)
                                                  ("verifiedSubjects" ver-subs)))))))))))))))

(def (verify-dsse-statement-offline
       dsse-path
       trust-pair
       expected-sysml-sha256: (expected-sysml-sha256 #f)
       expected-subject-count: (expected-subject-count #f)
       required-subjects: (required-subjects '())
       min-signatures: (min-signatures 1)
       required-signers: (required-signers '())
       required-roles: (required-roles '()))
  (and (inspect-dsse-statement-verified dsse-path trust-pair
         expected-sysml-sha256: expected-sysml-sha256
         expected-subject-count: expected-subject-count
         required-subjects: required-subjects
         min-signatures: min-signatures
         required-signers: required-signers
         required-roles: required-roles)
       #t))

(def (cosign-dsse-statement-offline
       in-dsse-path
       priv-path
       pub-path
       trust-pair
       out-path
       expected-sysml-sha256: (expected-sysml-sha256 #f)
       expected-subject-count: (expected-subject-count #f)
       required-subjects: (required-subjects '()))
  (def pre-summary
    (inspect-dsse-statement-verified in-dsse-path trust-pair
      expected-sysml-sha256: expected-sysml-sha256
      expected-subject-count: expected-subject-count
      required-subjects: required-subjects))
  (unless pre-summary
    (error "Refusing to cosign unverified or policy-failing DSSE envelope" in-dsse-path))
  (assert-safe-statement-output-path! out-path)
  (def cwd (current-directory))
  (def resolved-priv (resolve-trusted-pem-path cwd priv-path))
  (def resolved-pub (resolve-trusted-pem-path cwd pub-path))
  (def pub-pem (call-with-input-file resolved-pub read-all-as-string))
  (unless (inline-pem-string? pub-pem)
    (error "Cosigner public key must be a valid PUBLIC KEY PEM" pub-path))
  (def cosigner-kid (substring (sha256-str pub-pem) 0 16))
  (def admitted-pub
    (trust-store-alist-key-admitted? (trust-pair-trusted trust-pair) (trust-pair-revoked trust-pair) cosigner-kid))
  (unless admitted-pub
    (error "Refusing to cosign with untrusted or revoked keyId" cosigner-kid))
  (let ((cosigner-roles (or (hash-get (trust-pair-key-roles trust-pair) cosigner-kid) '())))
    (when (forbidden-sod-role-collision? cosigner-roles)
      (error "Refusing to cosign with Role-SoD colluding keyId" cosigner-kid cosigner-roles)))
  (def env (call-with-input-file in-dsse-path (cut read-json <> object-as-hash: #t)))
  (def ptype (hash-get env "payloadType"))
  (def payload-b64 (hash-get env "payload"))
  (def payload-str (utf8->string (base64-decode payload-b64)))
  (def pae (dsse-v1-pae ptype payload-str))
  (def new-sig (ed25519-sign-raw resolved-priv pae))
  (unless (ed25519-verify-raw pub-pem pae new-sig)
    (error "Cosigner private/public keypair mismatch (self-verification failed)" cosigner-kid))
  (def kept-sigs
    (filter (lambda (entry)
              (and (hash-table? entry)
                   (not (equal? (hash-get entry "keyid") cosigner-kid))))
            (or (hash-get env "signatures") '())))
  (def next-sigs
    (append kept-sigs (list (hash ("keyid" cosigner-kid) ("sig" new-sig)))))
  (def next-env
    (hash ("payloadType" ptype)
          ("payload" payload-b64)
          ("signatures" next-sigs)))
  (write-json-file-atomic! out-path next-env)
  (def post-summary
    (inspect-dsse-statement-verified out-path trust-pair
      expected-sysml-sha256: expected-sysml-sha256
      expected-subject-count: expected-subject-count
      required-subjects: required-subjects))
  (unless post-summary
    (error "Post-cosign DSSE self-verification failed" out-path))
  (hash ("cosignerKeyId" cosigner-kid)
        ("verifiedKeyIds" (hash-get post-summary "verifiedKeyIds"))
        ("signatureCount" (length next-sigs))))
