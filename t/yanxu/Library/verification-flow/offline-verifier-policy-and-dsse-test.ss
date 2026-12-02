;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Adversarial Cryptographic & Policy Security Qualification Suite (Part 2: Controls 26-76, 100% Pure Scheme).
;;; Exercises Fleet Evidence Bundles, Anti-Replay Freshness, SysML Pinning, Subject Coverage,
;;; Fail-Closed in-toto v1 Statements, DSSE v1 Multi-Sig / Threshold / Cosign / Role-SoD / Key Rotation,
;;; Declarative & Signed DSSE v1 Audit Policies, Anti-Rollback Version & Expiry Windows,
;;; AI Dual-Hatting Role-SoD Collusion, Injective Distinct-Key Matching, Non-Ed25519 DSSE Rejection,
;;; and Programmatic <1,000-Line Scheme Modularity Verification — ZERO Bun/TS and ZERO `openssl` CLI forks!
(import :std/test
        :tao3k/yuanxu/testing
        :std/encoding/base64
        :std/encoding/json
        :std/misc/ports
        :std/misc/process
        :deterministic-engineering/library/verification-flow/attestation
        "../../../support/repo-paths.ss"
        "../../../support/offline-attestation-verifier.ss"
        "../../../support/offline-verifier/test-helpers.ss")
(export verification-flow-offline-verifier-policy-and-dsse-test)

(def repo-root (resolve-repo-root))

(def (count-file-lines path)
  (let ((txt (call-with-input-file path read-all-as-string)))
    (length (string-split txt #\newline))))

(def (collect-scheme-files-recursive dir)
  (let loop ((entries (directory-files dir)) (acc '()))
    (if (null? entries)
      acc
      (let* ((name (car entries))
             (full (path-expand name dir))
             (ftype (file-info-type (file-info full #f))))
        (cond
         ((eq? ftype 'directory)
          (loop (cdr entries) (append (collect-scheme-files-recursive full) acc)))
         ((and (eq? ftype 'regular)
               (> (string-length name) 3)
               (equal? (substring name (- (string-length name) 3) (string-length name)) ".ss"))
          (loop (cdr entries) (cons full acc)))
         (else
          (loop (cdr entries) acc)))))))

(def verification-flow-offline-verifier-policy-and-dsse-test
  (test-suite "Adversarial Fleet-Bundle, DSSE v1, Role-SoD, Signed Policy & Modularity Controls (Part 2: Controls 26-76, pure Scheme)"
    (yuanxu-test-case "Controls 26-60: Fleet bundle, freshness, pinning, in-toto v1, DSSE multi-sig/cosign/Role-SoD & signed anti-rollback policy (pure Scheme)"
      (def work (path-expand ".data/test-runs/m5-offline-adversarial-p2" repo-root))
      (when (file-exists? work) (run-process (list "rm" "-rf" work)))
      (create-directory* work)
      (def keys-dir (path-expand "keys" work))
      (def subfleet-dir (path-expand "subfleet" work))
      (create-directory* subfleet-dir)
      (def k1 (gen-ed25519-pair-native keys-dir "k1"))
      (def k2 (gen-ed25519-pair-native keys-dir "k2"))
      (def k3 (gen-ed25519-pair-native keys-dir "k3"))
      (def kid1 (car k1))
      (def kid2 (car k2))
      (def kid3 (car k3))

      ;; Pre-delete fixtures: reports, fleets, caches, trust bundles, DSSE envelopes & signed policies.
      (def rep-ok (path-expand "rep-ok.json" work))
      (def rep-ok-sha (build-signed-report-fixture rep-ok k1))
      (def rep-k2-ok (path-expand "rep-k2-ok.json" work))
      (build-signed-report-fixture rep-k2-ok k2 request-id: "req-k2-ok")

      (def pack-child-ok (path-expand "child/report.json" subfleet-dir))
      (def pack-child-sha (build-signed-report-fixture pack-child-ok k1 request-id: "req-pack-child"))
      (def fleet-ok (path-expand "fleet-ok.json" subfleet-dir))
      (write-signed-fleet-fixture fleet-ok
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "child/report.json")
                    ("reportPayloadSha256" pack-child-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (def fleet-traversal (path-expand "fleet-trav.json" subfleet-dir))
      (write-signed-fleet-fixture fleet-traversal
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "../rep-ok.json")
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (def evil-link (path-expand "evil-link.json" subfleet-dir))
      (create-symbolic-link rep-ok evil-link)
      (def fleet-sym-file (path-expand "fleet-sym.json" subfleet-dir))
      (write-signed-fleet-fixture fleet-sym-file
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "evil-link.json")
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)

      ;; Duplicate-subjectKey padding Fleet bundle (Attack 35).
      (def dup-fleet-path (path-expand "fleet-dup-raw.json" subfleet-dir))
      (write-signed-fleet-fixture dup-fleet-path
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "child/report.json")
                    ("reportPayloadSha256" pack-child-sha)
                    ("replayValid" #t) ("admitted" #t))
              (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "child/report-dup.json")
                    ("reportPayloadSha256" pack-child-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (def pack-child-doc (call-with-input-file pack-child-ok (cut read-json <> object-as-hash: #t)))
      (def bundle-dup-subject-key (path-expand "fleet-bundle-dup-key.json" work))
      (let ((dup-children (make-hash-table)))
        (hash-put! dup-children "child/report.json" pack-child-doc)
        (hash-put! dup-children "child/report-dup.json" pack-child-doc)
        (write-json-file bundle-dup-subject-key
          (hash ("schema" "de.attestation.fleet-evidence-bundle.v1")
                ("fleetReport" (call-with-input-file dup-fleet-path (cut read-json <> object-as-hash: #t)))
                ("childReports" dup-children))))

      ;; Caches for freshness attacks (Attacks 29-30).
      (def entries-ok (make-hash-table))
      (hash-put! entries-ok "s1" (mk-signed-cache-entry-fixture "s1" k1 1700000100))
      (hash-put! entries-ok "s2" (mk-signed-cache-entry-fixture "s2" k2 1700000200))
      (def cache-ok (path-expand "cache-ok.json" work))
      (write-json-file cache-ok
        (hash ("schema" "deterministic-engineering.verification-cache.v2") ("entries" entries-ok)))
      (def cache-future (path-expand "cache-future.json" work))
      (write-json-file cache-future
        (hash ("schema" "deterministic-engineering.verification-cache.v2")
              ("entries" (hash ("stepFuture" (mk-signed-cache-entry-fixture "stepFuture" k1 1700005000))))))
      (def p-no-epoch
        (canonical-witness-signing-payload
          "stepNoEpoch" "oblN" "de-quint" "bounded-interleaving" "pass" "ok" "q=0.33" '(("f1" . "aaa")) ""))
      (def cache-no-epoch (path-expand "cache-no-epoch.json" work))
      (write-json-file cache-no-epoch
        (hash ("schema" "deterministic-engineering.verification-cache.v2")
              ("entries"
               (hash ("stepNoEpoch"
                      (hash ("obligation" "oblN") ("method" "de-quint")
                            ("claimKind" "bounded-interleaving") ("outcome" "pass")
                            ("detail" "ok") ("toolchainFingerprint" "q=0.33")
                            ("inputDigests" (hash ("f1" "aaa")))
                            ("keyId" kid1)
                            ("signature" (ed25519-sign-raw (cadr k1) p-no-epoch))))))))

      ;; Trust bundles (inline all-active, k1-revoked, role-bound, role-rotated).
      (def ts-inline-path (path-expand "trust-inline.json" work))
      (def exported-bundle-path (path-expand "trust-k1-revoked.json" work))
      (def role-bundle-path (path-expand "trust-roles.v1.json" work))
      (def role-rot-bundle-path (path-expand "trust-roles-rotated.v1.json" work))
      (export-trust-bundle-offline ts-inline-path (list (caddr k1) (caddr k2)) '())
      (export-trust-bundle-offline exported-bundle-path (list (caddr k1) (caddr k2)) (list kid1))
      (check-equal?
        (throws? (lambda ()
                   (export-trust-bundle-offline
                     (path-expand "bad-role-bundle.json" work)
                     (list (caddr k1)) '() (list (cons "deadbeef00000000" "ci-builder")))))
        #t)
      (export-trust-bundle-offline
        role-bundle-path (list (caddr k1) (caddr k2)) '()
        (list (cons kid1 "ci-builder") (cons kid2 "security-auditor")))
      (export-trust-bundle-offline
        role-rot-bundle-path (list (caddr k1) (caddr k2) (caddr k3)) (list kid1)
        (list (cons kid1 "ci-builder") (cons kid3 "ci-builder") (cons kid2 "security-auditor")))

      ;; DSSE v1 envelopes & offline co-signing + signed audit policies (pre-key-deletion).
      (def dsse-k1 (path-expand "adv-k1.intoto.dsse.json" work))
      (def dsse-dup-k1 (path-expand "adv-dup-k1.intoto.dsse.json" work))
      (def dsse-rot (path-expand "adv-rot.intoto.dsse.json" work))
      (def dsse-bad-type (path-expand "adv-bad-type.intoto.dsse.json" work))
      (def dsse-bad-sub (path-expand "adv-bad-sub.intoto.dsse.json" work))
      (def dsse-cosigned (path-expand "adv-cosigned-2of2.intoto.dsse.json" work))
      (def dsse-cosigned-k2k3 (path-expand "adv-cosigned-k2k3.intoto.dsse.json" work))
      (def sp-k2 (path-expand "release-policy-k2.dsse.json" work))
      (def sp-k3 (path-expand "release-policy-k3.dsse.json" work))
      (def sp-v2 (path-expand "pol-v2.dsse.json" work))
      (def sp-v3 (path-expand "pol-v3.dsse.json" work))

      (let* ((fok-doc (call-with-input-file fleet-ok (cut read-json <> object-as-hash: #t)))
             (fok-sha (hash-get (hash-get fok-doc "attestation") "payloadSha256"))
             (base-stmt
               (build-intoto-verification-statement
                 (hash ("fleetId" "fleet-adv")
                       ("sysmlSha256" "sysml-sha")
                       ("fleetPayloadSha256" fok-sha)
                       ("rootKeyId" kid2)
                       ("subjectCount" 1)
                       ("verifiedSubjects"
                        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                                    ("keyId" kid1) ("evidenceCount" 1)))))))
             (stmt-json (call-with-output-string (lambda (p) (write-json p base-stmt))))
             (ptype "application/vnd.in-toto+json")
             (pae (dsse-v1-pae ptype stmt-json))
             (sig-k1 (ed25519-sign-raw (cadr k1) pae))
             (sig-k2 (ed25519-sign-raw (cadr k2) pae))
             (payload-b64 (base64-encode (string->utf8 stmt-json))))
        (write-json-file dsse-k1
          (hash ("payloadType" ptype) ("payload" payload-b64)
                ("signatures" (list (hash ("keyid" kid1) ("sig" sig-k1))))))
        (write-json-file dsse-dup-k1
          (hash ("payloadType" ptype) ("payload" payload-b64)
                ("signatures" (list (hash ("keyid" kid1) ("sig" sig-k1))
                                    (hash ("keyid" kid1) ("sig" sig-k1))))))
        (write-json-file dsse-rot
          (hash ("payloadType" ptype) ("payload" payload-b64)
                ("signatures" (list (hash ("keyid" kid1) ("sig" sig-k1))
                                    (hash ("keyid" kid2) ("sig" sig-k2))))))
        (let* ((wrong-type "application/json")
               (wrong-sig (ed25519-sign-raw (cadr k2) (dsse-v1-pae wrong-type stmt-json))))
          (write-json-file dsse-bad-type
            (hash ("payloadType" wrong-type) ("payload" payload-b64)
                  ("signatures" (list (hash ("keyid" kid2) ("sig" wrong-sig)))))))
        (let* ((bad-sdoc (call-with-input-string stmt-json (cut read-json <> object-as-hash: #t)))
               (bad-sub-json
                 (call-with-output-string
                   (lambda (p)
                     (hash-put! bad-sdoc "subject"
                       (list (hash ("name" "sysml:10.154-multi-method-funflow-runnable-architecture")
                                   ("digest" (hash ("sha256" "forged-sysml-sha"))))
                             (cadr (hash-get bad-sdoc "subject"))))
                     (write-json p bad-sdoc))))
               (bad-sub-sig (ed25519-sign-raw (cadr k2) (dsse-v1-pae ptype bad-sub-json))))
          (write-json-file dsse-bad-sub
            (hash ("payloadType" ptype)
                  ("payload" (base64-encode (string->utf8 bad-sub-json)))
                  ("signatures" (list (hash ("keyid" kid2) ("sig" bad-sub-sig)))))))
        ;; Attack 44: Offline DSSE co-signing negative & positive controls.
        (let ((tp-pre-inline (load-trust-store-json-lite ts-inline-path))
              (tp-pre-exported (load-trust-store-json-lite exported-bundle-path))
              (bad-cosign-out (path-expand "bad-cosign.intoto.dsse.json" work)))
          (check-equal?
            (throws? (lambda () (cosign-dsse-statement-offline dsse-bad-sub (cadr k2) (caddr k2) tp-pre-inline bad-cosign-out)))
            #t)
          (check-equal? (file-exists? bad-cosign-out) #f)
          (check-equal?
            (throws? (lambda () (cosign-dsse-statement-offline dsse-rot (cadr k1) (caddr k1) tp-pre-exported bad-cosign-out)))
            #t)
          (check-equal?
            (throws? (lambda () (cosign-dsse-statement-offline dsse-k1 (cadr k1) (caddr k2) tp-pre-inline bad-cosign-out)))
            #t)
          (let ((cres (cosign-dsse-statement-offline dsse-k1 (cadr k2) (caddr k2) tp-pre-inline dsse-cosigned
                        expected-sysml-sha256: "sysml-sha"
                        expected-subject-count: 1
                        required-subjects: '("demo"))))
            (check-equal? (hash-get cres "cosignerKeyId") kid2)
            (check-equal? (length (hash-get cres "verifiedKeyIds")) 2)))
        (let ((tp-pre-rot (load-trust-store-json-lite role-rot-bundle-path)))
          (cosign-dsse-statement-offline dsse-cosigned (cadr k3) (caddr k3) tp-pre-rot dsse-cosigned-k2k3)
          (let ((pre-pol (path-expand "pre-release-policy.v1.json" work))
                (p-v2 (path-expand "pol-v2.json" work))
                (p-v3 (path-expand "pol-v3.json" work)))
            (write-json-file pre-pol
              (hash ("schema" "de.attestation.policy.v1")
                    ("expectedSysmlSha256" "sysml-sha")
                    ("expectedSubjectCount" 1)
                    ("requiredSubjects" '("demo"))
                    ("minSignatures" 2)
                    ("requiredRoles" '("ci-builder" "security-auditor"))))
            (check-equal?
              (throws? (lambda ()
                         (sign-audit-policy-offline pre-pol (cadr k1) (caddr k1) tp-pre-rot
                                                    (path-expand "revoked-pol.dsse.json" work))))
              #t)
            (sign-audit-policy-offline pre-pol (cadr k2) (caddr k2) tp-pre-rot sp-k2)
            (sign-audit-policy-offline pre-pol (cadr k3) (caddr k3) tp-pre-rot sp-k3)
            (write-json-file p-v2
              (hash ("schema" "de.attestation.policy.v1")
                    ("policyVersion" 2) ("notAfterEpoch" 1800000000)
                    ("expectedSysmlSha256" "sysml-sha") ("minSignatures" 2)
                    ("requiredRoles" '("ci-builder" "security-auditor"))))
            (write-json-file p-v3
              (hash ("schema" "de.attestation.policy.v1")
                    ("policyVersion" 3) ("notAfterEpoch" 1800000000)
                    ("expectedSysmlSha256" "sysml-sha") ("expectedSubjectCount" 1)
                    ("requiredSubjects" '("demo")) ("minSignatures" 2)
                    ("requiredRoles" '("ci-builder" "security-auditor"))))
            (sign-audit-policy-offline p-v2 (cadr k2) (caddr k2) tp-pre-rot sp-v2)
            (sign-audit-policy-offline p-v3 (cadr k2) (caddr k2) tp-pre-rot sp-v3))))

      ;; Attacks 26-28: Pack Fleet bundle, then DELETE BOTH `keys/` AND `subfleet/` (true air-gapped 2-file audit!).
      (def bad-pack-trav (path-expand "bad-pack-trav.json" work))
      (check-equal? (throws? (lambda () (pack-fleet-bundle-offline fleet-traversal bad-pack-trav))) #t)
      (check-equal? (file-exists? bad-pack-trav) #f)
      (def bad-pack-sym (path-expand "bad-pack-sym.json" work))
      (check-equal? (throws? (lambda () (pack-fleet-bundle-offline fleet-sym-file bad-pack-sym))) #t)
      (check-equal? (file-exists? bad-pack-sym) #f)
      (def fleet-bundle-path (path-expand "fleet-bundle.json" work))
      (check-equal? (pack-fleet-bundle-offline fleet-ok fleet-bundle-path) 1)

      (run-process (list "rm" "-rf" keys-dir subfleet-dir))
      (check-equal? (file-exists? fleet-ok) #f)

      (def tp-inline (load-trust-store-json-lite ts-inline-path))
      (def tp-exported (load-trust-store-json-lite exported-bundle-path))
      (check-equal? (verify-fleet-bundle-offline fleet-bundle-path tp-inline) #t)
      (check-equal? (verify-fleet-bundle-offline fleet-bundle-path tp-exported) #f)

      ;; Smuggled, missing & tampered child reports in bundle -> rejected!
      (def bdoc (call-with-input-file fleet-bundle-path (cut read-json <> object-as-hash: #t)))
      (let ((smuggled (make-hash-table)))
        (hash-for-each (lambda (k v) (hash-put! smuggled k v)) (hash-get bdoc "childReports"))
        (hash-put! smuggled "child/smuggled.json" (hash-get (hash-get bdoc "childReports") "child/report.json"))
        (def p-smug (write-json-file (path-expand "bundle-smug.json" work)
                      (hash ("schema" "de.attestation.fleet-evidence-bundle.v1")
                            ("fleetReport" (hash-get bdoc "fleetReport")) ("childReports" smuggled))))
        (check-equal? (verify-fleet-bundle-offline p-smug tp-inline) #f))
      (let ((p-miss (write-json-file (path-expand "bundle-miss.json" work)
                      (hash ("schema" "de.attestation.fleet-evidence-bundle.v1")
                            ("fleetReport" (hash-get bdoc "fleetReport")) ("childReports" (make-hash-table))))))
        (check-equal? (verify-fleet-bundle-offline p-miss tp-inline) #f))
      (let ((tamp (make-hash-table)))
        (hash-put! tamp "child/report.json" (call-with-input-file rep-k2-ok (cut read-json <> object-as-hash: #t)))
        (def p-tamp (write-json-file (path-expand "bundle-tamp.json" work)
                      (hash ("schema" "de.attestation.fleet-evidence-bundle.v1")
                            ("fleetReport" (hash-get bdoc "fleetReport")) ("childReports" tamp))))
        (check-equal? (verify-fleet-bundle-offline p-tamp tp-inline) #f))

      ;; Attacks 29-35: Freshness window, SysML pinning, subject coverage, duplicate subjectKey padding.
      (check-equal? (witness-epoch-fresh? 1700000100 1700000400 300 60) #t)
      (check-equal? (witness-epoch-fresh? 1700000100 1700000401 300 60) #f)
      (check-equal? (witness-epoch-fresh? 1700005000 1700000200 600 60) #f)
      (check-equal? (witness-epoch-fresh? #f 1700000200 600 60) #f)
      (check-equal? (verify-cache-offline cache-ok tp-inline max-age-seconds: 300 now-epoch: 1700000400) 2)
      (check-equal? (verify-cache-offline cache-ok tp-inline max-age-seconds: 300 now-epoch: 1700000401) #f)
      (check-equal? (verify-cache-offline cache-future tp-inline
                      max-age-seconds: 600 now-epoch: 1700000200 max-future-skew-seconds: 60) #f)
      (check-equal? (verify-cache-offline cache-no-epoch tp-inline
                      max-age-seconds: 600 now-epoch: 1700000200) #f)
      (check-equal? (verify-fleet-bundle-offline fleet-bundle-path tp-inline
                      expected-sysml-sha256: "sysml-sha" expected-subject-count: 1 required-subjects: '("demo")) #t)
      (check-equal? (verify-fleet-bundle-offline fleet-bundle-path tp-inline expected-sysml-sha256: "old-sha") #f)
      (check-equal? (verify-fleet-bundle-offline fleet-bundle-path tp-inline expected-subject-count: 7) #f)
      (check-equal? (verify-fleet-bundle-offline fleet-bundle-path tp-inline required-subjects: '("demo" "missing")) #f)
      (check-equal? (verify-fleet-bundle-offline bundle-dup-subject-key tp-inline expected-subject-count: 2) #f)

      ;; Attacks 36-39: Authenticated audit summary & fail-closed in-toto v1 statement export via native Scheme CLI.
      (let* ((stmt-never (path-expand "must-never-exist.intoto.json" work))
             (stmt-victim (path-expand "victim.txt" work))
             (stmt-symlink (path-expand "evil-stmt-link.intoto.json" work))
             (stmt-gerbil (path-expand "gerbil-stmt.intoto.json" work)))
        (call-with-output-file stmt-victim (lambda (p) (display "UNTOUCHED" p)))
        (create-symbolic-link stmt-victim stmt-symlink)
        (check-equal? (throws? (lambda () (emit-intoto-verification-statement! stmt-never #f))) #t)
        (check-equal? (file-exists? stmt-never) #f)
        (let ((valid-sum (inspect-fleet-bundle-verified fleet-bundle-path tp-inline)))
          (check (hash-table? valid-sum) => #t)
          (check-equal? (throws? (lambda () (emit-intoto-verification-statement! stmt-symlink valid-sum))) #t)
          (check-equal? (call-with-input-file stmt-victim read-all-as-string) "UNTOUCHED"))
        (let-values (((st out)
                      (run-scheme-offline-cli repo-root
                        (string-append "--json --verify-fleet-bundle --expected-sysml-sha256 sysml-sha "
                                       "--expected-subject-count 1 --require-subject demo "
                                       "--emit-statement \"" stmt-gerbil "\" \""
                                       fleet-bundle-path "\" \"" ts-inline-path "\""))))
          (check-equal? st 0)
          (check (and (string-contains out "\"ok\":true") #t) => #t)
          (let ((gdoc (call-with-input-file stmt-gerbil (cut read-json <> object-as-hash: #t))))
            (check-equal? (hash-get gdoc "_type") "https://in-toto.io/Statement/v1")
            (check-equal? (hash-get (hash-get gdoc "predicate") "rootKeyId") kid2))))

      ;; Attacks 40-50: DSSE v1 PAE, multi-sig, threshold quorum, named signers & Role-SoD rotation!
      (check-equal? (dsse-v1-pae "application/vnd.in-toto+json" "hello™")
                    "DSSEv1 28 application/vnd.in-toto+json 8 hello™")
      (let ((sum (inspect-dsse-statement-verified dsse-rot tp-exported
                   expected-sysml-sha256: "sysml-sha" expected-subject-count: 1 required-subjects: '("demo"))))
        (check (hash-table? sum) => #t)
        (check-equal? (hash-get sum "verifiedKeyIds") (list kid2)))
      (check-equal? (verify-dsse-statement-offline dsse-k1 tp-exported) #f)
      (check-equal? (verify-dsse-statement-offline dsse-bad-type tp-inline) #f)
      (check-equal? (verify-dsse-statement-offline dsse-bad-sub tp-inline) #f)
      (check-equal? (verify-dsse-statement-offline dsse-k1 tp-inline min-signatures: 2) #f)
      (check-equal? (verify-dsse-statement-offline dsse-dup-k1 tp-inline min-signatures: 2) #f)
      (check-equal? (verify-dsse-statement-offline dsse-rot tp-exported min-signatures: 2) #f)
      (check-equal? (verify-dsse-statement-offline dsse-cosigned tp-inline
                      min-signatures: 2 required-signers: (list kid1 kid2)) #t)
      (check-equal? (verify-dsse-statement-offline dsse-cosigned tp-inline
                      min-signatures: 2 required-signers: (list kid1 "deadbeef00000000")) #f)
      (check-equal? (verify-dsse-statement-offline dsse-cosigned tp-exported
                      min-signatures: 1 required-signers: (list kid1)) #f)

      (let ((tp-roles (load-trust-store-json-lite role-bundle-path))
            (tp-rot-roles (load-trust-store-json-lite role-rot-bundle-path)))
        (check-equal?
          (verify-dsse-statement-offline dsse-cosigned tp-roles
            min-signatures: 2 required-roles: '("ci-builder" "security-auditor"))
          #t)
        (check-equal?
          (verify-dsse-statement-offline dsse-cosigned tp-rot-roles
            min-signatures: 2 required-roles: '("ci-builder" "security-auditor"))
          #f)
        (let ((rot-sum (inspect-dsse-statement-verified dsse-cosigned-k2k3 tp-rot-roles
                         min-signatures: 2 required-roles: '("ci-builder" "security-auditor"))))
          (check (hash-table? rot-sum) => #t)
          (check-equal? (hash-get rot-sum "verifiedRoles") '("ci-builder" "security-auditor")))

        ;; Attacks 51-60: Declarative Policy, Monotonic Merge, Signed DSSE Policy & Anti-Rollback via Scheme CLI!
        (let ((bad-pol-typo (path-expand "policy-typo.json" work))
              (valid-pol (path-expand "release-policy.v1.json" work))
              (pol-sym (path-expand "policy-sym.json" work))
              (sp-tampered (path-expand "release-policy-tampered.dsse.json" work))
              (bad-v0 (path-expand "pol-bad-v0.json" work)))
          (write-json-file bad-pol-typo (hash ("schema" "de.attestation.policy.v1") ("minSignature" 2)))
          (check-equal? (throws? (lambda () (load-audit-policy-json bad-pol-typo))) #t)
          (write-json-file valid-pol
            (hash ("schema" "de.attestation.policy.v1") ("expectedSysmlSha256" "sysml-sha")
                  ("expectedSubjectCount" 1) ("requiredSubjects" '("demo"))
                  ("minSignatures" 2) ("requiredRoles" '("ci-builder" "security-auditor"))))
          (create-symbolic-link valid-pol pol-sym)
          (check-equal? (throws? (lambda () (load-audit-policy-json pol-sym))) #t)
          (let ((pht (load-audit-policy-json valid-pol)))
            (check-equal? (throws? (lambda () (merge-audit-policy-strict pht #f #f '() 1 '() '()))) #t)
            (check-equal? (throws? (lambda () (merge-audit-policy-strict pht "wrong-sysml" #f '() #f '() '()))) #t))
          ;; Signed DSSE policy positive, tampered, payloadType confusion & unauthorized signer:
          (let ((sp-res (load-signed-audit-policy-json sp-k2 tp-rot-roles required-policy-roles: '("security-auditor"))))
            (check-equal? (hash-get sp-res "verifiedRoles") '("security-auditor")))
          (let ((orig (call-with-input-file sp-k2 (cut read-json <> object-as-hash: #t))))
            (hash-put! orig "payload" (base64-encode (string->utf8 "{\"schema\":\"de.attestation.policy.v1\",\"minSignatures\":1}")))
            (write-json-file sp-tampered orig))
          (check-equal? (throws? (lambda () (load-signed-audit-policy-json sp-tampered tp-rot-roles))) #t)
          (check-equal? (throws? (lambda () (load-signed-audit-policy-json dsse-cosigned-k2k3 tp-rot-roles))) #t)
          (check-equal? (throws? (lambda () (load-signed-audit-policy-json sp-k3 tp-rot-roles required-policy-roles: '("security-auditor")))) #t)
          ;; Anti-rollback policyVersion & expiry window via native Scheme CLI!
          (write-json-file bad-v0 (hash ("schema" "de.attestation.policy.v1") ("policyVersion" 0)))
          (check-equal? (throws? (lambda () (load-audit-policy-json bad-v0))) #t)
          (let ((p2 (hash-get (load-signed-audit-policy-json sp-v2 tp-rot-roles) "policy"))
                (p3 (hash-get (load-signed-audit-policy-json sp-v3 tp-rot-roles) "policy")))
            (assert-policy-freshness-and-version! p3 3 1800000000)
            (check-equal? (throws? (lambda () (assert-policy-freshness-and-version! p2 3 1800000000))) #t)
            (check-equal? (throws? (lambda () (assert-policy-freshness-and-version! p3 3 1800000001))) #t))
          (let-values (((st out)
                        (run-scheme-offline-cli repo-root
                          (string-append "--json --verify-dsse-statement --signed-policy \"" sp-v3 "\" "
                                         "--require-policy-role security-auditor --min-policy-version 3 "
                                         "--now-epoch 1800000000 \"" dsse-cosigned-k2k3 "\" \"" role-rot-bundle-path "\""))))
            (check-equal? st 0)
            (let ((doc (parse-json-output-line out)))
              (check-equal? (hash-get doc "ok") #t)
              (check-equal? (hash-get doc "policyVersion") 3)))
          (let-values (((st _out)
                        (run-scheme-offline-cli repo-root
                          (string-append "--json --verify-dsse-statement --signed-policy \"" sp-v3 "\" "
                                         "--min-policy-version 3 --now-epoch 1800000001 "
                                         "\"" dsse-cosigned-k2k3 "\" \"" role-rot-bundle-path "\""))))
            (check (not (= st 0)) => #t))))

      (run-process (list "rm" "-rf" work)))

    (yuanxu-test-case "Controls 69-76 (pure Scheme): single-key SoD collusion, injective distinct-key roles, non-Ed25519 DSSE key & <1000-line Scheme modularity"
      (def work (path-expand ".data/test-runs/m5-offline-adversarial-p2-sod" repo-root))
      (when (file-exists? work) (run-process (list "rm" "-rf" work)))
      (create-directory* work)
      (def keys-dir (path-expand "keys" work))
      (def k-dual (gen-ed25519-pair-native keys-dir "dual-benign"))
      (def kid-dual (car k-dual))

      ;; Control 70: Single benign key holding BOTH `ci-builder` and `security-auditor` MUST NOT satisfy 2 distinct roles!
      (def dual-trust-path (path-expand "dual-benign-trust.json" work))
      (export-trust-bundle-offline dual-trust-path (list (caddr k-dual)) '()
        (list (cons kid-dual "ci-builder") (cons kid-dual "security-auditor")))
      (def tp-dual (load-trust-store-json-lite dual-trust-path))
      (def stmt-json
        (call-with-output-string
          (lambda (p)
            (write-json p
              (build-intoto-verification-statement
                (hash ("fleetId" "sod-fleet") ("sysmlSha256" "sysml-sha")
                      ("fleetPayloadSha256" "fleet-sha") ("rootKeyId" kid-dual)
                      ("subjectCount" 1)
                      ("verifiedSubjects"
                       (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                                   ("keyId" kid-dual) ("evidenceCount" 1))))))))))
      (def ptype "application/vnd.in-toto+json")
      (def sig-dual (ed25519-sign-raw (cadr k-dual) (dsse-v1-pae ptype stmt-json)))
      (def dual-dsse-path (path-expand "dual-benign.dsse.json" work))
      (write-json-file dual-dsse-path
        (hash ("payloadType" ptype)
              ("payload" (base64-encode (string->utf8 stmt-json)))
              ("signatures" (list (hash ("keyid" kid-dual) ("sig" sig-dual))))))
      ;; 1 required role passes, but 2 distinct required roles MUST fail without 2 distinct signers!
      (check (hash-table? (inspect-dsse-statement-verified dual-dsse-path tp-dual required-roles: '("ci-builder"))) => #t)
      (check-equal?
        (inspect-dsse-statement-verified dual-dsse-path tp-dual required-roles: '("ci-builder" "security-auditor"))
        #f)

      ;; Control 71: Non-Ed25519 SPKI key injected into DSSE trust store MUST fail verification in-process!
      (let* ((non-ed-der (u8vector-append
                           (u8vector #x30 #x2a #x30 #x05 #x06 #x03 #x2b #x65 #x6e #x03 #x21 #x00)
                           (make-u8vector 32 #x22)))
             (non-ed-pem (string-append "-----BEGIN PUBLIC KEY-----\n"
                                        (base64-encode non-ed-der)
                                        "\n-----END PUBLIC KEY-----\n"))
             (non-ed-kid (substring (sha256-str non-ed-pem) 0 16))
             (non-ed-ts (path-expand "non-ed-trust.json" work))
             (non-ed-dsse (path-expand "non-ed.dsse.json" work)))
        (let ((tk-non-ed (make-hash-table)))
          (hash-put! tk-non-ed non-ed-kid non-ed-pem)
          (write-json-file non-ed-ts
            (hash ("schema" "de.attestation.ed25519-trust-store.v1")
                  ("trustedKeys" tk-non-ed)
                  ("revokedKeyIds" '()))))
        (write-json-file non-ed-dsse
          (hash ("payloadType" ptype)
                ("payload" (base64-encode (string->utf8 stmt-json)))
                ("signatures" (list (hash ("keyid" non-ed-kid)
                                          ("sig" (base64-encode (make-u8vector 64 #x42))))))))
        (check-equal? (inspect-dsse-statement-verified non-ed-dsse (load-trust-store-json-lite non-ed-ts)) #f))

      ;; BUG-R13 (D64): JSON `false` type-confusion on policy numeric/string fields MUST throw fail-closed!
      (for-each
        (lambda (field)
          (let ((bad-f (path-expand (string-append "pol-false-" field ".json") work))
                (ht (make-hash-table)))
            (hash-put! ht "schema" "de.attestation.policy.v1")
            (hash-put! ht field #f)
            (write-json-file bad-f ht)
            (check-equal? (throws? (lambda () (load-audit-policy-json bad-f))) #t)))
        '("minSignatures" "expectedSysmlSha256" "expectedSubjectCount"))

      ;; BUG-R14a (D64): Non-canonical Base64 (trailing newline/space) in DSSE payload MUST fail closed!
      (let* ((malleated-dsse (path-expand "malleated-b64.dsse.json" work))
             (malleated-pol-dsse (path-expand "malleated-pol.dsse.json" work))
             (pol-json "{\"schema\":\"de.attestation.policy.v1\",\"minSignatures\":1}")
             (pol-sig (ed25519-sign-raw (cadr k-dual)
                        (dsse-v1-pae "application/vnd.de.attestation-policy+json" pol-json))))
        (write-json-file malleated-dsse
          (hash ("payloadType" ptype)
                ("payload" (string-append (base64-encode (string->utf8 stmt-json)) "\n"))
                ("signatures" (list (hash ("keyid" kid-dual) ("sig" sig-dual))))))
        (check-equal? (inspect-dsse-statement-verified malleated-dsse tp-dual) #f)
        (write-json-file malleated-pol-dsse
          (hash ("payloadType" "application/vnd.de.attestation-policy+json")
                ("payload" (string-append (base64-encode (string->utf8 pol-json)) " "))
                ("signatures" (list (hash ("keyid" kid-dual) ("sig" pol-sig))))))
        (check-equal? (throws? (lambda () (load-signed-audit-policy-json malleated-pol-dsse tp-dual))) #t))

      ;; BUG-R14b (D64): Colluding dual-hatted signer (`ai-agent`+`policy-admin`) MUST throw BEFORE creating output!
      (let* ((k-coll (gen-ed25519-pair-native keys-dir "collude-d64"))
             (kid-coll (car k-coll))
             (ts-coll (path-expand "collude-d64-trust.json" work))
             (pol-in (path-expand "pol-in-d64.json" work))
             (out-pol-never (path-expand "collude-pol-never.dsse.json" work))
             (out-cosign-never (path-expand "collude-cosign-never.dsse.json" work)))
        (export-trust-bundle-offline ts-coll (list (caddr k-dual) (caddr k-coll)) '()
          (list (cons kid-dual "ci-builder")
                (cons kid-coll "ai-agent")
                (cons kid-coll "policy-admin")))
        (write-json-file pol-in (hash ("schema" "de.attestation.policy.v1") ("minSignatures" 1)))
        (let ((tp-coll (load-trust-store-json-lite ts-coll)))
          (check-equal?
            (throws? (lambda ()
                       (sign-audit-policy-offline pol-in (cadr k-coll) (caddr k-coll) tp-coll out-pol-never)))
            #t)
          (check-equal? (file-exists? out-pol-never) #f)
          (check-equal?
            (throws? (lambda ()
                       (cosign-dsse-statement-offline dual-dsse-path (cadr k-coll) (caddr k-coll) tp-coll out-cosign-never)))
            #t)
          (check-equal? (file-exists? out-cosign-never) #f)))

      ;; D65: Native Scheme `--check-governance-core-diff` (zero hardcoded duplication, delegates to `rules.ss`)!
      (let-values (((st-ok out-ok)
                    (run-scheme-offline-cli repo-root
                      "--json --check-governance-core-diff --file README.org")))
        (check-equal? st-ok 0)
        (let ((doc (parse-json-output-line out-ok)))
          (check-equal? (hash-get doc "ok") #t)
          (check-equal? (hash-get doc "touchedGovernanceCore") #f)
          (check-equal? (hash-get doc "requiresHumanStepUp") #f)
          (check-equal? (hash-get doc "nextAction") "ready-for-policy-gate")))
      (let-values (((st-gov out-gov)
                    (run-scheme-offline-cli repo-root
                      "--json --check-governance-core-diff --file docs/../Justfile --file t/support/offline-verifier/crypto.ss")))
        (check-equal? st-gov 0)
        (let ((doc (parse-json-output-line out-gov)))
          (check-equal? (hash-get doc "ok") #t)
          (check-equal? (hash-get doc "touchedGovernanceCore") #t)
          (check-equal? (hash-get doc "requiresHumanStepUp") #t)
          (check-equal? (hash-get doc "nextAction") "require-human-stepup-cosign")
          (check-equal? (length (hash-get doc "touchedGovernanceCoreFiles")) 2)))
      (let-values (((st-hostile out-hostile)
                    (run-scheme-offline-cli repo-root
                      "--json --check-governance-core-diff --file ../outside-repo/evil.ss")))
        (check (not (= st-hostile 0)) => #t)
        (let ((doc (parse-json-output-line out-hostile)))
          (check-equal? (hash-get doc "ok") #f)
          (check-equal? (hash-get doc "requiresHumanStepUp") #t)
          (check-equal? (hash-get doc "nextAction") "reject-hostile-path")))

      ;; BUG-R57: Scheme↔TS verifier parity — malformed revokedKeyIds, corrupt JSON fail-closed,
      ;; DSSE verifiedSubjects schema validation, policy freshness/merge bounds & CLI flag hardening
      (let* ((bad-rev-ts (path-expand "bad-rev-str.json" work))
             (corrupt-json (path-expand "corrupt.json" work))
             (bad-sub-dsse (path-expand "bad-sub-dsse.json" work))
             (pol-r57 (path-expand "pol-r57.json" work))
             (tk-r57 (make-hash-table)))
        (hash-put! tk-r57 kid-dual (call-with-input-file (caddr k-dual) read-all-as-string))
        (write-json-file bad-rev-ts
          (hash ("schema" "de.attestation.ed25519-trust-store.v1")
                ("trustedKeys" tk-r57)
                ("revokedKeyIds" kid-dual)))
        (check-equal? (throws? (lambda () (load-trust-store-json-lite bad-rev-ts))) #t)
        (call-with-output-file corrupt-json (lambda (p) (display "{broken-json" p)))
        (check-equal? (verify-report-offline corrupt-json tp-dual) #f)
        (check-equal? (verify-fleet-offline corrupt-json tp-dual) #f)
        (check-equal? (verify-cache-offline corrupt-json tp-dual) #f)
        (check-equal? (inspect-fleet-bundle-verified corrupt-json tp-dual) #f)
        (let* ((bad-stmt
                 (build-intoto-verification-statement
                   (hash ("fleetId" "sod-fleet") ("sysmlSha256" "sysml-sha")
                         ("fleetPayloadSha256" "fleet-sha") ("rootKeyId" kid-dual)
                         ("subjectCount" 1)
                         ("verifiedSubjects"
                          (list (hash ("subjectKey" "demo") ("subjectId" "")
                                      ("keyId" kid-dual) ("evidenceCount" -1)))))))
               (bad-stmt-json (call-with-output-string (lambda (p) (write-json p bad-stmt))))
               (bad-sig (ed25519-sign-raw (cadr k-dual) (dsse-v1-pae ptype bad-stmt-json))))
          (write-json-file bad-sub-dsse
            (hash ("payloadType" ptype)
                  ("payload" (base64-encode (string->utf8 bad-stmt-json)))
                  ("signatures" (list (hash ("keyid" kid-dual) ("sig" bad-sig))))))
          (check-equal? (inspect-dsse-statement-verified bad-sub-dsse tp-dual) #f))
        (write-json-file pol-r57 (hash ("schema" "de.attestation.policy.v1") ("minSignatures" 1)))
        (let ((p57 (load-audit-policy-json pol-r57)))
          (check-equal? (throws? (lambda () (assert-policy-freshness-and-version! p57 #f -1))) #t)
          (check-equal? (throws? (lambda () (merge-audit-policy-strict #f #f #f '() 0 '() '()))) #t)
          (check-equal? (throws? (lambda () (merge-audit-policy-strict p57 #f 0 '() #f '() '()))) #t))
        ;; CLI parity: `--fail-on-stepup-required`, unknown typo flag rejection, and strict ASCII digits
        (let-values (((st-step _out)
                      (run-scheme-offline-cli repo-root
                        "--json --check-governance-core-diff --fail-on-stepup-required --file Justfile")))
          (check (not (= st-step 0)) => #t))
        (let-values (((st-typo out-typo)
                      (run-scheme-offline-cli repo-root
                        "--json --check-governance-core-diff --fail-on-stepup-requried docs/README.org")))
          (check (not (= st-typo 0)) => #t)
          (check (and (string-contains out-typo "fail-closed typo guard") #t) => #t))
        (let-values (((st-hex _out)
                      (run-scheme-offline-cli repo-root
                        "--min-signatures #x10 --verify-trust-store nonexistent.json")))
          (check (not (= st-hex 0)) => #t)))

      ;; Control 76: Strict <1,000-line modularity invariant across ALL Scheme verification-flow library, support & test files!
      (let ((scheme-files
              (append
                (collect-scheme-files-recursive (path-expand "library/verification-flow" repo-root))
                (collect-scheme-files-recursive (path-expand "t/support" repo-root))
                (collect-scheme-files-recursive (path-expand "t/yanxu/Library/verification-flow" repo-root)))))
        (check (>= (length scheme-files) 15) => #t)
        (for-each
          (lambda (f)
            (check (< (count-file-lines f) 1000) => #t))
          scheme-files))

      (run-process (list "rm" "-rf" work)))))
