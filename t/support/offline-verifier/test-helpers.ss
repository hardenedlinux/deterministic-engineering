;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Shared pure-Scheme test fixture builders for offline attestation adversarial suites.
;;; Uses native Gerbil 0.19 `:std/crypto/pkey` (`generate-ed25519-pem-pair!`, `ed25519-sign-raw`)
;;; — ZERO `openssl` CLI forks and ZERO Bun/TS subprocesses.
(import
  :std/encoding/base64
  :std/encoding/json
  :std/misc/ports
  :std/misc/process
  :deterministic-engineering/library/verification-flow/attestation
  "../offline-attestation-verifier.ss"
  "crypto.ss")
(export
  gen-ed25519-pair-native
  write-json-file
  throws?
  parse-json-output-line
  run-scheme-offline-cli
  build-signed-report-fixture
  write-signed-fleet-fixture
  mk-signed-cache-entry-fixture)

(def (gen-ed25519-pair-native dir name)
  (create-directory* dir)
  (def priv (path-expand (string-append name ".pem") dir))
  (def pub (path-expand (string-append name ".pub.pem") dir))
  (generate-ed25519-pem-pair! priv pub)
  (list (substring (sha256-file pub) 0 16) priv pub))

(def (write-json-file path obj)
  (create-directory* (path-directory path))
  (call-with-output-file path (lambda (p) (write-json p obj) (newline p)))
  path)

(def (throws? thunk)
  (with-catch (lambda (_) #t) (lambda () (thunk) #f))) ;; defense-audit:allow-negative-control

(def (parse-json-output-line out)
  (let* ((json-line
           (car (filter (lambda (ln)
                          (and (> (string-length ln) 0)
                               (char=? (string-ref ln 0) #\{)))
                        (string-split out #\newline)))))
    (call-with-input-string json-line (cut read-json <> object-as-hash: #t))))

(def (run-scheme-offline-cli repo-root cli-args-str)
  (let* ((cmd (string-append
                "cd \"" repo-root "\" && "
                "GERBIL_PATH=\"$PWD/.gerbil\" gxi -:max-heap=2G,debug=q "
                "t/support/offline-attestation-verifier.ss " cli-args-str))
         (proc (open-process
                 (list path: "/bin/bash"
                       arguments: (list "-euo" "pipefail" "-c" cmd)
                       stdin-redirection: #f
                       stdout-redirection: #t
                       stderr-redirection: #t)))
         (out (read-all-as-string proc))
         (st (process-status proc)))
    (close-port proc)
    (values st out)))

(def (build-signed-report-fixture path key-triple
       replay-valid?: (replay-valid? #t)
       mr-findings: (mr-findings '())
       mr-open: (mr-open '())
       er-findings: (er-findings '())
       admitted: (admitted '(("subject.demo")))
       algorithm: (algorithm "Ed25519")
       override-sig: (override-sig #f)
       request-id: (request-id "req-adv-1"))
  (def kid (car key-triple))
  (def priv (cadr key-triple))
  (def pub (caddr key-triple))
  (def ev-rows '(("stepA" "oblA" "de-lean-poo" "unbounded-invariant" "pass" "ok")))
  (def tc-pairs '(("stepA" . "lean=4.34")))
  (def admitted-flat (map (lambda (r) (if (pair? r) (car r) r)) admitted))
  (def canonical
    (canonical-report-signing-payload
      "subject.demo" request-id "ok" replay-valid? admitted-flat ev-rows tc-pairs))
  (def sha (sha256-str canonical))
  (def sig (or override-sig (ed25519-sign-raw priv canonical)))
  (def tc-ht (make-hash-table))
  (hash-put! tc-ht "stepA" "lean=4.34")
  (write-json-file path
    (hash ("schema" "deterministic-engineering.multi-method-report.v2")
          ("subject" "subject.demo")
          ("requestId" request-id)
          ("replayStatus" "ok")
          ("replayValid" replay-valid?)
          ("mrFindings" mr-findings)
          ("mrOpenPremises" mr-open)
          ("erFindings" er-findings)
          ("verificationAdmitted" admitted)
          ("toolchainFingerprints" tc-ht)
          ("evidence"
           (list (hash ("step" "stepA") ("obligation" "oblA")
                       ("method" "de-lean-poo") ("claimKind" "unbounded-invariant")
                       ("outcome" "pass") ("detail" "ok"))))
          ("attestation"
           (hash ("algorithm" algorithm)
                 ("keyId" kid)
                 ("publicKeyPath" pub)
                 ("payloadSha256" sha)
                 ("signature" sig)))))
  sha)

(def (write-signed-fleet-fixture fpath sub-list key-triple)
  (def canon-entries
    (map (lambda (s)
           (list (hash-get s "subjectKey") (hash-get s "subjectId")
                 (hash-get s "reportPayloadSha256")
                 (eq? (hash-get s "replayValid") #t)
                 (eq? (hash-get s "admitted") #t)))
         sub-list))
  (def canon (canonical-fleet-signing-payload "fleet-adv" "sysml-sha" canon-entries))
  (write-json-file fpath
    (hash ("schema" "deterministic-engineering.multi-method-fleet-report.v1")
          ("fleetId" "fleet-adv")
          ("sysmlSha256" "sysml-sha")
          ("allAdmitted" #t)
          ("subjects" sub-list)
          ("attestation"
           (hash ("algorithm" "Ed25519")
                 ("keyId" (car key-triple))
                 ("payloadSha256" (sha256-str canon))
                 ("signature" (ed25519-sign-raw (cadr key-triple) canon)))))))

(def (mk-signed-cache-entry-fixture step-s key-triple issued-ep)
  (def digs (make-hash-table))
  (hash-put! digs "a.lean" "deadbeef")
  (def canon
    (canonical-witness-signing-payload
      step-s "obl" "de-lean-poo" "unbounded-invariant" "pass" "ok"
      "lean=4.34" '(("a.lean" . "deadbeef")) (number->string issued-ep)))
  (hash ("obligation" "obl") ("method" "de-lean-poo") ("claimKind" "unbounded-invariant")
        ("outcome" "pass") ("detail" "ok") ("toolchainFingerprint" "lean=4.34")
        ("issuedAtEpoch" issued-ep) ("keyId" (car key-triple)) ("inputDigests" digs)
        ("signature" (ed25519-sign-raw (cadr key-triple) canon))))
