;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Adversarial Cryptographic & Boundary Security Qualification Suite (Part 1: Controls 1-24 + Non-Ed25519 Rejection).
;;; 100% Native Gerbil Scheme (`:std/crypto/pkey`, ZERO `openssl` CLI forks, ZERO Bun/TS subprocesses).
;;; Covers:
;;;  - Canonical length-prefixed framing, delimiter injection immunity, timestamp binding
;;;  - Trust-store anti-spoofing, schema/symlink/traversal rejection, `--verify-trust-store`
;;;  - Semantic admission bypass, malformed Base64, algorithm downgrade, key revocation
;;;  - Cache poisoning, empty cache, timestamp tamper, unsigned witness injection
;;;  - 2-level Merkle Fleet forgery, parent traversal, absolute override, file/dir symlink escapes
;;;  - Single-file Inline-PEM Trust Bundle & `--export-trust-bundle` post-deletion verification
;;;  - Non-Ed25519 (fake RSA/EC SPKI DER) public key rejection at RFC 8410 parse time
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
(export verification-flow-offline-verifier-adversarial-test)

(def repo-root (resolve-repo-root))

(def verification-flow-offline-verifier-adversarial-test
  (test-suite "Adversarial cryptographic & boundary security controls (Part 1: Controls 1-24, pure Scheme)"
    (yuanxu-test-case "canonical length-prefixed framing defeats delimiter injection, preserves order independence, and binds issuedAt"
      (def p-injected
        (canonical-witness-signing-payload
          "s1" "o1" "de-lean-poo" "unbounded-invariant" "pass"
          "ok\ninputCount=1:1\nin:a=1:x" "tc1" '() "1700000000"))
      (def p-legit
        (canonical-witness-signing-payload
          "s1" "o1" "de-lean-poo" "unbounded-invariant" "pass"
          "ok" "tc1" '(("a" . "x")) "1700000000"))
      (check (not (equal? p-injected p-legit)) => #t)

      (def p-ord1
        (canonical-witness-signing-payload
          "s1" "o1" "de-quint" "fault-race" "pass" "ok" "tc1"
          '(("b.qnt" . "222") ("a.qnt" . "111")) "1700000000"))
      (def p-ord2
        (canonical-witness-signing-payload
          "s1" "o1" "de-quint" "fault-race" "pass" "ok" "tc1"
          '(("a.qnt" . "111") ("b.qnt" . "222")) "1700000000"))
      (check-equal? p-ord1 p-ord2)

      (def p-ts2
        (canonical-witness-signing-payload
          "s1" "o1" "de-quint" "fault-race" "pass" "ok" "tc1"
          '(("a.qnt" . "111") ("b.qnt" . "222")) "1700000001"))
      (check (not (equal? p-ord1 p-ts2)) => #t))

    (yuanxu-test-case "Controls 1-24 + non-Ed25519 DER rejection: trust-store, admission, cache, 2-level Merkle, symlinks & inline-PEM bundle"
      (def work (path-expand ".data/test-runs/m5-offline-adversarial-p1" repo-root))
      (when (file-exists? work) (run-process (list "rm" "-rf" work)))
      (create-directory* work)
      (def keys-dir (path-expand "keys" work))
      (def k1 (gen-ed25519-pair-native keys-dir "k1"))
      (def k2 (gen-ed25519-pair-native keys-dir "k2"))
      (def kid1 (car k1))
      (def kid2 (car k2))

      ;; Relative public-key path resolution succeeds cleanly.
      (def ts-rel-path (path-expand "trust-relative.json" work))
      (def tk-rel (make-hash-table))
      (hash-put! tk-rel kid1 "keys/k1.pub.pem")
      (hash-put! tk-rel kid2 "keys/k2.pub.pem")
      (write-json-file ts-rel-path
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-rel)
              ("revokedKeyIds" '())))
      (def tp-valid (load-trust-store-json-lite ts-rel-path))
      (check-equal? (length (car tp-valid)) 2)

      ;; Attack 1: keyId spoofing (bind k2.pub.pem under kid1) -> MUST throw!
      (def ts-spoof (path-expand "trust-spoof.json" work))
      (def tk-spoof (make-hash-table))
      (hash-put! tk-spoof kid1 "keys/k2.pub.pem")
      (write-json-file ts-spoof
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-spoof) ("revokedKeyIds" '())))
      (check-equal? (throws? (lambda () (load-trust-store-json-lite ts-spoof))) #t)

      ;; Attack 2 & 3: wrong schema and missing PEM path -> MUST throw!
      (def ts-bad-schema (path-expand "trust-bad-schema.json" work))
      (write-json-file ts-bad-schema
        (hash ("schema" "de.attestation.v0") ("trustedKeys" tk-rel) ("revokedKeyIds" '())))
      (check-equal? (throws? (lambda () (load-trust-store-json-lite ts-bad-schema))) #t)
      (def ts-missing-pem (path-expand "trust-missing.json" work))
      (def tk-miss (make-hash-table))
      (hash-put! tk-miss kid1 "keys/does-not-exist.pub.pem")
      (write-json-file ts-missing-pem
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-miss) ("revokedKeyIds" '())))
      (check-equal? (throws? (lambda () (load-trust-store-json-lite ts-missing-pem))) #t)

      ;; Positive report control.
      (def rep-ok (path-expand "rep-ok.json" work))
      (def rep-ok-sha (build-signed-report-fixture rep-ok k1))
      (check-equal? (verify-report-offline rep-ok tp-valid) #t)

      ;; Attack 5: Malformed Base64 signature -> returns #f cleanly without crashing.
      (def rep-bad-b64 (path-expand "rep-bad-b64.json" work))
      (build-signed-report-fixture rep-bad-b64 k1 override-sig: "!!!not-valid-base64!!!")
      (check-equal? (verify-report-offline rep-bad-b64 tp-valid) #f)

      ;; Attack 6: Algorithm downgrade ("none") -> returns #f.
      (def rep-downgrade (path-expand "rep-downgrade.json" work))
      (build-signed-report-fixture rep-downgrade k1 algorithm: "none")
      (check-equal? (verify-report-offline rep-downgrade tp-valid) #f)

      ;; Attack 7: Semantic admission bypass (valid K1 signature on un-admitted reports!).
      (def rep-no-replay (path-expand "rep-no-replay.json" work))
      (build-signed-report-fixture rep-no-replay k1 replay-valid?: #f)
      (check-equal? (verify-report-offline rep-no-replay tp-valid) #f)
      (def rep-er-fail (path-expand "rep-er-fail.json" work))
      (build-signed-report-fixture rep-er-fail k1 er-findings: '(("ER02-failed-step")))
      (check-equal? (verify-report-offline rep-er-fail tp-valid) #f)
      (def rep-empty-adm (path-expand "rep-empty-adm.json" work))
      (build-signed-report-fixture rep-empty-adm k1 admitted: '())
      (check-equal? (verify-report-offline rep-empty-adm tp-valid) #f)

      ;; Attack 8: Revoking kid1 immediately rejects valid rep-ok.
      (def tp-rev-k1 (cons (car tp-valid) (list kid1)))
      (check-equal? (verify-report-offline rep-ok tp-rev-k1) #f)

      ;; Attack 9, 10, 11: Cache verification controls.
      (def cache-empty (path-expand "cache-empty.json" work))
      (write-json-file cache-empty
        (hash ("schema" "deterministic-engineering.verification-cache.v2")
              ("entries" (make-hash-table))))
      (check-equal? (verify-cache-offline cache-empty tp-valid) #f)

      (def entries-ok (make-hash-table))
      (hash-put! entries-ok "s1" (mk-signed-cache-entry-fixture "s1" k1 1700000100))
      (hash-put! entries-ok "s2" (mk-signed-cache-entry-fixture "s2" k2 1700000200))
      (def cache-ok (path-expand "cache-ok.json" work))
      (write-json-file cache-ok
        (hash ("schema" "deterministic-engineering.verification-cache.v2") ("entries" entries-ok)))
      (check-equal? (verify-cache-offline cache-ok tp-valid) 2)
      (check-equal? (verify-cache-offline cache-ok tp-rev-k1) #f)

      ;; Attack 10: Tampering issuedAtEpoch by +1 invalidates cache!
      (def s1-tampered (mk-signed-cache-entry-fixture "s1" k1 1700000100))
      (hash-put! s1-tampered "issuedAtEpoch" 1700000101)
      (def entries-ts-bad (make-hash-table))
      (hash-put! entries-ts-bad "s1" s1-tampered)
      (hash-put! entries-ts-bad "s2" (mk-signed-cache-entry-fixture "s2" k2 1700000200))
      (def cache-ts-bad (path-expand "cache-ts-bad.json" work))
      (write-json-file cache-ts-bad
        (hash ("schema" "deterministic-engineering.verification-cache.v2") ("entries" entries-ts-bad)))
      (check-equal? (verify-cache-offline cache-ts-bad tp-valid) #f)

      ;; Attack 11: Unsigned witness injected alongside valid signed entries -> rejected!
      (def entries-unsigned (make-hash-table))
      (hash-put! entries-unsigned "s1" (mk-signed-cache-entry-fixture "s1" k1 1700000100))
      (hash-put! entries-unsigned "s-rogue" (hash ("outcome" "pass")))
      (def cache-unsigned (path-expand "cache-unsigned.json" work))
      (write-json-file cache-unsigned
        (hash ("schema" "deterministic-engineering.verification-cache.v2") ("entries" entries-unsigned)))
      (check-equal? (verify-cache-offline cache-unsigned tp-valid) #f)

      ;; Attack 12, 13, 14: 2-level Merkle Fleet controls.
      (def fleet-empty (path-expand "fleet-empty.json" work))
      (write-signed-fleet-fixture fleet-empty '() k2)
      (check-equal? (verify-fleet-offline fleet-empty tp-valid) #f)

      (def rep-forged-valid-sig (path-expand "rep-forged-k2.json" work))
      (build-signed-report-fixture rep-forged-valid-sig k2 request-id: "req-attacker-re-signed")
      (def fleet-merkle-mismatch (path-expand "fleet-mismatch.json" work))
      (write-signed-fleet-fixture fleet-merkle-mismatch
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "rep-forged-k2.json")
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (check-equal? (verify-fleet-offline fleet-merkle-mismatch tp-valid) #f)

      (def fleet-missing-child (path-expand "fleet-missing.json" work))
      (write-signed-fleet-fixture fleet-missing-child
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "nonexistent/report.json")
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (check-equal? (verify-fleet-offline fleet-missing-child tp-valid) #f)

      ;; Attack 15 & 16: Parent-directory traversal & absolute path override -> MUST be rejected!
      (def subfleet-dir (path-expand "subfleet" work))
      (create-directory* subfleet-dir)
      (def fleet-traversal (path-expand "fleet-report.json" subfleet-dir))
      (write-signed-fleet-fixture fleet-traversal
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "../rep-ok.json")
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (check-equal? (verify-fleet-offline fleet-traversal tp-valid) #f)

      (def fleet-abs (path-expand "fleet-abs.json" subfleet-dir))
      (write-signed-fleet-fixture fleet-abs
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" rep-ok)
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (check-equal? (verify-fleet-offline fleet-abs tp-valid) #f)

      ;; Attack 17: Pure `safe-relative-child-path?` matrix.
      (check-equal? (safe-relative-child-path? "demo/report.json") #t)
      (check-equal? (safe-relative-child-path? "report.json") #t)
      (check-equal? (safe-relative-child-path? "") #f)
      (check-equal? (safe-relative-child-path? "/etc/passwd") #f)
      (check-equal? (safe-relative-child-path? "../rep-ok.json") #f)
      (check-equal? (safe-relative-child-path? "sub/../../rep-ok.json") #f)
      (check-equal? (safe-relative-child-path? "sub//report.json") #f)
      (check-equal? (safe-relative-child-path? "./report.json") #f)
      (check-equal? (safe-relative-child-path? "sub\\report.json") #f)

      ;; Attack 18A & 18B: File symlink & directory symlink escape -> MUST be rejected!
      (def evil-file-link (path-expand "evil-link.json" subfleet-dir))
      (create-symbolic-link rep-ok evil-file-link)
      (def fleet-sym-file (path-expand "fleet-sym-file.json" subfleet-dir))
      (write-signed-fleet-fixture fleet-sym-file
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "evil-link.json")
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (check-equal? (verify-fleet-offline fleet-sym-file tp-valid) #f)

      (def evil-dir-link (path-expand "linked-dir" subfleet-dir))
      (create-symbolic-link work evil-dir-link)
      (def fleet-sym-dir (path-expand "fleet-sym-dir.json" subfleet-dir))
      (write-signed-fleet-fixture fleet-sym-dir
        (list (hash ("subjectKey" "demo") ("subjectId" "subject.demo")
                    ("reportRelativePath" "linked-dir/rep-ok.json")
                    ("reportPayloadSha256" rep-ok-sha)
                    ("replayValid" #t) ("admitted" #t)))
        k2)
      (check-equal? (verify-fleet-offline fleet-sym-dir tp-valid) #f)
      (yuanxu-test-checkpoint 'after-core-adversarial-attacks)

      ;; Machine-readable `--json` CLI mode: positive & negative controls.
      (let-values (((st out)
                    (run-scheme-offline-cli repo-root
                      (string-append "--json --verify-report \"" rep-ok "\" \"" ts-rel-path "\""))))
        (check-equal? st 0)
        (let ((doc (parse-json-output-line out)))
          (check-equal? (hash-get doc "schema") "de.attestation.offline-verify-result.v1")
          (check-equal? (hash-get doc "ok") #t)
          (check-equal? (hash-get doc "mode") "verify-report")))
      (let-values (((st out)
                    (run-scheme-offline-cli repo-root
                      (string-append "--json --verify-report \"" rep-bad-b64 "\" \"" ts-rel-path "\""))))
        (check (not (= st 0)) => #t)
        (let ((doc (parse-json-output-line out)))
          (check-equal? (hash-get doc "ok") #f)
          (check (string? (hash-get doc "reason")) => #t)))

      ;; Attack 19 & 20A: Symlink PEM & relative `..` traversal in trust-store.json -> MUST throw!
      (def k1-symlink (path-expand "k1-link.pub.pem" keys-dir))
      (create-symbolic-link (caddr k1) k1-symlink)
      (def ts-sym-pem (path-expand "trust-sym-pem.json" work))
      (def tk-sym (make-hash-table))
      (hash-put! tk-sym kid1 "keys/k1-link.pub.pem")
      (write-json-file ts-sym-pem
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-sym) ("revokedKeyIds" '())))
      (check-equal? (throws? (lambda () (load-trust-store-json-lite ts-sym-pem))) #t)

      (def ts-trav-pem (path-expand "trust-trav-pem.json" subfleet-dir))
      (def tk-trav (make-hash-table))
      (hash-put! tk-trav kid1 "../keys/k1.pub.pem")
      (write-json-file ts-trav-pem
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-trav) ("revokedKeyIds" '())))
      (check-equal? (throws? (lambda () (load-trust-store-json-lite ts-trav-pem))) #t)

      ;; Attack 20B: `--json --verify-trust-store` self-audit CLI (active vs zero-active lockout).
      (def ts-rot-k1-rev (path-expand "trust-k1-rev-k2-active.json" work))
      (write-json-file ts-rot-k1-rev
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-rel) ("revokedKeyIds" (list kid1))))
      (let-values (((st out)
                    (run-scheme-offline-cli repo-root
                      (string-append "--json --verify-trust-store \"" ts-rot-k1-rev "\""))))
        (check-equal? st 0)
        (let ((doc (parse-json-output-line out)))
          (check-equal? (hash-get doc "ok") #t)
          (check-equal? (hash-get doc "activeKeyIds") (list kid2))
          (check-equal? (hash-get doc "revokedKeyIds") (list kid1))))
      (def ts-lockout (path-expand "trust-zero-active.json" work))
      (write-json-file ts-lockout
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-rel) ("revokedKeyIds" (list kid1 kid2))))
      (let-values (((st out)
                    (run-scheme-offline-cli repo-root
                      (string-append "--json --verify-trust-store \"" ts-lockout "\""))))
        (check (not (= st 0)) => #t)
        (let ((doc (parse-json-output-line out)))
          (check-equal? (hash-get doc "ok") #f)
          (check-equal? (hash-get doc "activeKeyIds") '())))

      ;; Attack 21, 22, 23, 24: Single-file Inline-PEM Trust Bundle & `--export-trust-bundle`!
      (def k1-pem-str (call-with-input-file (caddr k1) read-all-as-string))
      (def k2-pem-str (call-with-input-file (caddr k2) read-all-as-string))
      (def tk-inline (make-hash-table))
      (hash-put! tk-inline kid1 k1-pem-str)
      (hash-put! tk-inline kid2 k2-pem-str)
      (def ts-inline-path (path-expand "trust-inline-bundle.json" work))
      (write-json-file ts-inline-path
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-inline) ("revokedKeyIds" '())))
      (def ts-inline-rev-path (path-expand "trust-inline-rev-k1.json" work))
      (write-json-file ts-inline-rev-path
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-inline) ("revokedKeyIds" (list kid1))))
      (def tk-inline-spoof (make-hash-table))
      (hash-put! tk-inline-spoof kid1 k2-pem-str)
      (def ts-inline-spoof-path (path-expand "trust-inline-spoof.json" work))
      (write-json-file ts-inline-spoof-path
        (hash ("schema" "de.attestation.ed25519-trust-store.v1")
              ("trustedKeys" tk-inline-spoof) ("revokedKeyIds" '())))

      (def exported-bundle-path (path-expand "exported-inline-bundle.json" work))
      (def bad-priv-out (path-expand "bad-priv-bundle.json" work))
      (def bad-sym-out (path-expand "bad-sym-bundle.json" work))
      (def bad-lockout-out (path-expand "bad-lockout-bundle.json" work))
      (check-equal? (throws? (lambda () (export-trust-bundle-offline bad-priv-out (list (cadr k1)) '()))) #t)
      (check-equal? (file-exists? bad-priv-out) #f)
      (check-equal? (throws? (lambda () (export-trust-bundle-offline bad-sym-out (list k1-symlink) '()))) #t)
      (check-equal? (file-exists? bad-sym-out) #f)
      (check-equal? (throws? (lambda () (export-trust-bundle-offline bad-lockout-out (list (caddr k1) (caddr k2)) (list kid1 kid2)))) #t)
      (check-equal? (file-exists? bad-lockout-out) #f)

      (let-values (((st out)
                    (run-scheme-offline-cli repo-root
                      (string-append "--json --export-trust-bundle \"" exported-bundle-path
                                     "\" --revoke \"" kid1 "\" \"" (caddr k1) "\" \"" (caddr k2) "\""))))
        (check-equal? st 0)
        (let ((doc (parse-json-output-line out)))
          (check-equal? (hash-get doc "ok") #t)
          (check-equal? (hash-get doc "inlinePem") #t)
          (check-equal? (hash-get doc "activeKeyIds") (list kid2))
          (check-equal? (hash-get doc "revokedKeyIds") (list kid1))))

      (def rep-k2-ok (path-expand "rep-k2-ok.json" work))
      (build-signed-report-fixture rep-k2-ok k2 request-id: "req-k2-ok")

      ;; Physically delete ALL .pub.pem files from disk before post-deletion audit!
      (run-process (list "rm" "-rf" keys-dir))
      (check-equal? (file-exists? (caddr k1)) #f)
      (check-equal? (file-exists? (caddr k2)) #f)

      (def tp-inline (load-trust-store-json-lite ts-inline-path))
      (def tp-inline-rev (load-trust-store-json-lite ts-inline-rev-path))
      (check-equal? (verify-report-offline rep-ok tp-inline) #t)
      (check-equal? (verify-cache-offline cache-ok tp-inline) 2)
      (check-equal? (verify-report-offline rep-ok tp-inline-rev) #f)
      (check-equal? (verify-cache-offline cache-ok tp-inline-rev) #f)
      (check-equal? (throws? (lambda () (load-trust-store-json-lite ts-inline-spoof-path))) #t)

      (def tp-exported (load-trust-store-json-lite exported-bundle-path))
      (check-equal? (verify-report-offline rep-k2-ok tp-exported) #t)
      (check-equal? (verify-report-offline rep-ok tp-exported) #f)
      (check-equal? (verify-cache-offline cache-ok tp-exported) #f)
      (let-values (((st out)
                    (run-scheme-offline-cli repo-root
                      (string-append "--json --verify-report \"" rep-k2-ok "\" \"" exported-bundle-path "\""))))
        (check-equal? st 0)
        (let ((doc (parse-json-output-line out)))
          (check-equal? (hash-get doc "ok") #t)
          (check-equal? (hash-get doc "mode") "verify-report")))

      ;; Control 71 (native Scheme RFC 8410 Ed25519-only DER check):
      ;; Non-Ed25519 (X25519 / RSA-like OID) SPKI PEM MUST be rejected in-process!
      (let* ((x25519-der (u8vector-append
                           (u8vector #x30 #x2a #x30 #x05 #x06 #x03 #x2b #x65 #x6e #x03 #x21 #x00)
                           (make-u8vector 32 #x11)))
             (x25519-pem (string-append "-----BEGIN PUBLIC KEY-----\n"
                                        (base64-encode x25519-der)
                                        "\n-----END PUBLIC KEY-----\n"))
             (fake-sig (base64-encode (make-u8vector 64 #x42))))
        (check-equal? (ed25519-verify-raw x25519-pem "payload" fake-sig) #f))

      (run-process (list "rm" "-rf" work)))))
