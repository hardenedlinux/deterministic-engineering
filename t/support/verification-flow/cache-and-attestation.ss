;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Verification Runner — Content-Addressed Input Closure, Signed Cache & Trust Store (10.154).
;;; Zero duplicated crypto/lstat/tempfile helpers: delegates directly to `../offline-verifier/crypto.ss`.
(import
  :std/encoding/json
  :std/misc/ports
  :std/misc/process
  :clan/poo/object
  :deterministic-engineering/library/verification-flow/func
  :deterministic-engineering/library/verification-flow/sysml-compiler
  "../offline-verifier/crypto.ss"
  "engine-ops.ss")
(export
  default-process-tree-step-mutability
  default-backpressure-step-mutability
  compute-step-input-digests
  compute-step-toolchain-fingerprints
  sha256-of-file
  sha256-of-string
  ed25519-sign-string
  ed25519-verify-string
  current-unix-epoch-seconds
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
  save-verification-cache!)

(def default-process-tree-step-mutability
  '(("quintTarget" "M1-immutable-proof")
    ("leanPooTarget" "M1-immutable-proof")
    ("sourceContractTarget" "M1-immutable-proof")
    ("rustOracleTarget" "M3-mutable-root")))

(def default-backpressure-step-mutability
  '(("bpQuintTarget" "M1-immutable-proof")
    ("bpLeanPooTarget" "M1-immutable-proof")
    ("bpSourceContractTarget" "M1-immutable-proof")
    ("bpRustOracleTarget" "M3-mutable-root")))

;; Direct delegation to shared `offline-verifier/crypto.ss` (zero duplication).
(def sha256-of-file sha256-file)
(def sha256-of-string sha256-str)
(def ed25519-sign-string ed25519-sign-raw)
(def ed25519-verify-string ed25519-verify-raw)

(def (current-unix-epoch-seconds)
  (inexact->exact (floor (time->seconds (current-time)))))

(def (read-json-file-safe path)
  (with-catch (lambda (_) #f)
    (lambda () (call-with-input-file path (cut read-json <> object-as-hash: #t)))))

(def (str-or-empty v)
  (if (string? v) v ""))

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

(def (sha256-files-table repo-root rel-paths)
  (def tbl (make-hash-table))
  (for-each
    (lambda (rel)
      (unless (hash-key? tbl rel)
        (let ((full (path-expand rel repo-root)))
          (when (regular-non-symlink-file? full)
            (hash-put! tbl rel (sha256-of-file full))))))
    rel-paths)
  tbl)

(def (compute-step-input-digests repo-root
       (step-files (subject-spec->input-files
                     (find-sysml-subject-spec (load-sysml-projected repo-root)
                                              'process-tree-reclamation))))
  (def all-files (apply append (map cdr step-files)))
  (def tbl (sha256-files-table repo-root all-files))
  (apply append
    (map (lambda (entry)
           (def step-str (car entry))
           (map (lambda (rel)
                  (def dig (hash-get tbl rel))
                  (unless (string? dig)
                    (error "failed to compute sha256 for verification input" rel))
                  (list step-str rel dig))
                (cdr entry)))
         step-files)))

;; ── Live Verifier Toolchain Fingerprinting (IR05) ──

(def *cached-host-toolchain-map* #f)

(def (probe-host-toolchain-versions repo-root)
  (unless *cached-host-toolchain-map*
    (let ((script
           (string-append
             "export PATH=\"/opt/homebrew/bin:/usr/local/bin:$HOME/.bun/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH\"\n"
             "CARGO_BIN=\"${RESOURCE_CARGO:-$(\"$HOME/.cargo/bin/rustup\" which cargo 2>/dev/null || command -v cargo || true)}\"\n"
             "if [ -n \"$CARGO_BIN\" ]; then export PATH=\"$(dirname \"$CARGO_BIN\"):$PATH\"; fi\n"
             "printf 'os=%s/%s\\n' \"$(uname -s)\" \"$(uname -m)\"\n"
             "printf 'sysml=%s\\n' \"$(sysml -version 2>&1 | head -n 1 | tr -d '\\r')\"\n"
             "printf 'quint=%s\\n' \"$(quint --version 2>/dev/null | head -n 1 | tr -d '\\r' || echo unknown)\"\n"
             "printf 'bun=%s\\n' \"$(bun --version 2>/dev/null | head -n 1 | tr -d '\\r' || echo unknown)\"\n"
             "printf 'lean=%s\\n' \"$(lean --version 2>/dev/null | head -n 1 | tr -d '\\r' || echo unknown)\"\n"
             "printf 'rustc=%s\\n' \"$(rustc --version 2>/dev/null | head -n 1 | tr -d '\\r' || echo unknown)\"\n"
             "printf 'clippy=%s\\n' \"$(cargo clippy --version 2>/dev/null | head -n 1 | tr -d '\\r' || echo unknown)\"\n"
             "printf 'cbmc=%s\\n' \"$(cbmc --version 2>/dev/null | head -n 1 | tr -d '\\r' || echo unknown)\"\n")))
      (let-values (((_code out) (exec-bash-captured repo-root script)))
        (def tbl (make-hash-table))
        (for-each
          (lambda (line)
            (def idx (string-index line #\=))
            (when (and idx (> idx 0))
              (hash-put! tbl
                         (substring line 0 idx)
                         (substring line (+ idx 1) (string-length line)))))
          (string-split out #\newline))
        (set! *cached-host-toolchain-map* tbl))))
  *cached-host-toolchain-map*)

(def (method-toolchain-fingerprint tbl method-str)
  (def (v k) (or (hash-get tbl k) "unknown"))
  (cond
   ((equal? method-str "de-quint")
    (string-append "quint=" (v "quint") "|bun=" (v "bun") "|sysml=" (v "sysml") "|os=" (v "os")))
   ((equal? method-str "de-lean-poo")
    (string-append "lean=" (v "lean") "|sysml=" (v "sysml") "|os=" (v "os")))
   ((equal? method-str "de-source-contract")
    (string-append "rustc=" (v "rustc") "|clippy=" (v "clippy") "|cbmc=" (v "cbmc") "|os=" (v "os")))
   ((equal? method-str "de-native-oracle")
    (string-append "rustc=" (v "rustc") "|os=" (v "os")))
   (else
    (string-append "sysml=" (v "sysml") "|os=" (v "os")))))

(def (compute-step-toolchain-fingerprints repo-root subject-gov-sources)
  (def tbl (probe-host-toolchain-versions repo-root))
  (map (lambda (row)
         (def st (car row))
         (def meth (list-ref row 3))
         (list st (method-toolchain-fingerprint tbl meth)))
       (alist-ref subject-gov-sources 'flow_step '())))

;; ── Keypair, Trust Store & Attested Cache Store (IR06) ──

(def (ensure-cache-signing-keypair! key-dir)
  (let ((dtype (with-catch (lambda (_) #f)
                 (lambda () (file-info-type (file-info key-dir #f))))))
    (cond
     ((not dtype) (create-directory* key-dir))
     ((not (eq? dtype 'directory))
      (error "Refusing symlinked or non-directory signing key directory" key-dir dtype))))
  (def priv (path-expand "attestation-ed25519.pem" key-dir))
  (def pub (path-expand "attestation-ed25519.pub.pem" key-dir))
  (assert-safe-statement-output-path! priv)
  (assert-safe-statement-output-path! pub)
  (unless (and (regular-non-symlink-file? priv) (regular-non-symlink-file? pub))
    (generate-ed25519-pem-pair! priv pub))
  (def key-id (substring (sha256-of-file pub) 0 16))
  (.o bind-these: #f
      private-key: priv
      public-key: pub
      key-id: key-id))

(def (pub-pem->sha256 pub-pem)
  (cond
   ((inline-pem-string? pub-pem) (sha256-of-string pub-pem))
   ((regular-non-symlink-file? pub-pem) (sha256-of-file pub-pem))
   (else #f)))

(def (pub-pem->key-id pub-pem)
  (let ((h (pub-pem->sha256 pub-pem)))
    (and h (substring h 0 16))))

(def (make-ed25519-trust-store trusted-pub-paths (revoked-key-ids '()))
  (unless (list? trusted-pub-paths)
    (error "trusted-pub-paths must be a list" trusted-pub-paths))
  (unless (and (list? revoked-key-ids)
               (andmap (lambda (r) (and (string? r) (> (string-length r) 0))) revoked-key-ids))
    (error "revoked-key-ids must be a list of non-empty strings" revoked-key-ids))
  (def pairs
    (map (lambda (p)
           (def kid (pub-pem->key-id p))
           (unless kid
             (error "pinned trust-store public key not found or invalid inline PEM" p))
           (cons kid p))
         trusted-pub-paths))
  (.o bind-these: #f
      trust-store?: #t
      trusted-keys: pairs
      revoked-key-ids: revoked-key-ids))

(def (resolve-trusted-pub-key verifier-or-pub key-id)
  (cond
   ((and (object? verifier-or-pub) (.slot? verifier-or-pub 'trust-store?))
    (trust-store-key-admitted? verifier-or-pub key-id))
   ((pub-pem->key-id verifier-or-pub)
    => (lambda (actual-kid)
         (and (or (not (string? key-id)) (equal? key-id actual-kid))
              verifier-or-pub)))
   (else #f)))

(def *verified-cache-memo* (make-hash-table))

(def (verifier-memo-fingerprint verifier-or-pub)
  (cond
   ((and (object? verifier-or-pub) (.slot? verifier-or-pub 'trust-store?))
    (list 'trust-store
          (map (lambda (p) (cons (car p) (or (pub-pem->sha256 (cdr p)) "")))
               (.get verifier-or-pub trusted-keys))
          (.get verifier-or-pub revoked-key-ids)))
   ((pub-pem->sha256 verifier-or-pub)
    => (lambda (h) (list 'pub-key h)))
   (else 'none)))

;; Loads persisted verification cache & cryptographically verifies Ed25519 signatures.
;; Enforces POSIX lstat `regular-non-symlink-file?` to defeat cache symlink poisoning.
(def (load-verification-cache cache-file (pub-or-trust-store #f))
  (if (and cache-file (regular-non-symlink-file? cache-file))
    (let* ((cache-sha (sha256-of-file cache-file))
           (vkey (verifier-memo-fingerprint pub-or-trust-store))
           (memo-key (list cache-file cache-sha vkey))
           (memo-hit (hash-get *verified-cache-memo* memo-key)))
      (if memo-hit
        (apply values memo-hit)
        (let* ((by-step (make-hash-table))
               (doc (read-json-file-safe cache-file))
               (entries (and (hash-table? doc) (hash-get doc "entries")))
               (w-rows '())
               (i-rows '())
               (tc-rows '())
               (attested '())
               (issued-alist '()))
          (when (hash-table? entries)
            (hash-for-each
              (lambda (step-str rec)
                (when (and (string? step-str)
                           (hash-table? rec)
                           (valid-string-map-or-absent? rec "inputDigests"))
                  (let* ((obl (str-or-empty (hash-get rec "obligation")))
                         (meth (str-or-empty (hash-get rec "method")))
                         (ck (str-or-empty (hash-get rec "claimKind")))
                         (out (str-or-empty (hash-get rec "outcome")))
                         (det (str-or-empty (hash-get rec "detail")))
                         (tc (hash-get rec "toolchainFingerprint"))
                         (issued (hash-get rec "issuedAtEpoch"))
                         (kid (hash-get rec "keyId"))
                         (sig (hash-get rec "signature"))
                         (digs (hash-get rec "inputDigests"))
                         (dig-pairs (hash->string-alist digs))
                         (pub-key (and pub-or-trust-store
                                       (resolve-trusted-pub-key pub-or-trust-store kid))))
                    (hash-put! by-step step-str rec)
                    (set! w-rows (cons (list step-str obl meth ck out det) w-rows))
                    (set! issued-alist (cons (cons step-str issued) issued-alist))
                    (for-each (lambda (p) (set! i-rows (cons (list step-str (car p) (cdr p)) i-rows)))
                              dig-pairs)
                    (when (string? tc)
                      (set! tc-rows (cons (list step-str tc) tc-rows)))
                    (when (and pub-key (string? tc) (string? sig))
                      (let ((canonical
                             (canonical-witness-signing-payload
                               step-str obl meth ck out det tc dig-pairs
                               (if (exact-integer? issued) (number->string issued) ""))))
                        (when (ed25519-verify-string pub-key canonical sig)
                          (set! attested (cons step-str attested))))))))
              entries))
          (let ((result (list (reverse w-rows) (reverse i-rows) (reverse tc-rows)
                              (reverse attested) (reverse issued-alist) by-step)))
            (hash-put! *verified-cache-memo* memo-key result)
            (apply values result)))))
    (values '() '() '() '() '() (make-hash-table))))

(def (save-verification-cache!
       cache-file
       evidence-records
       input-digest-rows
       prev-by-step
       (toolchain-rows '())
       (keypair #f)
       (reused-steps '())
       (now-epoch (current-unix-epoch-seconds)))
  (assert-safe-statement-output-path! cache-file)
  (def entries (make-hash-table))
  (hash-for-each (lambda (k v) (hash-put! entries k v)) prev-by-step)
  (def digs-by-step (make-hash-table))
  (for-each
    (lambda (row)
      (def st (car row))
      (def k (cadr row))
      (def d (caddr row))
      (let ((sub (or (hash-get digs-by-step st) (make-hash-table))))
        (hash-put! sub k d)
        (hash-put! digs-by-step st sub)))
    input-digest-rows)
  (def tc-by-step (make-hash-table))
  (for-each (lambda (row) (hash-put! tc-by-step (car row) (cadr row))) toolchain-rows)
  (for-each
    (lambda (ev)
      (when (eq? (.get ev outcome) 'pass)
        (let ((st (symbol->string (.get ev step))))
          (unless (and (member st reused-steps) (hash-key? prev-by-step st))
            (let* ((obl (symbol->string (.get ev obligation)))
                   (meth (symbol->string (.get ev method)))
                   (ck (symbol->string (.get ev claim-kind)))
                   (det (.get ev detail))
                   (tc (or (hash-get tc-by-step st) ""))
                   (digs (or (hash-get digs-by-step st) (make-hash-table)))
                   (dig-pairs (hash->string-alist digs))
                   (entry
                     (hash ("obligation" obl)
                           ("method" meth)
                           ("claimKind" ck)
                           ("outcome" "pass")
                           ("detail" det)
                           ("issuedAtEpoch" now-epoch)
                           ("toolchainFingerprint" tc)
                           ("inputDigests" digs))))
              (when keypair
                (let* ((canonical
                        (canonical-witness-signing-payload
                          st obl meth ck "pass" det tc dig-pairs (number->string now-epoch)))
                       (sig (ed25519-sign-string (.get keypair private-key) canonical)))
                  (hash-put! entry "keyId" (.get keypair key-id))
                  (hash-put! entry "signature" sig)))
              (hash-put! entries st entry))))))
    evidence-records)
  (def doc
    (hash ("schema" "deterministic-engineering.verification-cache.v2")
          ("entries" entries)))
  (when keypair
    (hash-put! doc "attestation"
      (hash ("algorithm" "Ed25519")
            ("keyId" (.get keypair key-id))
            ("publicKeyPath" (.get keypair public-key)))))
  (write-json-file-atomic! cache-file doc))

(def (verify-verification-report-attestation report-path (override-pub-key #f))
  (and (regular-non-symlink-file? report-path)
       (let* ((doc (read-json-file-safe report-path))
              (att (and (hash-table? doc) (hash-get doc "attestation")))
              (admitted-raw (and (hash-table? doc)
                                 (if (hash-key? doc "verificationAdmitted")
                                   (hash-get doc "verificationAdmitted")
                                   '())))
              (ev-raw (and (hash-table? doc)
                           (if (hash-key? doc "evidence")
                             (hash-get doc "evidence")
                             '()))))
         (and (hash-table? doc)
              (member (hash-get doc "schema")
                      '("deterministic-engineering.multi-method-verification-report.v2"
                        "deterministic-engineering.multi-method-report.v2"))
              (hash-table? att)
              (equal? (hash-get att "algorithm") "Ed25519")
              (list? admitted-raw)
              (andmap (lambda (r) (or (string? r) (and (pair? r) (string? (car r))))) admitted-raw)
              (list? ev-raw)
              (andmap hash-table? ev-raw)
              (valid-string-map-or-absent? doc "toolchainFingerprints")
              (let* ((pub (or override-pub-key (hash-get att "publicKeyPath")))
                     (sig (hash-get att "signature"))
                     (expected-kid (hash-get att "keyId"))
                     (expected-sha (hash-get att "payloadSha256"))
                     (actual-kid (pub-pem->key-id pub))
                     (admitted-flat (map (lambda (r) (if (pair? r) (car r) r)) admitted-raw))
                     (ev-rows
                       (map (lambda (e)
                              (list (str-or-empty (hash-get e "step"))
                                    (str-or-empty (hash-get e "obligation"))
                                    (str-or-empty (hash-get e "method"))
                                    (str-or-empty (hash-get e "claimKind"))
                                    (str-or-empty (hash-get e "outcome"))
                                    (str-or-empty (hash-get e "detail"))))
                            ev-raw))
                     (tc-pairs (hash->string-alist (hash-get doc "toolchainFingerprints")))
                     (canonical
                       (canonical-report-signing-payload
                         (str-or-empty (hash-get doc "subject"))
                         (str-or-empty (hash-get doc "requestId"))
                         (str-or-empty (hash-get doc "replayStatus"))
                         (eq? (hash-get doc "replayValid") #t)
                         admitted-flat
                         ev-rows
                         tc-pairs))
                     (actual-sha (sha256-of-string canonical)))
                (and (string? expected-kid)
                     (string? expected-sha)
                     (string? sig)
                     (equal? actual-kid expected-kid)
                     (equal? actual-sha expected-sha)
                     (ed25519-verify-string pub canonical sig)))))))

(def (verify-report-with-pinned-key report-path trusted-pub-key)
  (and (pub-pem->key-id trusted-pub-key)
       (verify-verification-report-attestation report-path trusted-pub-key)
       (let ((doc (read-json-file-safe report-path)))
         (and (hash-table? doc)
              (eq? (hash-get doc "replayValid") #t)
              (equal? (hash-get doc "mrFindings") '())
              (equal? (hash-get doc "mrOpenPremises") '())
              (equal? (hash-get doc "erFindings") '())
              (list? (hash-get doc "verificationAdmitted"))
              (pair? (hash-get doc "verificationAdmitted"))))))

(def (write-ed25519-trust-store-json trust-store out-path inline-pem?: (inline-pem? #f))
  (def keys-ht (make-hash-table))
  (for-each
    (lambda (pair)
      (def val (cdr pair))
      (hash-put! keys-ht (car pair)
        (if (and inline-pem? (string? val) (not (inline-pem-string? val)))
          (begin
            (unless (regular-non-symlink-file? val)
              (error "Refusing to inline symlinked or non-regular public key PEM" val))
            (call-with-input-file val read-all-as-string))
          val)))
    (.get trust-store trusted-keys))
  (def doc
    (hash ("schema" "de.attestation.ed25519-trust-store.v1")
          ("trustedKeys" keys-ht)
          ("revokedKeyIds" (.get trust-store revoked-key-ids))))
  (write-json-file-atomic! out-path doc))

(def (load-ed25519-trust-store-json trust-store-path)
  (def tp (load-trust-store-json-lite trust-store-path))
  (make-ed25519-trust-store (map cdr (trust-pair-trusted tp)) (trust-pair-revoked tp)))

(def (verify-report-with-trust-store report-path trust-store)
  (and (regular-non-symlink-file? report-path)
       (object? trust-store)
       (let* ((doc (read-json-file-safe report-path))
              (att (and (hash-table? doc) (hash-get doc "attestation")))
              (kid (and (hash-table? att) (hash-get att "keyId")))
              (admitted-pub (trust-store-key-admitted? trust-store kid)))
         (and admitted-pub
              (verify-report-with-pinned-key report-path admitted-pub)))))

(def (verify-fleet-report-with-trust-store fleet-report-path trust-store)
  (and (regular-non-symlink-file? fleet-report-path)
       (object? trust-store)
       (let* ((doc (read-json-file-safe fleet-report-path))
              (att (and (hash-table? doc) (hash-get doc "attestation")))
              (subjects (and (hash-table? doc) (hash-get doc "subjects")))
              (kid (and (hash-table? att) (hash-get att "keyId")))
              (fleet-pub (trust-store-key-admitted? trust-store kid)))
         (and (hash-table? doc)
              (equal? (hash-get doc "schema")
                      "deterministic-engineering.multi-method-fleet-report.v1")
              (eq? (hash-get doc "allAdmitted") #t)
              fleet-pub
              (list? subjects)
              (pair? subjects)
              (andmap hash-table? subjects)
              (equal? (hash-get att "algorithm") "Ed25519")
              (let* ((expected-sha (hash-get att "payloadSha256"))
                     (sig (hash-get att "signature"))
                     (fleet-dir (path-directory fleet-report-path))
                     (seen-keys (make-hash-table))
                     (seen-rels (make-hash-table))
                     (entries
                       (map (lambda (s)
                              (list (str-or-empty (hash-get s "subjectKey"))
                                    (str-or-empty (hash-get s "subjectId"))
                                    (str-or-empty (hash-get s "reportPayloadSha256"))
                                    (eq? (hash-get s "replayValid") #t)
                                    (eq? (hash-get s "admitted") #t)))
                            subjects))
                     (canonical
                       (canonical-fleet-signing-payload
                         (str-or-empty (hash-get doc "fleetId"))
                         (str-or-empty (hash-get doc "sysmlSha256"))
                         entries))
                     (actual-sha (sha256-of-string canonical)))
                (and (string? expected-sha)
                     (string? sig)
                     (equal? actual-sha expected-sha)
                     (ed25519-verify-string fleet-pub canonical sig)
                     (andmap
                       (lambda (s)
                         (let* ((skey (hash-get s "subjectKey"))
                                (sid (hash-get s "subjectId"))
                                (rel-path (hash-get s "reportRelativePath"))
                                (child-path (and (string? rel-path)
                                                 (resolve-contained-child-report-path fleet-dir rel-path)))
                                (expected-child-sha (hash-get s "reportPayloadSha256")))
                           (and (string? skey) (> (string-length skey) 0)
                                (string? sid) (> (string-length sid) 0)
                                (not (hash-key? seen-keys skey))
                                (not (hash-key? seen-rels rel-path))
                                (begin
                                  (hash-put! seen-keys skey #t)
                                  (hash-put! seen-rels rel-path #t)
                                  #t)
                                (eq? (hash-get s "replayValid") #t)
                                (eq? (hash-get s "admitted") #t)
                                child-path
                                (verify-report-with-trust-store child-path trust-store)
                                (let* ((cdoc (read-json-file-safe child-path))
                                       (catt (and (hash-table? cdoc) (hash-get cdoc "attestation"))))
                                  (and (hash-table? catt)
                                       (equal? (hash-get cdoc "subject") sid)
                                       (equal? (hash-get catt "payloadSha256") expected-child-sha))))))
                       subjects)))))))

(def (verify-fleet-report-with-pinned-key fleet-report-path trusted-pub-key)
  (and (pub-pem->key-id trusted-pub-key)
       (verify-fleet-report-with-trust-store
         fleet-report-path
         (make-ed25519-trust-store (list trusted-pub-key)))))
