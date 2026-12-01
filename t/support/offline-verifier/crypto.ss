;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Offline Attestation Verifier — Crypto, POSIX lstat Containment & Trust Store (10.154).
;;; Uses Gerbil stdlib `:std/io/tempfile` (`call-with-temporary-directory`, 128-bit CSPRNG)
;;; to eliminate predictable `/tmp` CWE-377 symlink TOCTOU races.
(import
  :std/crypto/digest
  :std/encoding/base64
  :std/encoding/hex
  :std/encoding/json
  (only-in :std/io/tempfile call-with-temporary-directory)
  :std/misc/ports
  :deterministic-engineering/library/verification-flow/attestation)
(export
  sha256-file
  sha256-str
  regular-non-symlink-file?
  write-bytes-file
  hash->string-alist
  resolve-contained-child-report-path
  inline-pem-string?
  ed25519-sign-raw
  ed25519-verify-raw
  resolve-trusted-pem-path
  assert-safe-statement-output-path!
  trust-pair-trusted
  trust-pair-revoked
  trust-pair-key-roles
  collect-verified-roles
  load-trust-store-json-lite
  export-trust-bundle-offline)

(def (sha256-file path)
  (hex-encode (sha256 (call-with-input-file path read-all-as-u8vector))))

(def (sha256-str text)
  (hex-encode (sha256 (string->utf8 text))))

(def (regular-non-symlink-file? path)
  (and (string? path)
       (> (string-length path) 0)
       (eq? (with-catch (lambda (_) #f)
              (lambda () (file-info-type (file-info path #f))))
            'regular)))

(def (write-bytes-file path vec)
  (call-with-output-file path
    (lambda (port)
      (write-subu8vector vec 0 (u8vector-length vec) port))))

(def (hash->string-alist ht)
  (def acc '())
  (when (hash-table? ht)
    (hash-for-each (lambda (k v) (set! acc (cons (cons k v) acc))) ht))
  acc)

;; Native POSIX lstat() segment-by-segment containment check:
;; Rejects lexical traversal (`safe-relative-child-path?`) AND any symbolic link
;; along intermediate directories OR the leaf report file itself.
(def (resolve-contained-child-report-path fleet-dir rel)
  (and (safe-relative-child-path? rel)
       (let loop ((segs (string-split rel #\/)) (acc fleet-dir))
         (if (null? segs)
           #f
           (let* ((seg (car segs))
                  (rest (cdr segs))
                  (cur (path-expand seg acc))
                  (ftype (with-catch (lambda (_) #f)
                           (lambda () (file-info-type (file-info cur #f))))))
             (if (null? rest)
               (and (eq? ftype 'regular) cur)
               (and (eq? ftype 'directory) (loop rest cur))))))))

(def (inline-pem-string? val)
  (and (string? val)
       (string-prefix? "-----BEGIN PUBLIC KEY-----" val)))

;; Uses Gerbil stdlib `:std/io/tempfile` (`call-with-temporary-directory`, 128-bit CSPRNG)
;; instead of predictable `/tmp` filenames, eliminating CWE-377 symlink TOCTOU races.
(def (ed25519-sign-raw priv-pem-path payload-str)
  (call-with-temporary-directory "de-ed25519-sign-"
    (lambda (tdir)
      (let ((msg-path (path-expand "msg.bin" tdir))
            (sig-path (path-expand "sig.bin" tdir)))
        (write-bytes-file msg-path (string->utf8 payload-str))
        (let* ((proc (open-process
                       (list path: "openssl"
                             arguments: (list "pkeyutl" "-sign" "-rawin"
                                              "-inkey" priv-pem-path
                                              "-in" msg-path
                                              "-out" sig-path)
                             stdin-redirection: #f
                             stdout-redirection: #t
                             stderr-redirection: #t)))
               (_out (read-all-as-string proc))
               (status (process-status proc)))
          (close-port proc)
          (unless (= status 0)
            (error "Ed25519 signing failed" priv-pem-path))
          (base64-encode (call-with-input-file sig-path read-all-as-u8vector)))))))

(def (ed25519-verify-raw pub-pem payload-str sig-b64)
  (def is-inline? (inline-pem-string? pub-pem))
  (if (and (string? pub-pem)
           (or is-inline? (regular-non-symlink-file? pub-pem))
           (string? sig-b64)
           (> (string-length sig-b64) 0)
           (= (modulo (string-length sig-b64) 4) 0))
    (let ((sig-bytes (with-catch (lambda (_) #f) (lambda () (base64-decode sig-b64)))))
      ;; Strictly enforce canonical Base64 and exact 64-byte raw Ed25519 signature length
      ;; (rejects malformed/padded Base64 and non-Ed25519 algorithms like RSA/Ed448).
      (if (and (u8vector? sig-bytes)
               (= (u8vector-length sig-bytes) 64)
               (equal? (base64-encode sig-bytes) sig-b64))
        (call-with-temporary-directory "de-ed25519-verify-"
          (lambda (tdir)
            (let* ((msg-path (path-expand "msg.bin" tdir))
                   (sig-path (path-expand "sig.bin" tdir))
                   (tmp-pub-path (and is-inline? (path-expand "pub.pem" tdir)))
                   (inkey-path (or tmp-pub-path pub-pem)))
              (write-bytes-file msg-path (string->utf8 payload-str))
              (write-bytes-file sig-path sig-bytes)
              (when tmp-pub-path
                (write-bytes-file tmp-pub-path (string->utf8 pub-pem)))
              (let* ((proc (open-process
                             (list path: "openssl"
                                   arguments: (list "pkeyutl" "-verify" "-rawin" "-pubin"
                                                    "-inkey" inkey-path
                                                    "-sigfile" sig-path
                                                    "-in" msg-path)
                                   stdin-redirection: #f
                                   stdout-redirection: #t
                                   stderr-redirection: #t)))
                     (_out (read-all-as-string proc))
                     (status (process-status proc)))
                (close-port proc)
                (= status 0)))))
        #f))
    #f))

(def (resolve-trusted-pem-path base-dir raw-path)
  (unless (and (string? raw-path) (> (string-length raw-path) 0))
    (error "Invalid trusted public key path" raw-path))
  (if (char=? (string-ref raw-path 0) #\/)
    (let ((ftype (with-catch (lambda (_) #f)
                   (lambda () (file-info-type (file-info raw-path #f))))))
      (unless (eq? ftype 'regular)
        (error "Trusted public key must be an existing regular non-symlink file" raw-path))
      raw-path)
    (let ((contained (resolve-contained-child-report-path base-dir raw-path)))
      (unless contained
        (error "Relative trusted public key path rejected (missing, traversal, or symlink)"
               raw-path base-dir))
      contained)))

;; Fail-closed safe writer for `--emit-statement` / `--cosign` / `--sign-policy`:
;; Rejects symlink targets and symlinked parent directories (preserving macOS `/tmp` & `/var`).
(def (assert-safe-statement-output-path! out-path)
  (unless (and (string? out-path) (> (string-length out-path) 0))
    (error "Invalid output path" out-path))
  (let ((leaf-type (with-catch (lambda (_) #f)
                     (lambda () (file-info-type (file-info out-path #f))))))
    (when (and leaf-type (not (eq? leaf-type 'regular)))
      (error "Refusing to write to symlink or non-regular path" out-path)))
  (let* ((raw-parent (path-directory out-path))
         (parent (if (and (> (string-length raw-parent) 1)
                          (char=? (string-ref raw-parent (- (string-length raw-parent) 1)) #\/))
                   (substring raw-parent 0 (- (string-length raw-parent) 1))
                   raw-parent)))
    (when (and (> (string-length parent) 0)
               (not (member parent '("/" "/tmp" "/var"))))
      (let ((ptype (with-catch (lambda (_) #f)
                     (lambda () (file-info-type (file-info parent #f))))))
        (when (and ptype (not (eq? ptype 'directory)))
          (error "Refusing to write inside symlinked or non-directory parent"
                 parent))))))

(def (trust-pair-trusted tp) (car tp))
(def (trust-pair-revoked tp)
  (if (and (pair? (cdr tp)) (pair? (cddr tp)) (hash-table? (caddr tp)))
    (cadr tp)
    (cdr tp)))
(def (trust-pair-key-roles tp)
  (if (and (pair? (cdr tp)) (pair? (cddr tp)) (hash-table? (caddr tp)))
    (caddr tp)
    (make-hash-table)))

(def (collect-verified-roles verified-kids key-roles-ht)
  (def roles '())
  (when (hash-table? key-roles-ht)
    (for-each
      (lambda (kid)
        (for-each
          (lambda (r)
            (when (and (string? r) (> (string-length r) 0) (not (member r roles)))
              (set! roles (cons r roles))))
          (or (hash-get key-roles-ht kid) '())))
      verified-kids))
  (sort-by roles string<?))

;; Returns `(list trusted-keys-alist revoked-key-ids-list key-roles-hash)` after validating schema,
;; non-symlink regular PEM files, keyId SHA-256 anti-spoofing, and optional `keyRoles` bindings.
(def (load-trust-store-json-lite store-path)
  (unless (regular-non-symlink-file? store-path)
    (error "Ed25519 trust store must be an existing regular non-symlink file" store-path))
  (def base-dir (path-directory store-path))
  (def doc (call-with-input-file store-path (cut read-json <> object-as-hash: #t)))
  (unless (and (hash-table? doc)
               (equal? (hash-get doc "schema") "de.attestation.ed25519-trust-store.v1"))
    (error "Invalid Ed25519 trust store schema" store-path))
  (def keys-ht (hash-get doc "trustedKeys"))
  (unless (hash-table? keys-ht)
    (error "Ed25519 trust store missing trustedKeys map" store-path))
  (def trusted '())
  (hash-for-each
    (lambda (declared-kid raw-val)
      (unless (and (string? declared-kid) (string? raw-val))
        (error "Invalid trustedKeys entry" declared-kid raw-val))
      (if (inline-pem-string? raw-val)
        (let ((actual-kid (substring (sha256-str raw-val) 0 16)))
          (unless (equal? actual-kid declared-kid)
            (error "Inline trusted public keyId mismatch (possible spoofing)"
                   declared-kid actual-kid))
          (set! trusted (cons (cons declared-kid raw-val) trusted)))
        (let* ((resolved (resolve-trusted-pem-path base-dir raw-val))
               (actual-kid (substring (sha256-file resolved) 0 16)))
          (unless (equal? actual-kid declared-kid)
            (error "Trusted public keyId mismatch (possible spoofing)"
                   declared-kid actual-kid resolved))
          (set! trusted (cons (cons declared-kid resolved) trusted)))))
    keys-ht)
  (def revoked (filter string? (or (hash-get doc "revokedKeyIds") '())))
  (def roles-ht (make-hash-table))
  (let ((raw-roles (hash-get doc "keyRoles")))
    (when raw-roles
      (unless (hash-table? raw-roles)
        (error "Ed25519 trust store keyRoles must be a JSON object" store-path))
      (hash-for-each
        (lambda (kid rlist)
          (unless (and (string? kid) (hash-key? keys-ht kid))
            (error "keyRoles references unknown keyId not in trustedKeys" kid))
          (unless (list? rlist)
            (error "keyRoles value must be a list of non-empty role strings" kid))
          (let ((clean '()))
            (for-each
              (lambda (r)
                (unless (and (string? r) (> (string-length r) 0))
                  (error "Invalid empty or non-string role in keyRoles" kid r))
                (unless (member r clean) (set! clean (cons r clean))))
              rlist)
            (hash-put! roles-ht kid (sort-by clean string<?))))
        raw-roles)))
  (list (reverse trusted) revoked roles-ht))

;; Air-gapped single-file Inline-PEM Trust Bundle exporter.
(def (export-trust-bundle-offline out-path pub-paths (revoked-key-ids '()) (role-bindings '()))
  (unless (and (string? out-path) (> (string-length out-path) 0))
    (error "Invalid output trust bundle path" out-path))
  (unless (pair? pub-paths)
    (error "At least one public key PEM path is required to export a trust bundle"))
  (def cwd (current-directory))
  (def keys-ht (make-hash-table))
  (def all-kids '())
  (for-each
    (lambda (raw-path)
      (let* ((resolved (resolve-trusted-pem-path cwd raw-path))
             (pem-str (call-with-input-file resolved read-all-as-string)))
        (unless (inline-pem-string? pem-str)
          (error "Refusing to bundle non-public-key PEM (private keys and malformed PEMs are rejected)"
                 raw-path))
        (let ((kid (substring (sha256-str pem-str) 0 16)))
          (hash-put! keys-ht kid pem-str)
          (unless (member kid all-kids)
            (set! all-kids (cons kid all-kids))))))
    pub-paths)
  (def revoked-clean
    (let ((acc '()))
      (for-each
        (lambda (r)
          (unless (and (string? r) (> (string-length r) 0))
            (error "Invalid --revoke keyId" r))
          (unless (member r acc) (set! acc (cons r acc))))
        revoked-key-ids)
      (sort-by acc string<?)))
  (def active
    (sort-by (filter (lambda (kid) (not (member kid revoked-clean))) all-kids) string<?))
  (unless (pair? active)
    (error "Refusing to export trust bundle with zero active unrevoked keys"
           revoked-clean))
  (def roles-ht (make-hash-table))
  (for-each
    (lambda (rb)
      (let ((kid (car rb))
            (role (cdr rb)))
        (unless (and (string? kid) (hash-key? keys-ht kid))
          (error "Refusing to assign role to unknown keyId not in exported bundle" kid role))
        (unless (and (string? role) (> (string-length role) 0))
          (error "Invalid empty role name" kid role))
        (let ((prev (or (hash-get roles-ht kid) '())))
          (unless (member role prev)
            (hash-put! roles-ht kid (sort-by (cons role prev) string<?))))))
    role-bindings)
  (def parent-dir (path-directory out-path))
  (when (and (> (string-length parent-dir) 0) (not (file-exists? parent-dir)))
    (create-directory* parent-dir))
  (def doc
    (hash ("schema" "de.attestation.ed25519-trust-store.v1")
          ("trustedKeys" keys-ht)
          ("revokedKeyIds" revoked-clean)))
  (when (> (hash-length roles-ht) 0)
    (hash-put! doc "keyRoles" roles-ht))
  (call-with-output-file out-path
    (lambda (port)
      (write-json port doc)
      (newline port)))
  (cons active revoked-clean))
