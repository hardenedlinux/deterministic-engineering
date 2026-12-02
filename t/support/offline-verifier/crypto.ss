;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Offline Attestation Verifier — Native `:std/crypto/pkey` Ed25519, POSIX lstat Containment & Trust Store (10.154).
;;; Uses Gerbil 0.19 native stdlib `:std/crypto/pkey` (in-process libcrypto EVP_PKEY_ED25519)
;;; with strict RFC 8410 SPKI/PKCS#8 DER validation — ZERO `openssl` CLI forks, ZERO temp files,
;;; and automatic rejection of non-Ed25519 (RSA/EC/Ed448) key injection at DER parse time.
(import
  :std/crypto/digest
  :std/crypto/random
  :std/crypto/pkey
  :std/encoding/base64
  :std/encoding/hex
  :std/encoding/json
  :std/misc/ports
  :std/string/misc
  :deterministic-engineering/library/verification-flow/attestation)
(export
  sha256-file
  sha256-str
  regular-non-symlink-file?
  write-bytes-file
  hash->string-alist
  resolve-contained-child-report-path
  inline-pem-string?
  ed25519-public-pem->pkey
  ed25519-private-pem->pkey
  generate-ed25519-pem-pair!
  ed25519-sign-raw
  ed25519-verify-raw
  resolve-trusted-pem-path
  assert-safe-statement-output-path!
  assert-fresh-non-symlink-dir-path!
  write-json-file-atomic!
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

(def +ed25519-spki-der-prefix+
  (u8vector #x30 #x2a #x30 #x05 #x06 #x03 #x2b #x65 #x70 #x03 #x21 #x00))

(def +ed25519-pkcs8-der-prefix+
  (u8vector #x30 #x2e #x02 #x01 #x00 #x30 #x05 #x06 #x03 #x2b #x65 #x70 #x04 #x22 #x04 #x20))

(def (u8vector-prefix=? vec pref)
  (let ((n (u8vector-length pref)))
    (and (>= (u8vector-length vec) n)
         (let loop ((i 0))
           (or (= i n)
               (and (= (u8vector-ref vec i) (u8vector-ref pref i))
                    (loop (+ i 1))))))))

(def (pem-text->der pem-text header footer)
  (and (string? pem-text)
       (let* ((lines (filter (lambda (l) (> (string-length l) 0))
                             (map string-trim (string-split pem-text #\newline)))))
         (and (>= (length lines) 3)
              (equal? (car lines) header)
              (equal? (car (reverse lines)) footer)
              (let* ((body-lines (reverse (cdr (reverse (cdr lines)))))
                     (body (apply string-append body-lines)))
                (and (not (ormap (lambda (l) (string-prefix? "-----" l)) body-lines))
                     (with-catch (lambda (_) #f) (lambda () (base64-decode body)))))))))

;; Strict RFC 8410 Ed25519 SPKI DER parser (exact 44 bytes: 12-byte OID 1.3.101.112 header + 32-byte key).
;; Automatically rejects RSA, EC, Ed448, X25519, or malformed PEMs without spawning any subprocess.
(def (ed25519-public-pem->pkey pub-pem)
  (let ((text (cond
               ((inline-pem-string? pub-pem) pub-pem)
               ((regular-non-symlink-file? pub-pem)
                (with-catch (lambda (_) #f)
                  (lambda () (call-with-input-file pub-pem read-all-as-string))))
               (else #f))))
    (let ((der (and text (pem-text->der text "-----BEGIN PUBLIC KEY-----" "-----END PUBLIC KEY-----"))))
      (and (u8vector? der)
           (= (u8vector-length der) 44)
           (u8vector-prefix=? der +ed25519-spki-der-prefix+)
           (with-catch (lambda (_) #f)
             (lambda () (bytes->ed25519-public-key (subu8vector der 12 44))))))))

;; Strict RFC 8410 Ed25519 PKCS#8 DER parser (exact 48 bytes: 16-byte header + 32-byte seed).
(def (ed25519-private-pem->pkey priv-pem-path)
  (and (regular-non-symlink-file? priv-pem-path)
       (let* ((text (with-catch (lambda (_) #f)
                      (lambda () (call-with-input-file priv-pem-path read-all-as-string))))
              (der (and text (pem-text->der text "-----BEGIN PRIVATE KEY-----" "-----END PRIVATE KEY-----"))))
         (and (u8vector? der)
              (= (u8vector-length der) 48)
              (u8vector-prefix=? der +ed25519-pkcs8-der-prefix+)
              (with-catch (lambda (_) #f)
                (lambda () (bytes->ed25519-private-key (subu8vector der 16 48))))))))

;; Pure in-process Ed25519 PEM keypair generation via Gerbil `:std/crypto/pkey` with atomic `0600` private key mode.
(def (generate-ed25519-pem-pair! priv-path pub-path)
  (let* ((priv-key (generate-ed25519-key))
         (priv-raw (private-key->private-bytes priv-key))
         (pub-raw (private-key->public-bytes priv-key))
         (priv-der (u8vector-append +ed25519-pkcs8-der-prefix+ priv-raw))
         (pub-der (u8vector-append +ed25519-spki-der-prefix+ pub-raw))
         (priv-pem (string-append "-----BEGIN PRIVATE KEY-----\n"
                                  (base64-encode priv-der)
                                  "\n-----END PRIVATE KEY-----\n"))
         (pub-pem (string-append "-----BEGIN PUBLIC KEY-----\n"
                                 (base64-encode pub-der)
                                 "\n-----END PUBLIC KEY-----\n")))
    (call-with-output-file (list path: priv-path permissions: #o600 create: 'maybe truncate: #t)
      (lambda (p) (display priv-pem p)))
    (call-with-output-file (list path: pub-path permissions: #o644 create: 'maybe truncate: #t)
      (lambda (p) (display pub-pem p)))
    (list priv-path pub-path)))

;; In-process Ed25519 signing via Gerbil `:std/crypto/pkey` (ZERO `openssl` forks, ZERO temp files).
(def (ed25519-sign-raw priv-pem-path payload-str)
  (let ((pkey (ed25519-private-pem->pkey priv-pem-path)))
    (unless pkey
      (error "Ed25519 signing failed: invalid or non-Ed25519 private key PEM" priv-pem-path))
    (base64-encode (digest-sign! pkey (string->utf8 payload-str)))))

;; In-process Ed25519 verification via Gerbil `:std/crypto/pkey` (ZERO `openssl` forks, ZERO temp files).
;; Strictly enforces canonical Base64, exact 64-byte signature, and RFC 8410 Ed25519 SPKI key type.
(def (ed25519-verify-raw pub-pem payload-str sig-b64)
  (if (and (string? pub-pem)
           (string? sig-b64)
           (> (string-length sig-b64) 0)
           (= (modulo (string-length sig-b64) 4) 0))
    (let ((sig-bytes (with-catch (lambda (_) #f) (lambda () (base64-decode sig-b64))))
          (pkey (ed25519-public-pem->pkey pub-pem)))
      (and pkey
           (u8vector? sig-bytes)
           (= (u8vector-length sig-bytes) 64)
           (equal? (base64-encode sig-bytes) sig-b64)
           (with-catch (lambda (_) #f)
             (lambda () (digest-verify! pkey (string->utf8 payload-str) sig-bytes)))))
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

;; Fail-closed check for fresh output directories: uses POSIX lstat (`file-info path #f`)
;; so BOTH existing paths AND dangling symlinks are rejected (defeating `file-exists?` stat bypass).
(def (assert-fresh-non-symlink-dir-path! dir-path (label "fresh output directory required"))
  (unless (and (string? dir-path) (> (string-length dir-path) 0))
    (error "Invalid output directory path" dir-path))
  (let ((ltype (with-catch (lambda (_) #f)
                 (lambda () (file-info-type (file-info dir-path #f))))))
    (when ltype
      (error label dir-path ltype)))
  (let* ((raw-parent (path-directory dir-path))
         (parent (if (and (> (string-length raw-parent) 1)
                          (char=? (string-ref raw-parent (- (string-length raw-parent) 1)) #\/))
                   (substring raw-parent 0 (- (string-length raw-parent) 1))
                   raw-parent)))
    (when (and (> (string-length parent) 0)
               (not (member parent '("/" "/tmp" "/var"))))
      (let ((ptype (with-catch (lambda (_) #f)
                     (lambda () (file-info-type (file-info parent #f))))))
        (when (and ptype (not (eq? ptype 'directory)))
          (error "Refusing to create directory inside symlinked or non-directory parent"
                 parent))))))

;; Atomic crash-safe JSON file writer: refuses symlinks/non-regular targets, writes to a unique
;; sibling temporary file, and atomically renames into place.
(def (write-json-file-atomic! out-path doc)
  (assert-safe-statement-output-path! out-path)
  (let ((parent-dir (path-directory out-path)))
    (when (and (> (string-length parent-dir) 0) (not (file-exists? parent-dir)))
      (create-directory* parent-dir)))
  (let* ((nonce (hex-encode (random-bytes 8)))
         (tmp-path (string-append out-path ".tmp-" nonce)))
    (with-catch
      (lambda (e)
        (with-catch (lambda (_) #f) (lambda () (delete-file tmp-path)))
        (raise e))
      (lambda ()
        (call-with-output-file
          (list path: tmp-path create: 'maybe truncate: #t)
          (lambda (port)
            (write-json port doc)
            (newline port)))
        (rename-file tmp-path out-path)
        out-path))))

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
  (def revoked
    (if (hash-key? doc "revokedKeyIds")
      (let ((raw-rev (hash-get doc "revokedKeyIds")))
        (unless (list? raw-rev)
          (error "Ed25519 trust store revokedKeyIds must be a list of non-empty strings" store-path))
        (let ((clean '()))
          (for-each
            (lambda (r)
              (unless (and (string? r) (> (string-length r) 0))
                (error "Invalid empty or non-string entry in revokedKeyIds" store-path r))
              (unless (member r clean) (set! clean (cons r clean))))
            raw-rev)
          (reverse clean)))
      '()))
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
  (def doc
    (hash ("schema" "de.attestation.ed25519-trust-store.v1")
          ("trustedKeys" keys-ht)
          ("revokedKeyIds" revoked-clean)))
  (when (> (hash-length roles-ht) 0)
    (hash-put! doc "keyRoles" roles-ht))
  (write-json-file-atomic! out-path doc)
  (cons active revoked-clean))
