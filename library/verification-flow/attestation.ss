;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Zero-dependency pure canonical signing & Multi-Key Trust Store predicates (10.154).
;;; Imports NO Fun-Flow, NO ASCENT, NO POO, and performs ZERO I/O so both
;;; `library/verification-flow/func.ss` and ultra-lightweight air-gapped offline
;;; verifiers (`t/support/offline-attestation-verifier.ss`) share the exact same
;;; single source of truth with sub-second cold startup.
(import
  (only-in :std/string/misc string-trim string-subst string-any)
  (only-in :std/string/path path-simplify))
(export
  sym->str
  sort-by
  lex-string-list<?
  frame-canonical-kv
  canonical-witness-signing-payload
  canonical-report-signing-payload
  canonical-fleet-signing-payload
  dsse-v1-pae
  trust-store-alist-key-admitted?
  +forbidden-sod-role-pairs+
  forbidden-sod-role-collision?
  can-assign-distinct-keys-to-roles?
  safe-relative-child-path?
  canonicalize-repo-relative-path
  +fallback-governance-core-exact-paths+
  +fallback-governance-core-path-prefixes+
  governance-core-path-match?
  safe-identifier-token?
  posix-shell-quote
  witness-epoch-fresh?)

(def (sym->str x)
  (if (symbol? x) (symbol->string x) x))

(def (sort-by (lst : :list) (less? : :procedure))
  (define (insert x sorted)
    (cond
     ((null? sorted) (list x))
     ((less? x (car sorted)) (cons x sorted))
     (else (cons (car sorted) (insert x (cdr sorted))))))
  (let loop ((xs lst) (acc '()))
    (if (null? xs) acc (loop (cdr xs) (insert (car xs) acc)))))

;; Total lexicographic comparator over lists of strings (defeats tie-breaking divergence
;; between Scheme & JS when two canonical rows share the same leading key).
(def (lex-string-list<? (a : :list) (b : :list)) => :boolean
  (if (cond
       ((null? a) (pair? b))
       ((null? b) #f)
       ((string<? (car a) (car b)) #t)
       ((string<? (car b) (car a)) #f)
       (else (lex-string-list<? (cdr a) (cdr b))))
      #t
      #f))

;; Mutually exclusive AI/Human/Policy Role-SoD pairs (1-to-1 mirror of Core/AiGovernance.lean
;; and `FORBIDDEN_SOD_ROLE_PAIRS` in `t/harness/offline-attestation-verifier.ts`).
(def +forbidden-sod-role-pairs+
  '(("ai-agent" . "human-approver")
    ("ai-agent" . "policy-admin")
    ("human-approver" . "policy-admin")))

(def (forbidden-sod-role-collision? roles) => :boolean
  (if (and (list? roles)
           (ormap (lambda (pair)
                    (and (member (car pair) roles)
                         (member (cdr pair) roles)
                         #t))
                  +forbidden-sod-role-pairs+))
      #t
      #f))

;; Injective bipartite Role-SoD matcher: verifies every distinct required role is backed
;; by a DISTINCT verified cryptographic keyId (defeats single-key dual-role collusion).
;; `key-roles-lookup` is a procedure `(kid -> list-of-role-strings)`.
(def (can-assign-distinct-keys-to-roles? verified-kids (key-roles-lookup : :procedure) required-roles) => :boolean
  (if (and (list? verified-kids)
           (list? required-roles)
           (let ()
             (def unique-roles
               (let loop ((xs required-roles) (acc '()))
                 (cond
                  ((null? xs) (reverse acc))
                  ((member (car xs) acc) (loop (cdr xs) acc))
                  (else (loop (cdr xs) (cons (car xs) acc))))))
             (cond
              ((null? unique-roles) #t)
              ((< (length verified-kids) (length unique-roles)) #f)
              (else
               (let assign ((roles unique-roles) (used '()))
                 (if (null? roles)
                   #t
                   (let ((req (car roles)))
                     (let try-keys ((ks verified-kids))
                       (cond
                        ((null? ks) #f)
                        ((member (car ks) used) (try-keys (cdr ks)))
                        ((let ((kroles (key-roles-lookup (car ks))))
                           (and (list? kroles) (member req kroles)))
                         (if (assign (cdr roles) (cons (car ks) used))
                           #t
                           (try-keys (cdr ks))))
                        (else (try-keys (cdr ks))))))))))))
      #t
      #f))

;; Strict allowlist validator for module/identifier/theorem tokens passed to external tools:
;; non-empty, ASCII `[A-Za-z0-9._-]`, no leading `-` (blocks option injection), no `..`.
(def (safe-identifier-token? s) => :boolean
  (if (and (string? s)
           (> (string-length s) 0)
           (not (char=? (string-ref s 0) #\-))
           (not (let ((len (string-length s)))
                  (let loop ((i 0))
                    (cond
                     ((>= i len) #f)
                     ((and (< (+ i 1) len)
                           (char=? (string-ref s i) #\.)
                           (char=? (string-ref s (+ i 1)) #\.))
                      #t)
                     (else (loop (+ i 1)))))))
           (let ((len (string-length s)))
             (let loop ((i 0))
               (if (>= i len)
                 #t
                 (let ((c (string-ref s i)))
                   (and (or (and (char>=? c #\a) (char<=? c #\z))
                            (and (char>=? c #\A) (char<=? c #\Z))
                            (and (char>=? c #\0) (char<=? c #\9))
                            (char=? c #\_)
                            (char=? c #\.)
                            (char=? c #\-))
                        (loop (+ i 1))))))))
      #t
      #f))

;; Canonical POSIX single-quote shell escaper: wraps `s` in `'...'`, replacing any
;; embedded single quote with `'\''`, and fails closed on NUL bytes.
(def (posix-shell-quote s)
  (unless (string? s)
    (error "posix-shell-quote expects a string" s))
  (let ((len (string-length s)))
    (let loop ((i 0) (parts (list "'")))
      (if (>= i len)
        (apply string-append (reverse (cons "'" parts)))
        (let ((c (string-ref s i)))
          (when (char=? c #\nul)
            (error "Refusing to shell-quote string containing NUL byte"))
          (if (char=? c #\')
            (loop (+ i 1) (cons "'\\''" parts))
            (loop (+ i 1) (cons (string c) parts))))))))

(def (frame-canonical-kv k v) => :string
  (def ks (sym->str k))
  (def vs (sym->str v))
  (string-append ks "=" (number->string (string-length vs)) ":" vs "\n"))

;; Pure Multi-Key Trust Store admission predicate over plain alists:
;; Returns the pinned public-key material associated with `key-id` iff `key-id` is a
;; non-empty string, NOT present in `revoked-key-ids`, and appears UNICO/unambiguously
;; (exactly once) in `trusted-keys`; otherwise fails closed (`#f`).
(def (trust-store-alist-key-admitted? trusted-keys revoked-key-ids key-id)
  (and (string? key-id)
       (> (string-length key-id) 0)
       (list? trusted-keys)
       (list? revoked-key-ids)
       (not (member key-id revoked-key-ids))
       (let loop ((xs trusted-keys) (found #f) (seen? #f))
         (cond
          ((null? xs) (and seen? found))
          ((and (pair? (car xs)) (equal? (caar xs) key-id))
           (if seen?
             #f ;; Fail closed on duplicate key-id shadowing in trust store
             (loop (cdr xs) (cdar xs) #t)))
          (else (loop (cdr xs) found seen?))))))

;; Pure path-traversal containment predicate for 2-level Merkle Fleet child report paths:
;; Rejects empty paths, leading slashes (absolute paths), backslashes, NUL bytes,
;; empty segments (`//`), `.` segments, and `..` parent-traversal segments.
(def (safe-relative-child-path? rel) => :boolean
  (if (and (string? rel)
           (> (string-length rel) 0)
           (not (char=? (string-ref rel 0) #\/))
           (not (char=? (string-ref rel 0) #\\))
           (let ((len (string-length rel)))
             (let loop ((i 0))
               (cond
                ((>= i len) #t)
                ((or (char=? (string-ref rel i) #\\)
                     (char=? (string-ref rel i) #\nul))
                 #f)
                (else (loop (+ i 1))))))
           (let ((segs (string-split rel #\/)))
             (and (pair? segs)
                  (andmap
                    (lambda (seg)
                      (and (> (string-length seg) 0)
                           (not (equal? seg "."))
                           (not (equal? seg ".."))))
                    segs))))
      #t
      #f))

(def (windows-drive-prefix? (s : :string)) => :boolean
  (if (and (>= (string-length s) 2)
           (let ((c0 (string-ref s 0)))
             (and (or (and (char>=? c0 #\a) (char<=? c0 #\z))
                      (and (char>=? c0 #\A) (char<=? c0 #\Z)))
                  (char=? (string-ref s 1) #\:))))
      #t
      #f))

;; Pure canonical repo-relative POSIX path normalizer using native Gerbil 0.19 stdlib
;; (`:std/string/misc` + `:std/string/path`).
;; Resolves `.`, `..`, redundant `//`, and `\` separators; rejects (returns #f) any
;; non-string, empty, NUL-byte, absolute `/...`, Windows drive-letter `C:...`, or
;; parent-escaping `..` / `../...` path.
(def (canonicalize-repo-relative-path raw-path)
  (and (string? raw-path)
       (let ((trimmed (string-trim raw-path)))
         (and (> (string-length trimmed) 0)
              (not (string-any (lambda (ch) (char=? ch #\nul)) trimmed))
              (not (windows-drive-prefix? trimmed))
              (let ((slash-norm (string-subst trimmed "\\" "/")))
                (and (not (string-prefix? "/" slash-norm))
                     (let ((simp (path-simplify slash-norm)))
                       (and (> (string-length simp) 0)
                            (not (equal? simp "."))
                            (not (equal? simp ".."))
                            (not (string-prefix? "../" simp))
                            (not (string-prefix? "/" simp))
                            (not (windows-drive-prefix? simp))
                            simp))))))))

(def +fallback-governance-core-exact-paths+
  '("docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml"
    "packages/lean-models/DeterministicEngineering/Core/AiGovernance.lean"
    "packages/lean-models/DeterministicEngineering/Core/MetaGovernance.lean"
    "packages/lean-models/lakefile.lean"
    "packages/lean-models/lakefile.toml"
    ".github/workflows/multi-method-verification.yml"
    "Justfile"
    "t/harness/offline-attestation-verifier.ts"
    "t/harness/run-offline-verifier.sh"
    "t/harness/verify-framework.ts"
    "t/harness/funflow-exec.ss"
    "t/support/offline-attestation-verifier.ss"
    "t/support/verification-flow-runner.ss"))

(def +fallback-governance-core-path-prefixes+
  '("library/verification-flow/"
    "t/harness/offline-verifier/"
    "t/harness/verify-framework/"
    "t/harness/funflow-exec/"
    "t/support/offline-verifier/"
    "t/support/verification-flow/"))

;; Zero-POO pure AI Self-Modification Guard predicate shared by both `rules.ss` and
;; standalone compiled `de-offline-verifier` (keeps offline binary free of ASCENT/FunFlow/POO).
;; Case-insensitive and boundary-aware to defeat macOS/Windows case-alias bypasses
;; (e.g., `JUSTFILE`, `Library/Verification-Flow/ascent-rules.ss`, or bare directory `library/verification-flow`).
(def (strip-trailing-slashes (s : :string))
  (let loop ((end (string-length s)))
    (if (and (> end 0) (char=? (string-ref s (- end 1)) #\/))
      (loop (- end 1))
      (substring s 0 end))))

(def (governance-core-path-match? raw-path
       (exact-paths +fallback-governance-core-exact-paths+)
       (path-prefixes +fallback-governance-core-path-prefixes+)) => :boolean
  (def p (canonicalize-repo-relative-path raw-path))
  (if (not p)
    #f
    (let ((p-lc (string-downcase (strip-trailing-slashes p))))
      (if (or (ormap (lambda (ep)
                       (let ((ep-c (canonicalize-repo-relative-path ep)))
                         (and ep-c
                              (let ((ep-lc (string-downcase (strip-trailing-slashes ep-c))))
                                (or (equal? p-lc ep-lc)
                                    (string-prefix? (string-append ep-lc "/") p-lc))))))
                     exact-paths)
              (ormap (lambda (pref)
                       (let ((pref-c (canonicalize-repo-relative-path pref)))
                         (and pref-c
                              (let ((pref-lc (string-downcase (strip-trailing-slashes pref-c))))
                                (or (equal? p-lc pref-lc)
                                    (string-prefix? (string-append pref-lc "/") p-lc))))))
                     path-prefixes))
        #t
        #f))))

;; Pure deterministic anti-replay freshness window predicate for cached witnesses:
;; When `max-age-seconds` is `#f`, freshness window enforcement is disabled (returns `#t`).
;; When `max-age-seconds` is a non-negative exact integer, enforces BOTH:
;;   1. Lower-bound TTL (anti-replay): `now-epoch <= issued-epoch + max-age-seconds`
;;   2. Upper-bound future-skew guard: `issued-epoch <= now-epoch + max-future-skew-seconds`
;; Missing or non-integer `issued-epoch` is unconditionally rejected when freshness is active.
(def (witness-epoch-fresh? issued-epoch now-epoch max-age-seconds (max-future-skew-seconds 60)) => :boolean
  (if (not max-age-seconds)
    #t
    (if (and (exact-integer? issued-epoch)
             (>= issued-epoch 0)
             (exact-integer? now-epoch)
             (>= now-epoch 0)
             (exact-integer? max-age-seconds)
             (>= max-age-seconds 0)
             (exact-integer? max-future-skew-seconds)
             (>= max-future-skew-seconds 0)
             (<= now-epoch (+ issued-epoch max-age-seconds))
             (<= issued-epoch (+ now-epoch max-future-skew-seconds)))
        #t
        #f)))

;; Deterministic, collision-free byte representation of a cached verification witness.
;; `input-pairs` is an alist of (path-string . sha256-hex-string) sorted lexicographically.
;; Optional `issued-at` (epoch string) binds issuance timestamp into Ed25519 to defeat rollback/backdating.
(def (canonical-witness-signing-payload step obligation method claim-kind outcome detail toolchain (input-pairs : :list) (issued-at "")) => :string
  (def sorted-inputs
    (sort-by (map (lambda (p) (cons (sym->str (car p)) (sym->str (cdr p)))) input-pairs)
             (lambda (a b)
               (or (string<? (car a) (car b))
                   (and (equal? (car a) (car b)) (string<? (cdr a) (cdr b)))))))
  (def issued-str (if (number? issued-at) (number->string issued-at) (sym->str issued-at)))
  (apply string-append
    (append
      (list "de.verification-witness.v2\n"
            (frame-canonical-kv "step" step)
            (frame-canonical-kv "obligation" obligation)
            (frame-canonical-kv "method" method)
            (frame-canonical-kv "claimKind" claim-kind)
            (frame-canonical-kv "outcome" outcome)
            (frame-canonical-kv "detail" detail)
            (frame-canonical-kv "toolchain" toolchain))
      (if (> (string-length issued-str) 0)
        (list (frame-canonical-kv "issuedAt" issued-str))
        '())
      (list (frame-canonical-kv "inputCount" (number->string (length sorted-inputs))))
      (map (lambda (p) (frame-canonical-kv (string-append "in:" (car p)) (cdr p)))
           sorted-inputs))))

;; Deterministic canonical payload for an emitted multi-method verification report.
;; `evidence-rows` is a list of (step obligation method claim-kind outcome detail) lists.
;; `toolchain-pairs` is an alist of (step . toolchain-fingerprint).
(def (canonical-report-signing-payload subject request-id replay-status replay-valid? (admitted-subjects : :list) (evidence-rows : :list) (toolchain-pairs : :list)) => :string
  (def sorted-admitted (sort-by (map sym->str admitted-subjects) string<?))
  (def sorted-ev
    (sort-by (map (lambda (r) (map sym->str r)) evidence-rows)
             lex-string-list<?))
  (def sorted-tc
    (sort-by (map (lambda (p) (cons (sym->str (car p)) (sym->str (cdr p)))) toolchain-pairs)
             (lambda (a b)
               (or (string<? (car a) (car b))
                   (and (equal? (car a) (car b)) (string<? (cdr a) (cdr b)))))))
  (apply string-append
    (append
      (list "de.verification-report.v2\n"
            (frame-canonical-kv "subject" subject)
            (frame-canonical-kv "requestId" request-id)
            (frame-canonical-kv "replayStatus" replay-status)
            (frame-canonical-kv "replayValid" (if replay-valid? "true" "false"))
            (frame-canonical-kv "admittedCount" (number->string (length sorted-admitted))))
      (map (lambda (s) (frame-canonical-kv "admitted" s)) sorted-admitted)
      (list (frame-canonical-kv "toolchainCount" (number->string (length sorted-tc))))
      (map (lambda (p) (frame-canonical-kv (string-append "tc:" (car p)) (cdr p))) sorted-tc)
      (list (frame-canonical-kv "evidenceCount" (number->string (length sorted-ev))))
      (map (lambda (ev)
             (string-append
               (frame-canonical-kv "ev.step" (list-ref ev 0))
               (frame-canonical-kv "ev.obligation" (list-ref ev 1))
               (frame-canonical-kv "ev.method" (list-ref ev 2))
               (frame-canonical-kv "ev.claimKind" (list-ref ev 3))
               (frame-canonical-kv "ev.outcome" (list-ref ev 4))
               (frame-canonical-kv "ev.detail" (list-ref ev 5))))
           sorted-ev))))

;; Deterministic 2-level Merkle payload for a multi-subject Fleet verification report.
;; `subject-entries` is a list of (subject-key subject-id report-payload-sha256 replay-valid? admitted?) lists.
(def (canonical-fleet-signing-payload fleet-id sysml-sha256 (subject-entries : :list)) => :string
  (def sorted-entries
    (sort-by (map (lambda (e)
                    (list (sym->str (list-ref e 0))
                          (sym->str (list-ref e 1))
                          (sym->str (list-ref e 2))
                          (if (list-ref e 3) "true" "false")
                          (if (list-ref e 4) "true" "false")))
                  subject-entries)
             lex-string-list<?))
  (apply string-append
    (append
      (list "de.verification-fleet-report.v1\n"
            (frame-canonical-kv "fleetId" fleet-id)
            (frame-canonical-kv "sysmlSha256" sysml-sha256)
            (frame-canonical-kv "subjectCount" (number->string (length sorted-entries))))
      (map (lambda (e)
             (string-append
               (frame-canonical-kv "sub.key" (list-ref e 0))
               (frame-canonical-kv "sub.id" (list-ref e 1))
               (frame-canonical-kv "sub.reportSha256" (list-ref e 2))
               (frame-canonical-kv "sub.replayValid" (list-ref e 3))
               (frame-canonical-kv "sub.admitted" (list-ref e 4))))
           sorted-entries))))

;; Standard DSSE v1 Pre-Authentication Encoding (PAE) using exact UTF-8 byte lengths:
;;   "DSSEv1 " + utf8ByteLen(payloadType) + " " + payloadType + " " + utf8ByteLen(payload) + " " + payload
(def (dsse-v1-pae payload-type payload-str) => :string
  (def pt (sym->str payload-type))
  (def body (sym->str payload-str))
  (def pt-bytes (u8vector-length (string->utf8 pt)))
  (def body-bytes (u8vector-length (string->utf8 body)))
  (string-append "DSSEv1 "
                 (number->string pt-bytes) " " pt " "
                 (number->string body-bytes) " " body))
