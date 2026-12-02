;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Offline Attestation Verifier — Declarative & DSSE v1 Signed Audit Policies (10.154).
;;; Enforces allowlisted `de.attestation.policy.v1` schema, anti-rollback `policyVersion`,
;;; `notAfterEpoch` freshness, monotonic tightening merge, and strict AI/Human/Policy Role-SoD.
(import
  :std/encoding/base64
  :std/encoding/json
  :std/misc/ports
  :deterministic-engineering/library/verification-flow/attestation
  "crypto.ss")
(export
  load-audit-policy-json
  assert-policy-freshness-and-version!
  load-signed-audit-policy-json
  sign-audit-policy-offline
  merge-audit-policy-strict)

(def *audit-policy-schema* "de.attestation.policy.v1")
(def *audit-policy-dsse-payload-type* "application/vnd.de.attestation-policy+json")
(def *audit-policy-allowed-keys*
  '("schema" "expectedSysmlSha256" "expectedSubjectCount"
    "requiredSubjects" "minSignatures" "requiredSigners" "requiredRoles"
    "policyVersion" "notAfterEpoch"))

(def (validate-policy-string-list field-name raw)
  (unless (list? raw)
    (error (string-append "Policy field " field-name " must be a list of non-empty strings") raw))
  (let ((acc '()))
    (for-each
      (lambda (x)
        (unless (and (string? x) (> (string-length x) 0))
          (error (string-append "Invalid empty/non-string entry in policy " field-name) x))
        (unless (member x acc) (set! acc (cons x acc))))
      raw)
    (sort-by acc string<?)))

(def (parse-audit-policy-doc doc source-label)
  (unless (and (hash-table? doc)
               (equal? (hash-get doc "schema") *audit-policy-schema*))
    (error "Invalid audit policy schema (expected de.attestation.policy.v1)" source-label))
  (hash-for-each
    (lambda (k _v)
      (unless (member k *audit-policy-allowed-keys*)
        (error "Unknown key in audit policy manifest (fail-closed typo guard)" k source-label)))
    doc)
  (def exp-sysml (hash-get doc "expectedSysmlSha256"))
  (when (hash-key? doc "expectedSysmlSha256")
    (unless (and (string? exp-sysml) (> (string-length exp-sysml) 0))
      (error "Policy expectedSysmlSha256 must be a non-empty string" exp-sysml)))
  (def exp-cnt (hash-get doc "expectedSubjectCount"))
  (when (hash-key? doc "expectedSubjectCount")
    (unless (and (exact-integer? exp-cnt) (>= exp-cnt 1))
      (error "Policy expectedSubjectCount must be a positive integer" exp-cnt)))
  (def min-sigs (hash-get doc "minSignatures"))
  (when (hash-key? doc "minSignatures")
    (unless (and (exact-integer? min-sigs) (>= min-sigs 1))
      (error "Policy minSignatures must be a positive integer" min-sigs)))
  (def req-subs (if (hash-key? doc "requiredSubjects")
                  (validate-policy-string-list "requiredSubjects" (hash-get doc "requiredSubjects"))
                  '()))
  (def req-signers (if (hash-key? doc "requiredSigners")
                     (validate-policy-string-list "requiredSigners" (hash-get doc "requiredSigners"))
                     '()))
  (def req-roles (if (hash-key? doc "requiredRoles")
                   (validate-policy-string-list "requiredRoles" (hash-get doc "requiredRoles"))
                   '()))
  (def pol-ver (hash-get doc "policyVersion"))
  (when (hash-key? doc "policyVersion")
    (unless (and (exact-integer? pol-ver) (>= pol-ver 1))
      (error "Policy policyVersion must be a positive integer" pol-ver)))
  (def not-after (hash-get doc "notAfterEpoch"))
  (when (hash-key? doc "notAfterEpoch")
    (unless (and (exact-integer? not-after) (>= not-after 0))
      (error "Policy notAfterEpoch must be a non-negative integer" not-after)))
  (hash ("expectedSysmlSha256" exp-sysml)
        ("expectedSubjectCount" exp-cnt)
        ("requiredSubjects" req-subs)
        ("minSignatures" min-sigs)
        ("requiredSigners" req-signers)
        ("requiredRoles" req-roles)
        ("policyVersion" pol-ver)
        ("notAfterEpoch" not-after)))

(def (assert-policy-freshness-and-version! policy-ht min-policy-version now-epoch)
  (when (hash-table? policy-ht)
    (when now-epoch
      (unless (and (exact-integer? now-epoch) (>= now-epoch 0))
        (error "--now-epoch must be a non-negative integer" now-epoch)))
    (let ((pol-ver (hash-get policy-ht "policyVersion"))
          (not-after (hash-get policy-ht "notAfterEpoch"))
          (eff-now (or now-epoch (inexact->exact (floor (time->seconds (current-time)))))))
      (when min-policy-version
        (unless (and (exact-integer? min-policy-version) (>= min-policy-version 1))
          (error "--min-policy-version must be a positive integer" min-policy-version))
        (unless (and (exact-integer? pol-ver) (>= pol-ver min-policy-version))
          (error "Audit policy rejected by anti-rollback --min-policy-version floor"
                 pol-ver min-policy-version)))
      (when not-after
        (unless (and (exact-integer? eff-now) (>= eff-now 0) (<= eff-now not-after))
          (error "Audit policy expired (nowEpoch exceeds policy notAfterEpoch)"
                 eff-now not-after))))))

(def (load-audit-policy-json policy-path)
  (unless (regular-non-symlink-file? policy-path)
    (error "Audit policy must be an existing regular non-symlink file" policy-path))
  (def doc (call-with-input-file policy-path (cut read-json <> object-as-hash: #t)))
  (parse-audit-policy-doc doc policy-path))

(def (load-signed-audit-policy-json
       signed-policy-path
       trust-pair
       required-policy-roles: (required-policy-roles '()))
  (unless (regular-non-symlink-file? signed-policy-path)
    (error "Signed audit policy must be an existing regular non-symlink file" signed-policy-path))
  (def env (call-with-input-file signed-policy-path (cut read-json <> object-as-hash: #t)))
  (unless (and (hash-table? env)
               (equal? (hash-get env "payloadType") *audit-policy-dsse-payload-type*))
    (error "Invalid signed audit policy DSSE payloadType" signed-policy-path))
  (def payload-b64 (hash-get env "payload"))
  (def sigs (hash-get env "signatures"))
  (unless (and (string? payload-b64) (> (string-length payload-b64) 0) (list? sigs) (pair? sigs))
    (error "Malformed signed audit policy DSSE envelope" signed-policy-path))
  (def payload-bytes (with-catch (lambda (_) #f) (lambda () (base64-decode payload-b64))))
  (unless (and (u8vector? payload-bytes) (equal? (base64-encode payload-bytes) payload-b64))
    (error "Non-canonical or malformed base64 payload in signed audit policy envelope" signed-policy-path))
  (def payload-str (with-catch (lambda (_) #f) (lambda () (utf8->string payload-bytes))))
  (unless (string? payload-str)
    (error "Invalid base64/UTF-8 payload in signed audit policy envelope" signed-policy-path))
  (def pae (dsse-v1-pae *audit-policy-dsse-payload-type* payload-str))
  (def trusted (trust-pair-trusted trust-pair))
  (def revoked (trust-pair-revoked trust-pair))
  (def key-roles (trust-pair-key-roles trust-pair))
  (def verified-kids '())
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
  (unless (pair? verified-kids)
    (error "Signed audit policy has zero valid admitted signatures" signed-policy-path))
  (for-each
    (lambda (kid)
      (let ((kroles (or (hash-get key-roles kid) '())))
        (when (forbidden-sod-role-collision? kroles)
          (error "Signed audit policy signer violates AI/Human/Policy Role-SoD (dual-role collusion)"
                 kid kroles))))
    verified-kids)
  (def verified-roles (collect-verified-roles verified-kids key-roles))
  (for-each
    (lambda (req-role)
      (unless (member req-role verified-roles)
        (error "Signed audit policy missing required policy-authority role" req-role verified-roles)))
    required-policy-roles)
  (when (and (> (length required-policy-roles) 1)
             (not (can-assign-distinct-keys-to-roles?
                    verified-kids
                    (lambda (kid) (or (hash-get key-roles kid) '()))
                    required-policy-roles)))
    (error "Signed audit policy fails injective distinct-key Role-SoD assignment"
           required-policy-roles verified-kids))
  (def doc (call-with-input-string payload-str (cut read-json <> object-as-hash: #t)))
  (def policy-ht (parse-audit-policy-doc doc signed-policy-path))
  (hash ("policy" policy-ht)
        ("verifiedKeyIds" (sort-by verified-kids string<?))
        ("verifiedRoles" verified-roles)))

(def (sign-audit-policy-offline in-policy-path priv-path pub-path trust-pair out-path)
  (load-audit-policy-json in-policy-path)
  (assert-safe-statement-output-path! out-path)
  (def cwd (current-directory))
  (def resolved-priv (resolve-trusted-pem-path cwd priv-path))
  (def resolved-pub (resolve-trusted-pem-path cwd pub-path))
  (def pub-pem (call-with-input-file resolved-pub read-all-as-string))
  (unless (inline-pem-string? pub-pem)
    (error "Policy signer public key must be a valid PUBLIC KEY PEM" pub-path))
  (def signer-kid (substring (sha256-str pub-pem) 0 16))
  (def admitted-pub
    (trust-store-alist-key-admitted? (trust-pair-trusted trust-pair) (trust-pair-revoked trust-pair) signer-kid))
  (unless admitted-pub
    (error "Refusing to sign audit policy with untrusted or revoked keyId" signer-kid))
  (let ((signer-roles (or (hash-get (trust-pair-key-roles trust-pair) signer-kid) '())))
    (when (forbidden-sod-role-collision? signer-roles)
      (error "Refusing to sign audit policy with Role-SoD colluding keyId" signer-kid signer-roles)))
  (def policy-raw (call-with-input-file in-policy-path read-all-as-string))
  (def pae (dsse-v1-pae *audit-policy-dsse-payload-type* policy-raw))
  (def sig-b64 (ed25519-sign-raw resolved-priv pae))
  (unless (ed25519-verify-raw pub-pem pae sig-b64)
    (error "Policy signer private/public keypair mismatch (self-verification failed)" signer-kid))
  (def env
    (hash ("payloadType" *audit-policy-dsse-payload-type*)
          ("payload" (base64-encode (string->utf8 policy-raw)))
          ("signatures" (list (hash ("keyid" signer-kid) ("sig" sig-b64))))))
  (write-json-file-atomic! out-path env)
  (def verified (load-signed-audit-policy-json out-path trust-pair))
  (hash ("signerKeyId" signer-kid)
        ("verifiedKeyIds" (hash-get verified "verifiedKeyIds"))
        ("verifiedRoles" (hash-get verified "verifiedRoles"))))

(def (union-sorted-strings a b)
  (let ((acc '()))
    (for-each (lambda (x) (unless (member x acc) (set! acc (cons x acc)))) a)
    (for-each (lambda (x) (unless (member x acc) (set! acc (cons x acc)))) b)
    (sort-by acc string<?)))

;; Monotonic policy tightening merge: CLI flags can ONLY tighten (never weaken) a loaded policy.
(def (merge-audit-policy-strict policy-ht cli-sysml cli-cnt cli-subs cli-min-sigs cli-signers cli-roles)
  (when cli-cnt
    (unless (and (exact-integer? cli-cnt) (>= cli-cnt 1))
      (error "CLI --expected-subject-count must be a positive integer" cli-cnt)))
  (when cli-min-sigs
    (unless (and (exact-integer? cli-min-sigs) (>= cli-min-sigs 1))
      (error "CLI --min-signatures must be a positive integer" cli-min-sigs)))
  (if (not policy-ht)
    (values cli-sysml cli-cnt cli-subs (or cli-min-sigs 1) cli-signers cli-roles)
    (let* ((p-sysml (hash-get policy-ht "expectedSysmlSha256"))
           (p-cnt (hash-get policy-ht "expectedSubjectCount"))
           (p-min (hash-get policy-ht "minSignatures"))
           (eff-sysml
             (cond
              ((and p-sysml cli-sysml (not (equal? p-sysml cli-sysml)))
               (error "CLI --expected-sysml-sha256 conflicts with policy expectedSysmlSha256"
                      cli-sysml p-sysml))
              (else (or cli-sysml p-sysml))))
           (eff-cnt
             (cond
              ((and p-cnt cli-cnt (not (= p-cnt cli-cnt)))
               (error "CLI --expected-subject-count conflicts with policy expectedSubjectCount"
                      cli-cnt p-cnt))
              (else (or cli-cnt p-cnt))))
           (eff-min
             (cond
              ((and p-min cli-min-sigs (< cli-min-sigs p-min))
               (error "Refusing to weaken policy minSignatures via CLI --min-signatures"
                      cli-min-sigs p-min))
              ((and p-min cli-min-sigs) (max p-min cli-min-sigs))
              (else (or cli-min-sigs p-min 1)))))
      (values eff-sysml
              eff-cnt
              (union-sorted-strings (or (hash-get policy-ht "requiredSubjects") '()) cli-subs)
              eff-min
              (union-sorted-strings (or (hash-get policy-ht "requiredSigners") '()) cli-signers)
              (union-sorted-strings (or (hash-get policy-ht "requiredRoles") '()) cli-roles)))))
