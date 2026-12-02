;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure sealed `:clan/poo/type` boundary contracts for DE Rule-IDs,
;;; Subdomains, Profiles, Detection IDs, and Org Dossier Contracts.
;;; Zero I/O, zero `eval`.
(import
  :clan/poo/object
  (only-in :clan/poo/type define-type Any Object Function Type Type. Bool
           Record String List Exactly Or element?)
  (only-in :gerbil/core string-prefix?)
  (only-in :deterministic-engineering/types LibraryNonemptyString))

(export
  valid-detection-id-syntax?
  valid-rule-id-syntax?
  DePathologyType
  DeSubdomainIdType
  DeRulePrefixType
  DeSeverityType
  DeDossierStatusType
  DeRuleIdType
  DeDetectionIdType
  DeSubdomainProfileContractType
  DeRuleIdSpecContractType
  DeOrgDossierContractType
  DeOrgContractsConfigType
  DeOrgContractsScopeType)

(def (ascii-digit? (ch :- :char)) => :boolean
  (if (and (char>=? ch #\0) (char<=? ch #\9)) #t #f))

(def (ascii-upper? (ch :- :char)) => :boolean
  (if (and (char>=? ch #\A) (char<=? ch #\Z)) #t #f))

(def (ascii-upper-alnum? (ch :- :char)) => :boolean
  (if (or (ascii-upper? ch) (ascii-digit? ch)) #t #f))

;;; Pure structural predicate for canonical `DET-YYYY-NNN` detection IDs.
(def (valid-detection-id-syntax? s)
  (and (string? s)
       (>= (string-length s) 12)
       (string-prefix? "DET-" s)
       (ascii-digit? (string-ref s 4))
       (ascii-digit? (string-ref s 5))
       (ascii-digit? (string-ref s 6))
       (ascii-digit? (string-ref s 7))
       (char=? (string-ref s 8) #\-)
       (let ((len (string-length s)))
         (let loop ((i 9))
           (cond
            ((>= i len) #t)
            ((ascii-digit? (string-ref s i)) (loop (+ i 1)))
            (else #f))))))

;;; Pure structural predicate for canonical `<PREFIX>-P<1|2|3|4>-<UPPER-KEBAB>` Rule-IDs.
(def (valid-rule-id-syntax? s)
  (and (string? s)
       (>= (string-length s) 8)
       (let ((len (string-length s)))
         ;; Prefix: 3..5 uppercase letters followed by `-P[1-4]-`
         (let ploop ((i 0))
           (cond
            ((>= i len) #f)
            ((char=? (string-ref s i) #\-)
             (and (<= 3 i 5)
                  (< (+ i 4) len)
                  (char=? (string-ref s (+ i 1)) #\P)
                  (let ((d (string-ref s (+ i 2))))
                    (and (char>=? d #\1) (char<=? d #\4)))
                  (char=? (string-ref s (+ i 3)) #\-)
                  (ascii-upper-alnum? (string-ref s (+ i 4)))
                  (let sloop ((j (+ i 4)) (prev-dash? #f))
                    (cond
                     ((>= j len) (not prev-dash?))
                     ((char=? (string-ref s j) #\-)
                      (and (not prev-dash?) (sloop (+ j 1) #t)))
                     ((ascii-upper-alnum? (string-ref s j))
                      (sloop (+ j 1) #f))
                     (else #f)))))
            ((ascii-upper? (string-ref s i)) (ploop (+ i 1)))
            (else #f))))))

(define-type DePathologyType
  (Or (Exactly "P1-masking")
      (Exactly "P2-misplaced")
      (Exactly "P3-over-blocking")
      (Exactly "P4-bloat")))

;;; Pure structural predicate for kebab-case DE subdomain identifiers
;;; (open to new `.org` subdomains without recompilation).
(def (valid-subdomain-id-syntax? s)
  (and (string? s)
       (<= 2 (string-length s) 64)
       (let ((len (string-length s)))
         (let loop ((i 0) (prev-dash? #t))
           (if (>= i len)
             (not prev-dash?)
             (let ((c (string-ref s i)))
               (cond
                ((or (and (char>=? c #\a) (char<=? c #\z))
                     (ascii-digit? c))
                 (loop (+ i 1) #f))
                ((char=? c #\-)
                 (and (not prev-dash?) (loop (+ i 1) #t)))
                (else #f))))))))

;;; Pure structural predicate for 3..5 uppercase ASCII rule prefixes.
(def (valid-rule-prefix-syntax? s)
  (and (string? s)
       (<= 3 (string-length s) 5)
       (let ((len (string-length s)))
         (let loop ((i 0))
           (cond
            ((>= i len) #t)
            ((ascii-upper? (string-ref s i)) (loop (+ i 1)))
            (else #f))))))

(define-type (DeSubdomainIdType @ Type.)
  identity: 'org-contracts/subdomain-id
  .element?: valid-subdomain-id-syntax?)

(define-type (DeRulePrefixType @ Type.)
  identity: 'org-contracts/rule-prefix
  .element?: valid-rule-prefix-syntax?)

(define-type DeSeverityType
  (Or (Exactly "critical")
      (Exactly "high")
      (Exactly "medium")))

(define-type DeDossierStatusType
  (Or (Exactly "CONFIRMED_AND_PROVEN")
      (Exactly "FIXED_AND_VERIFIED")
      (Exactly "CONFIRMED_AND_RECORDED")
      (Exactly "REFUTED")))

(define-type (DeRuleIdType @ Type.)
  identity: 'org-contracts/rule-id
  .element?: valid-rule-id-syntax?)

(define-type (DeDetectionIdType @ Type.)
  identity: 'org-contracts/detection-id
  .element?: valid-detection-id-syntax?)

(define-type
  (DeSubdomainProfileContractType @
   (Record subdomain: [DeSubdomainIdType]
           profile: [LibraryNonemptyString]
           rule-prefix: [DeRulePrefixType]
           allowed-pathologies: [(List DePathologyType)]
           default-toggle: [LibraryNonemptyString]))
  sealed: #t)

(define-type
  (DeRuleIdSpecContractType @
   (Record rule-id: [DeRuleIdType]
           aliases: [(List String)]
           subdomain: [DeSubdomainIdType]
           profile: [LibraryNonemptyString]
           pathology: [DePathologyType]
           severity: [DeSeverityType]
           de-module: [LibraryNonemptyString]
           languages: [(List String)]))
  sealed: #t)

(define-type
  (DeOrgDossierContractType @
   (Record contract-id: [LibraryNonemptyString]
           target-contract-id: [LibraryNonemptyString]
           target-contract-revision: [LibraryNonemptyString]
           required-root-props: [(List LibraryNonemptyString)]
           allowed-statuses: [(List DeDossierStatusType)]
           allowed-severities: [(List DeSeverityType)]
           required-sections: [(List LibraryNonemptyString)]
           required-pillars: [(List LibraryNonemptyString)]
           require-code-block?: [Bool]
           org-contract-blocks: [(List String)]))
  sealed: #t)

(define-type
  (DeOrgContractsConfigType @
   (Record schema: [LibraryNonemptyString]
           rule-id-contract-id: [LibraryNonemptyString]
           dossier-contract-id: [LibraryNonemptyString]
           enforce-strict-rule-ids?: [Bool]
           default-subdomain-toggle: [LibraryNonemptyString]))
  sealed: #t)

(define-type DeOrgContractsScopeType
  (.cc
    (Record config: [DeOrgContractsConfigType]
            config-type: [Type]
            subdomain-profiles: [(List DeSubdomainProfileContractType)]
            lookup-subdomain-profile: [Any]
            parse-org-catalog: [Any]
            resolve-subdomain-toggles: [Any]
            subdomain-active-for-scanner?: [Any]
            merge-dynamic-org-projection: [Any]
            parse-rule-id-contract: [Any]
            parse-org-dossier-contract: [Any]
            validate-hotspots-against-rule-contract: [Any]
            validate-org-dossier-draft: [Any]
            project-llm-org-contract: [Any]
            scan-repo-sources-adp-metrics: [Any]
            contracts: [Object])
    'identity 'org-contracts/scope))
