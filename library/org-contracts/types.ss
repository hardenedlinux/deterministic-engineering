;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure sealed `:clan/poo/type` boundary contracts for DE Rule-IDs,
;;; Subdomains, Profiles, Detection IDs, and Org Dossier Contracts.
;;; Zero I/O, zero `eval`.
(import
  :clan/poo/object
  (only-in :clan/poo/number Integer)
  (only-in :clan/poo/type define-type Object Function Type Type. Bool
           Record String List Exactly Or element?)
  (only-in :gerbil/core string-prefix?)
  (only-in :deterministic-engineering/types LibraryNonemptyString))

(export
  valid-detection-id-syntax?
  valid-rule-id-syntax?
  HashTableType
  NullableStringType
  NullableObjectType
  DeSourceSamplePairType
  DeJsonConfigInputType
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
  DeResolvedConfigType
  DeAscentOverlayResultType
  DeProgressiveLibraryMountType
  DeFormalOverlayGateResultType
  DeOrgContractsConfigType
  DeOrgContractsRegistryType
  DeOrgContractsScopeType)

(def (ascii-digit? (ch :- :char)) => :boolean
  (if (and (char>=? ch #\0) (char<=? ch #\9)) #t #f))

(def (ascii-upper? (ch :- :char)) => :boolean
  (if (and (char>=? ch #\A) (char<=? ch #\Z)) #t #f))

(def (ascii-upper-alnum? (ch :- :char)) => :boolean
  (if (or (ascii-upper? ch) (ascii-digit? ch)) #t #f))

;;; Pure structural predicate for canonical `DET-YYYY-NNN` detection IDs.
(def (valid-detection-id-syntax? s) => :boolean
  (if (and (string? s)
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
                (else #f)))))
    #t #f))

;;; Pure structural predicate for canonical `<PREFIX>-P<1|2|3|4>-<UPPER-KEBAB>` Rule-IDs.
(def (valid-rule-id-syntax? s) => :boolean
  (if (and (string? s)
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
                (else #f)))))
    #t #f))

(define-type DePathologyType
  (Or (Exactly "P1-masking")
      (Exactly "P2-misplaced")
      (Exactly "P3-over-blocking")
      (Exactly "P4-bloat")))

;;; Pure structural predicate for kebab-case DE subdomain identifiers
;;; (open to new `.org` subdomains without recompilation).
(def (valid-subdomain-id-syntax? s) => :boolean
  (if (and (string? s)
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
                    (else #f)))))))
    #t #f))

;;; Pure structural predicate for 3..5 uppercase ASCII rule prefixes.
(def (valid-rule-prefix-syntax? s) => :boolean
  (if (and (string? s)
           (<= 3 (string-length s) 5)
           (let ((len (string-length s)))
             (let loop ((i 0))
               (cond
                ((>= i len) #t)
                ((ascii-upper? (string-ref s i)) (loop (+ i 1)))
                (else #f)))))
    #t #f))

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

(define-type (HashTableType @ Type.)
  identity: 'org-contracts/hash-table
  .element?: hash-table?)

(define-type NullableStringType
  (Or String (Exactly #f)))

(define-type NullableObjectType
  (Or Object (Exactly #f)))

(define-type (DeSourceSamplePairType @ Type.)
  identity: 'org-contracts/source-sample-pair
  .element?: (lambda (x) (and (pair? x) (string? (car x)) (string? (cdr x)))))

(define-type (DeJsonConfigInputType @ Type.)
  identity: 'org-contracts/json-config-input
  .element?: (lambda (x)
               (or (eq? x #f)
                   (string? x)
                   (hash-table? x)
                   (object? x)
                   (list? x))))

(define-type
  (DeResolvedConfigType @
   (Record kind: [(Exactly 'deterministic-engineering.resolved-config.v1)]
           valid?: [Bool]
           schema-validated?: [Bool]
           source-format: [LibraryNonemptyString]
           activation-mode: [LibraryNonemptyString]
           project-config-loaded?: [Bool]
           project-config-source: [String]
           effective-config: [NullableObjectType]
           enabled-subdomains: [(List String)]
           enabled-modules: [(List String)]
           quint-enabled?: [Bool]
           quint-bound: [String]
           quint-max-steps: [Integer]
           quint-families: [(List String)]
           lean-enabled?: [Bool]
           lean-require-zero-sorry?: [Bool]
           lean-core-bases: [(List String)]
           enabled-languages: [(List String)]
           violations: [(List String)]))
  sealed: #t)

(define-type
  (DeAscentOverlayResultType @
   (Record kind: [(Exactly 'deterministic-engineering.ascent-overlay-result.v1)]
           present?: [Bool]
           valid?: [Bool]
           anti-downgrade-intact?: [Bool]
           core-floor-preserved?: [Bool]
           source-format: [LibraryNonemptyString]
           fact-count: [Integer]
           rule-count: [Integer]
           derived-obligations: [(List String)]
           discharged-obligations: [(List String)]
           open-obligations: [(List String)]
           tuned-lenses: [(List String)]
           tuned-focus-depth: [Integer]
           tuned-priority-subdomains: [(List String)]
           org-metadata-notes: [(List String)]
           violations: [(List String)]
           action-authorized?: [(Exactly #f)]))
  sealed: #t)

(define-type
  (DeProgressiveLibraryMountType @
   (Record kind: [(Exactly 'deterministic-engineering.progressive-library-mount.v1)]
           disclosed?: [Bool]
           mounted-quint-count: [Integer]
           mounted-lean-count: [Integer]
           mounted-modules: [(List String)]
           mount-org: [String]
           mount-pointer-org: [String]))
  sealed: #t)

(define-type
  (DeFormalOverlayGateResultType @
   (Record kind: [(Exactly 'deterministic-engineering.formal-overlay-gate-result.v1)]
           language: [LibraryNonemptyString]
           present?: [Bool]
           valid?: [Bool]
           anti-junk-clean?: [Bool]
           de-library-imported?: [Bool]
           imported-de-modules: [(List String)]
           violations: [(List String)]
           org-self-healing-hint: [String]
           action-authorized?: [(Exactly #f)]))
  sealed: #t)

(define-type
  (DeOrgContractsConfigType @
   (Record schema: [LibraryNonemptyString]
           rule-id-contract-id: [LibraryNonemptyString]
           dossier-contract-id: [LibraryNonemptyString]
           enforce-strict-rule-ids?: [Bool]
           default-subdomain-toggle: [LibraryNonemptyString]))
  sealed: #t)

(define-type
  (DeOrgContractsRegistryType @
   (Record pathology: [Type]
           subdomain: [Type]
           rule-prefix: [Type]
           severity: [Type]
           dossier-status: [Type]
           rule-id: [Type]
           detection-id: [Type]
           subdomain-profile: [Type]
           rule-id-spec: [Type]
           org-dossier-contract: [Type]
           project-config: [Type]
           ascent-overlay-result: [Type]
           progressive-library-mount: [Type]
           formal-overlay-gate-result: [Type]
           config: [Type]
           scope: [Type]))
  sealed: #t)

(define-type DeOrgContractsScopeType
  (.cc
    (Record config: [DeOrgContractsConfigType]
            config-type: [Type]
            subdomain-profiles: [(List DeSubdomainProfileContractType)]
            lookup-subdomain-profile:
            [(Function (list (Or DeSubdomainProfileContractType (Exactly #f)))
                       (list NullableStringType))]
            parse-org-catalog:
            [(Function (list (List Object))
                       (list NullableStringType))]
            resolve-subdomain-toggles:
            [(Function (list (List String) (List String) (List String))
                       (list (List Object) NullableStringType))]
            subdomain-active-for-scanner?:
            [(Function (list Bool)
                       (list String (List String)))]
            merge-dynamic-org-projection:
            [(Function (list Object)
                       (list Object String String String String
                             String (List String) (List Object)
                             (List String))
                       optional: (list NullableStringType))]
            parse-rule-id-contract:
            [(Function (list Object)
                       (list NullableStringType))]
            parse-org-dossier-contract:
            [(Function (list Object)
                       (list NullableStringType))]
            validate-hotspots-against-rule-contract:
            [(Function (list (List Object) (List String))
                       (list (List Object) NullableObjectType))]
            validate-org-dossier-draft:
            [(Function (list Object)
                       (list NullableStringType NullableObjectType NullableObjectType))]
            project-llm-org-contract:
            [(Function (list Object)
                       (list NullableObjectType NullableObjectType (List String)))]
            scan-repo-sources-adp-metrics:
            [(Function (list Object)
                       (list (List DeSourceSamplePairType) (List String)
                             String String Integer Integer Integer Integer Integer)
                       optional: (list Bool String (List String) (List String)
                                       Bool NullableObjectType Bool))]
            parse-de-config-org:
            [(Function (list Object (List String))
                       (list NullableStringType))]
            parse-de-config-sexp:
            [(Function (list Object (List String))
                       (list NullableStringType))]
            parse-de-config-json:
            [(Function (list Object (List String))
                       (list DeJsonConfigInputType))]
            load-de-config-json-file:
            [(Function (list Object)
                       (list LibraryNonemptyString))]
            quint-bound->max-steps:
            [(Function (list Integer)
                       (list NullableStringType))]
            resolve-de-config-overlay:
            [(Function (list Object)
                       '()
                       keywords: (list (cons base-config: Object)
                                       (cons project-config-org: NullableStringType)
                                       (cons project-config-sexp: NullableStringType)
                                       (cons project-config-json: DeJsonConfigInputType)
                                       (cons project-config-source: String)
                                       (cons config-org: NullableStringType)
                                       (cons config-sexp: NullableStringType)
                                       (cons config-json: DeJsonConfigInputType)
                                       (cons explicit-subdomains: (List String))
                                       (cons activate-modules: (List String))))]
            project-de-config-schema:
            [(Function (list HashTableType)
                       '()
                       optional: (list Object))]
            parse-ascent-overlay-org:
            [(Function (list Object)
                       (list NullableStringType))]
            parse-ascent-overlay-sexp:
            [(Function (list Object)
                       (list NullableStringType))]
            evaluate-ai-ascent-overlay:
            [(Function (list Object)
                       '()
                       keywords: (list (cons rules-org: NullableStringType)
                                       (cons rules-sexp: NullableStringType)
                                       (cons enabled-subdomains: (List String))
                                       (cons active-signals: (List String))
                                       (cons observed-evidence: (List String))))]
            project-progressive-library-mount-org:
            [(Function (list DeProgressiveLibraryMountType)
                       (list (List Object) (List DeSourceSamplePairType))
                       keywords: (list (cons quint-enabled?: Bool)
                                       (cons lean-enabled?: Bool)
                                       (cons quint-discharged?: Bool)
                                       (cons lean-discharged?: Bool)
                                       (cons force-disclose?: Bool)))]
            evaluate-lean-overlay-semantics:
            [(Function (list DeFormalOverlayGateResultType)
                       (list NullableStringType)
                       optional: (list (List String)))]
            evaluate-quint-overlay-semantics:
            [(Function (list DeFormalOverlayGateResultType)
                       (list NullableStringType)
                       optional: (list (List String)))]
            contracts: [DeOrgContractsRegistryType])
    'identity 'org-contracts/scope))
