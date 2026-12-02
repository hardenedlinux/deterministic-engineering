;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Declarative sealed Record contracts for .qnt-SSOT models, profiles and plans (10.204).
;;; No Scheme-side Quint AST duplication (state/guards/transitions/safety/traces/countermodels)
;;; is permitted: sealed: #t mechanically rejects any such slot with TypeError.
(import
  :clan/poo/object
  (only-in :clan/poo/type define-type Any Object Function Type Type. Bool
           Record Symbol String List Exactly Or element?)
  (only-in :deterministic-engineering/types
           LibraryNonemptyString
           LibraryRenderScopeKind
           LibraryRenderArtifactContract
           LibraryGalleryProfileContract
           LibraryRenderObligationContract))
(export QuintTimeout QuintDepth QuintSeed QuintStepKind QuintExpectedExit
        QuintRuleRow QuintDepRow
        LibraryRenderScopeKind
        LibraryRenderArtifactContract
        LibraryGalleryProfileContract
        LibraryRenderObligationContract
        QuintGalleryRenderObligationType
        QuintDomainModelShape QuintDomainModelType
        ThreatDomainModelType EngineeringDomainModelType
        EngineeringCatalogConfigContract ThreatCatalogConfigContract
        QuintCheckStep QuintPolicyType QuintProfileType QuintPlanType
        QuintGuardClassification QuintGuardAuditEntryType QuintGuardAuditReportType
        safe-quint-ident?
        QuintMethodsContractsShape QuintMethodsScopeType)

(def (list-tuple-type id . elem-types)
  (define-type (RowType @ Type.)
    identity: id
    .element?:
    (lambda (v)
      (and (list? v)
           (= (length v) (length elem-types))
           (let loop ((xs v) (ts elem-types))
             (or (null? xs)
                 (and (element? (car ts) (car xs))
                      (loop (cdr xs) (cdr ts))))))))
  RowType)

(def QuintRuleRow (list-tuple-type 'quint/rule-row Symbol Symbol (Exactly 'quint)))
(def QuintDepRow
  (list-tuple-type 'quint/dep-row Symbol (Or (Exactly 'source) (Exactly 'profile) (Exactly 'method))))

(def (string-starts-with? s (prefix : :string)) => :boolean
  (if (and (string? s)
           (>= (string-length s) (string-length prefix))
           (equal? (substring s 0 (string-length prefix)) prefix))
      #t
      #f))

(def (string-ends-with? s (suffix : :string)) => :boolean
  (if (and (string? s)
           (>= (string-length s) (string-length suffix))
           (equal? (substring s (- (string-length s) (string-length suffix)) (string-length s)) suffix))
      #t
      #f))

(define-type (QuintDepth @ Type.)
  identity: 'quint/depth
  .element?: (lambda (v) (and (exact-integer? v) (>= v 1) (<= v 64))))

;; Hard sealed .qnt-SSOT metadata contract (10.204).
;; Any attempt to embed state:, guards:, transitions:, safety:, traces:, countermodels:,
;; parameters:, quint-imports:, verify-depth:, or countermodel-depth: in Scheme fails with TypeError.
(define-type
  (QuintDomainModelShape @
   (Record identity: [Symbol]
           family: [Symbol]
           title: [LibraryNonemptyString optional: #t]
           subdomain: [Symbol optional: #t]
           papers: [(List Any) optional: #t]
           parent: [Any optional: #t]
           revision: [LibraryNonemptyString optional: #t]
           factor-implications: [(List Any) optional: #t]
           quint-module: [LibraryNonemptyString]
           quint-file: [LibraryNonemptyString]
           domain-dir: [LibraryNonemptyString]
           rules: [(List QuintRuleRow)]
           dependencies: [(List QuintDepRow)]
           invariant: [LibraryNonemptyString]
           limits: [LibraryNonemptyString]
           gallery-profile: [LibraryGalleryProfileContract optional: #t]))
  sealed: #t)

;; Alias of universal LibraryRenderObligationContract for Quint cases (10.223).
(def QuintGalleryRenderObligationType LibraryRenderObligationContract)

(def (safe-quint-basename? f) => :boolean
  (if (and (string? f)
           (> (string-length f) 4)
           (string-ends-with? f ".qnt")
           (not (char=? (string-ref f 0) #\-))
           (not (ormap (lambda (c)
                         (or (char=? c #\/) (char=? c #\\) (char=? c #\nul)))
                       (string->list f)))
           (not (let ((len (string-length f)))
                  (let loop ((i 0))
                    (cond
                     ((>= (+ i 1) len) #f)
                     ((and (char=? (string-ref f i) #\.)
                           (char=? (string-ref f (+ i 1)) #\.))
                      #t)
                     (else (loop (+ i 1))))))))
      #t
      #f))

(def (safe-quint-domain-dir? dir) => :boolean
  (if (and (string? dir)
           (or (string-starts-with? dir "threat/")
               (string-starts-with? dir "engineering/"))
           (not (ormap (lambda (c) (or (char=? c #\\) (char=? c #\nul)))
                       (string->list dir)))
           (let ((segs (string-split dir #\/)))
             (and (>= (length segs) 2)
                  (andmap (lambda (seg)
                            (and (> (string-length seg) 0)
                                 (not (string=? seg "."))
                                 (not (string=? seg ".."))))
                          segs))))
      #t
      #f))

(def (safe-quint-ident? s) => :boolean
  (if (and (string? s)
           (> (string-length s) 0)
           (let ((c0 (string-ref s 0))
                 (len (string-length s)))
             (and (or (and (char>=? c0 #\A) (char<=? c0 #\Z))
                      (and (char>=? c0 #\a) (char<=? c0 #\z))
                      (char=? c0 #\_))
                  (let loop ((i 1))
                    (or (= i len)
                        (let ((c (string-ref s i)))
                          (and (or (and (char>=? c #\A) (char<=? c #\Z))
                                   (and (char>=? c #\a) (char<=? c #\z))
                                   (and (char>=? c #\0) (char<=? c #\9))
                                   (char=? c #\_))
                               (loop (+ i 1)))))))))
      #t
      #f))

(define-type (QuintDomainModelType @ QuintDomainModelShape)
  identity: 'quint/domain-model
  .element?:
  (lambda (m)
    (and (element? QuintDomainModelShape m)
         (safe-quint-ident? (.get m quint-module))
         (safe-quint-basename? (.get m quint-file))
         (safe-quint-domain-dir? (.get m domain-dir)))))

(define-type (ThreatDomainModelType @ QuintDomainModelType)
  identity: 'quint/threat-domain-model
  .element?:
  (lambda (m)
    (and (element? QuintDomainModelType m)
         (string-starts-with? (.get m domain-dir) "threat/"))))

(define-type (EngineeringDomainModelType @ QuintDomainModelType)
  identity: 'quint/engineering-domain-model
  .element?:
  (lambda (m)
    (and (element? QuintDomainModelType m)
         (string-starts-with? (.get m domain-dir) "engineering/"))))

;; Shared sealed catalog entry contracts (10.205): eliminates 95 identical per-model types.ss files.
(define-type
  (EngineeringCatalogConfigContract @
   (Record entry: [EngineeringDomainModelType]))
  sealed: #t)

(define-type
  (ThreatCatalogConfigContract @
   (Record entry: [ThreatDomainModelType]))
  sealed: #t)

(define-type (QuintTimeout @ Type.)
  identity: 'quint/timeout
  .element?: (lambda (v) (and (exact-integer? v) (>= v 1) (<= v 120))))

(define-type (QuintSeed @ Type.)
  identity: 'quint/seed
  .element?: (lambda (v) (and (exact-integer? v) (>= v 1))))

(define-type QuintStepKind
  (Or (Exactly "typecheck")
      (Exactly "deterministic-traces")
      (Exactly "bounded-safety")
      (Exactly "required-countermodel")))

(define-type QuintExpectedExit
  (Or (Exactly 0) (Exactly 1)))

(define-type
  (QuintCheckStepShape @
   (Record label: [LibraryNonemptyString]
           command: [(List LibraryNonemptyString)]
           expected-exit: [QuintExpectedExit]
           kind: [QuintStepKind]
           dropped-guard: [LibraryNonemptyString optional: #t]
           expected-itf-predicate: [LibraryNonemptyString optional: #t]))
  sealed: #t)

(define-type (QuintCheckStep @ QuintCheckStepShape)
  identity: 'quint/check-step
  .element?:
  (lambda (step)
    (and (element? QuintCheckStepShape step)
         (let ((kind (.get step kind))
               (exit-code (.get step expected-exit)))
           (cond
            ((equal? kind "required-countermodel")
             (and (= exit-code 1)
                  (.slot? step 'dropped-guard)
                  (.slot? step 'expected-itf-predicate)))
            (else (= exit-code 0)))))))

(define-type
  (QuintPolicyType @
   (Record quint-version: [LibraryNonemptyString]
           apalache-version: [LibraryNonemptyString]
           timeout: [QuintTimeout]))
  sealed: #t)

(define-type
  (QuintProfileType @
   (Record identity: [Symbol]
           model: [QuintDomainModelType]
           seed: [QuintSeed]
           positive-depth: [QuintDepth]
           negative-depth: [QuintDepth]
           require-countermodels?: [Bool]))
  sealed: #t)

(define-type
  (QuintPlanShape @
   (Record module: [LibraryNonemptyString]
           file: [LibraryNonemptyString]
           quint-version: [LibraryNonemptyString]
           apalache-version: [LibraryNonemptyString]
           seed: [QuintSeed]
           positive-depth: [QuintDepth]
           negative-depth: [QuintDepth]
           timeout: [QuintTimeout]
           steps: [(List QuintCheckStep)]))
  sealed: #t)

(define-type (QuintPlanType @ QuintPlanShape)
  identity: 'quint/plan
  .element?:
  (lambda (plan)
    (and (element? QuintPlanShape plan)
         (let ((steps (.get plan steps)))
           (and (pair? steps)
                (and (find (lambda (s) (equal? (.get s kind) "typecheck")) steps) #t))))))

(define-type QuintGuardClassification
  (Or (Exactly 'essential)
      (Exactly 'precondition)
      (Exactly 'redundant)
      (Exactly 'under-modeled)
      (Exactly 'unwitnessed)))

(define-type
  (QuintGuardAuditEntryType @
   (Record guard-id: [Symbol]
           classification: [QuintGuardClassification]
           in-ast?: [Bool]
           witnessed?: [Bool]
           witness: [LibraryNonemptyString optional: #t]
           rationale: [LibraryNonemptyString optional: #t]))
  sealed: #t)

(define-type
  (QuintGuardAuditReportShape @
   (Record model-identity: [Symbol]
           declared-guards: [(List Symbol)]
           ast-guards: [(List Symbol)]
           witnessed-guards: [(List Symbol)]
           unwitnessed-guards: [(List Symbol)]
           undeclared-ast-guards: [(List Symbol)]
           entries: [(List QuintGuardAuditEntryType)]
           passed?: [Bool]))
  sealed: #t)

(define-type (QuintGuardAuditReportType @ QuintGuardAuditReportShape)
  identity: 'quint/guard-audit-report
  .element?:
  (lambda (report)
    (and (element? QuintGuardAuditReportShape report)
         (or (not (.get report passed?))
             (and (null? (.get report unwitnessed-guards))
                  (null? (.get report undeclared-ast-guards))
                  (andmap (lambda (e)
                            (or (not (eq? (.get e classification) 'essential))
                                (.get e witnessed?)))
                          (.get report entries)))))))

(define-type
  (QuintMethodsContractsShape @
   (Record policy: [Type]
           plan: [Type]
           profile: [Type]
           step: [Type]
           guard-audit: [Type]
           scope: [Type]))
  sealed: #t)

(define-type QuintMethodsScopeType
  (.cc
    (Record config: [QuintPolicyType]
            config-type: [Type]
            parse-spec: [(Function (list LibraryNonemptyString) (list Object))]
            project-readme: [(Function (list Object LibraryNonemptyString) (list LibraryNonemptyString))]
            plan: [(Function (list Object LibraryNonemptyString QuintProfileType QuintPolicyType) (list QuintPlanType))]
            audit-guards: [(Function (list Object LibraryNonemptyString) (list QuintGuardAuditReportType))]
            contracts: [QuintMethodsContractsShape])
    'identity 'quint-methods/scope))
