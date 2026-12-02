;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;;; Shared Library declaration vocabulary. Types only: no objects, IO or Engine.
(import
  :clan/poo/object
  (only-in :clan/poo/type Type Type. Object define-type element? raise-type-error)
  (only-in :clan/poo/type Symbol String Bool List Record Pair Exactly)
  (only-in :clan/poo/recursive/validation close-validation closed? closed-ref)
  (only-in :clan/poo/types/object-contract ObjectContract. refine)
  (only-in :tao3k/yuanxu/types/contracts YuanxuContract. yuanxu-predicate-type))
(export
  LibraryDeclarationContract
  LibraryDeclarationShape
  LibraryReferenceContract
  LibraryAssetContract
  LibraryPremiseContract
  LibraryClaimContract
  LibraryMethodShape
  LibraryMethodBindingShape
  LibraryModelShape
  LibraryMethodKind
  LibraryDefinitionRole
  LibraryStrength
  LibraryNonemptyString
  LibrarySafeRelativePath
  LibrarySymbolPair
  LibrarySymbolTriple
  LibraryScopeBinding
  LibraryRenderScopeKind
  LibraryGalleryVenue
  LibraryGalleryPattern
  LibraryGalleryTier
  LibraryGalleryLicenseFilter
  LibraryGalleryRuntimeMode
  LibraryVisualStyle
  LibraryTextDensity
  LibraryMetaphorMode
  LibraryColorMood
  LibraryLayoutArchetype
  LibraryExplanationDepth
  LibraryVisualOptionsContract
  LibraryRenderArtifactContract
  LibraryGalleryProfileContract
  LibraryImageProfileContract
  LibraryRenderObligationContract
  LibraryRuleCatalogShape
  LibraryCatalogConfigContract
  library-catalog-scope-contract
  library-image-scope-contract
  library-definition-contract
  LibraryScopeType.)
(define-type
  (LibraryNonemptyString @ Type.)
  .element?:
  (lambda (value) (and (string? value) (> (string-length value) 0))))
(def (safe-relative-library-path? value) => :boolean
  (if (and (string? value)
           (> (string-length value) 0)
           (let ((c0 (string-ref value 0)))
             (and (not (char=? c0 #\/))
                  (not (char=? c0 #\-))))
           (not (and (>= (string-length value) 2)
                     (let ((c0 (string-ref value 0)))
                       (and (or (and (char>=? c0 #\A) (char<=? c0 #\Z))
                                (and (char>=? c0 #\a) (char<=? c0 #\z)))
                            (char=? (string-ref value 1) #\:)))))
           (not (ormap (lambda (c) (or (char=? c #\\) (char=? c #\nul)))
                       (string->list value)))
           (andmap (lambda (seg)
                     (and (> (string-length seg) 0)
                          (not (string=? seg "."))
                          (not (string=? seg ".."))))
                   (string-split value #\/)))
      #t
      #f))
(define-type
  (LibrarySafeRelativePath @ Type.)
  identity: 'library/safe-relative-path
  .element?: safe-relative-library-path?)
(define-type LibrarySymbolPair
  (Pair Symbol (Pair Symbol (Exactly '()))))

(define-type LibrarySymbolTriple
  (Pair Symbol LibrarySymbolPair))

;; Shared wire binding: selected usage, scope kind and nonempty basis reference.
;; This shape does not establish digest validity, currentness or authority.
(define-type LibraryScopeBinding
  (Pair Symbol (Pair Symbol (Pair LibraryNonemptyString (Exactly '())))))

;; Shared domain Catalog publication; language drivers do not own domain meaning.
(def LibraryRuleCatalogShape
  (.cc ObjectContract. 'identity 'library/rule-catalog
    'extra-fields 'delegate 'constraints (list Object)
    'responsibilities
    (.o identity: Symbol
        rules: (List LibrarySymbolTriple)
        factor-implications: (List LibrarySymbolTriple)
        dependencies: (List LibrarySymbolPair))))
(def LibraryCatalogConfigContract
  (.cc YuanxuContract. 'identity 'library/catalog-config
    'value-contract
    (.cc ObjectContract. 'responsibilities (.o entry: LibraryRuleCatalogShape))))
(def (library-catalog-scope-contract (identity : :symbol))
  (.cc YuanxuContract. 'identity identity
    'value-contract
    (refine
      (.cc ObjectContract. 'extra-fields 'delegate 'constraints (list Object) 'responsibilities
        (.o entry: LibraryRuleCatalogShape
            config: (.get LibraryCatalogConfigContract value-contract)))
      (lambda (value location)
        (cond
          ((not (eq? (.get value entry) (.get value config entry)))
           (list (.o kind: 'library/catalog-owner-mismatch path: location)))
          ((and (.slot? value 'image-profile)
                (not (element? LibraryImageProfileContract (.get value image-profile))))
           (list (.o kind: 'library/image-profile-invalid path: location)))
          ((and (.slot? value 'image-profile)
                (not (eq? (.get value image-profile scope-identity) (.get value entry identity))))
           (list (.o kind: 'library/image-profile-scope-mismatch path: location)))
          (else '()))))))
(def (library-image-scope-contract (identity : :symbol))
  (.cc YuanxuContract. 'identity identity
    'value-contract
    (refine
      (.cc ObjectContract. 'extra-fields 'delegate 'constraints (list Object) 'responsibilities
        (.o entry: LibraryRuleCatalogShape
            config: (.get LibraryCatalogConfigContract value-contract)
            image-profile: LibraryImageProfileContract))
      (lambda (value location)
        (cond
          ((not (eq? (.get value entry) (.get value config entry)))
           (list (.o kind: 'library/catalog-owner-mismatch path: location)))
          ((not (eq? (.get value image-profile scope-identity) (.get value entry identity)))
           (list (.o kind: 'library/image-profile-scope-mismatch path: location)))
          (else '()))))))

(def (finite-type (identity-values : :symbol) (choices : :list))
  (yuanxu-predicate-type identity-values (lambda (value) (and (memq value choices) #t))))
(def LibraryDefinitionRole
  (finite-type
   'library/definition-role
   '(generic-model specialization integration organization policy method catalog mapping)))
(def LibraryMethodKind
  (finite-type
   'library/method-kind
   '(application-reasoning
     model-projection
     content-observation
     implementation-execution
     model-verification
     theorem-check)))
(def LibraryStrength
  (finite-type
   'library/strength
   '(authored-conditional
     finite-model
     arithmetic
     execution
     language-validation
     correspondence
     research-hypothesis)))
(def LibraryRenderScopeKind
  (finite-type
   'library/render-scope-kind
   '(project module directory subdomain case)))
(def LibraryGalleryVenue
  (finite-type
   'library/gallery-venue
   '(iclr icml neurips cvpr acl aaai)))
(def LibraryGalleryPattern
  (finite-type
   'library/gallery-pattern
   '(architecture comparison conceptual framework pipeline results taxonomy teaser)))
(def LibraryGalleryTier
  (finite-type
   'library/gallery-tier
   '(oral spotlight)))
(def LibraryGalleryLicenseFilter
  (finite-type
   'library/gallery-license-filter
   '(all cc-by-only)))
(def LibraryGalleryRuntimeMode
  (finite-type
   'library/gallery-runtime-mode
   '(ar-native marlin-agent-core ts-ecosystem hybrid)))
(def LibraryVisualStyle
  (finite-type
   'library/visual-style
   '(schematic editorial-illustrated isometric-3d hand-drawn-academic story-storyboard)))
(def LibraryTextDensity
  (finite-type
   'library/text-density
   '(minimal concise detailed)))
(def LibraryMetaphorMode
  (finite-type
   'library/metaphor-mode
   '(literal symbolic-icons narrative-scene)))
(def LibraryColorMood
  (finite-type
   'library/color-mood
   '(academic-pastel vibrant-editorial blueprint-technical high-contrast-vivid)))
(def LibraryLayoutArchetype
  (finite-type
   'library/layout-archetype
   '(phase-plane-and-circuit
     payoff-threshold-curve
     protocol-swimlane
     isometric-taint-stack
     state-transition-lattice
     contrast-matrix
     multi-panel-paper)))
(def LibraryExplanationDepth
  (finite-type
   'library/explanation-depth
   '(overview mechanism-principle formal-proof)))
;; Visual expressiveness & text-relief options so LLMs render vivid, lively mechanism
;; illustrations instead of text-heavy box-and-arrow walls (10.223).
(define-type
  (LibraryVisualOptionsContract
   @
   (Record
     style: [LibraryVisualStyle optional: #t]
     text-density: [LibraryTextDensity optional: #t]
     metaphor-mode: [LibraryMetaphorMode optional: #t]
     color-mood: [LibraryColorMood optional: #t]
     layout-archetype: [LibraryLayoutArchetype optional: #t]
     explanation-depth: [LibraryExplanationDepth optional: #t]
     mechanism-primitives: [(List LibraryNonemptyString) optional: #t]
     max-words-per-label: [(yuanxu-predicate-type
                            'library/max-words-per-label
                            (lambda (n) (and (exact-integer? n) (>= n 1) (<= n 16))))
                           optional: #t]
     vivid-motifs: [(List LibraryNonemptyString) optional: #t]))
  sealed:
  #t)
;; Open-extensible explanatory figure/illustration artifact for any project, module,
;; directory, subdomain, or case (10.223). render-kind is intentionally open text
;; (e.g. "architecture-overview", "directory-map", "workflow", "protocol-diagram",
;; "threat-surface", "implementation-walkthrough").
(define-type
  (LibraryRenderArtifactContract
   @
   (Record
     id: [LibraryNonemptyString]
     render-kind: [LibraryNonemptyString]
     title: [LibraryNonemptyString optional: #t]
     purpose: [LibraryNonemptyString optional: #t]
     target-image: [LibrarySafeRelativePath]
     preset-id: [LibraryNonemptyString optional: #t]
     venues: [(List LibraryGalleryVenue) optional: #t]
     patterns: [(List LibraryGalleryPattern) optional: #t]
     tiers: [(List LibraryGalleryTier) optional: #t]
     visual: [LibraryVisualOptionsContract optional: #t]
     prompt-hint: [LibraryNonemptyString optional: #t]))
  sealed:
  #t)
;; Universal declarative Gallery Profile value attachable to ANY project, module,
;; directory, subdomain, or case contract (10.223). Sealed to reject API keys or
;; uncontracted slots while keeping explanatory render kinds open.
(define-type
  (LibraryGalleryProfileContract
   @
   (Record
     scope-kind: [LibraryRenderScopeKind optional: #t]
     subject-path: [LibrarySafeRelativePath optional: #t]
     preset-id: [LibraryNonemptyString]
     venues: [(List LibraryGalleryVenue)]
     patterns: [(List LibraryGalleryPattern)]
     tiers: [(List LibraryGalleryTier) optional: #t]
     license-filter: [LibraryGalleryLicenseFilter optional: #t]
     runtime-mode: [LibraryGalleryRuntimeMode optional: #t]
     target-image: [LibrarySafeRelativePath optional: #t]
     artifacts: [(List LibraryRenderArtifactContract) optional: #t]
     visual: [LibraryVisualOptionsContract optional: #t]
     prompt-hint: [LibraryNonemptyString optional: #t]))
  sealed:
  #t)
;; First-class Scope-bound Image Profile exported on a module's interface.ss Scope
;; (core.exports.image-profile), binding the module Scope identity to a distinct
;; mechanism-principle layout archetype, real Gallery commit/references, and
;; co-located figure.profile.json SHA-256 manifest (10.223).
(define-type
  (LibraryImageProfileContract
   @
   (Record
     scope-identity: [Symbol]
     layout-archetype: [LibraryLayoutArchetype]
     explanation-depth: [LibraryExplanationDepth]
     mechanism-primitives: [(List LibraryNonemptyString)]
     gallery-commit: [LibraryNonemptyString]
     reference-ids: [(List LibraryNonemptyString)]
     target-image: [LibrarySafeRelativePath]
     profile-file: [LibrarySafeRelativePath]
     runtime-mode: [LibraryGalleryRuntimeMode optional: #t]
     visual: [LibraryVisualOptionsContract optional: #t]))
  sealed:
  #t)
;; Universal render obligation projected for any project, module, directory, subdomain,
;; or case so LLMs receive a progressive natural-language entry without omissions.
(define-type
  (LibraryRenderObligationContract
   @
   (Record
     identity: [Symbol]
     scope-kind: [LibraryRenderScopeKind]
     subject-path: [LibrarySafeRelativePath]
     declared?: [Bool]
     gallery-profile: [LibraryGalleryProfileContract optional: #t]
     suggested-preset-id: [LibraryNonemptyString]
     progressive-entry: [LibraryNonemptyString]))
  sealed:
  #t)
(define-type
  (LibraryReferenceContract
   @
   (Record
     identity: [Symbol]
     revision: [LibraryNonemptyString]
     owner: [Symbol]))
  sealed:
  #t)
(define-type
  (LibraryAssetContract
   @
   (Record [LibraryReferenceContract]
           kind: [(finite-type 'library/asset-kind '(scheme quint lean rust sysml org mapping))]
           relative-path: [LibraryNonemptyString]))
  sealed:
  #t)
(define-type
  (LibraryPremiseContract
   @
   (Record
     identity: [Symbol]
     statement: [LibraryNonemptyString]
     inputs: [(List Symbol)]))
  sealed:
  #t)
(define-type
  (LibraryClaimContract
   @
   (Record
     identity: [Symbol]
     meaning: [LibraryNonemptyString]
     premises: [(List Symbol)]
     duties: [(List Symbol)]
     strength: [LibraryStrength]))
  sealed:
  #t)
(def LibraryDeclarationShape
  (.cc ObjectContract. 'identity 'library/declaration
       'responsibilities (.o
                           identity: Symbol
                           family: Symbol
                           source-owner: Symbol
                           applicability: (List Symbol)
                           role-contracts: (List Type)
                           extension-expectations: (List Symbol))))
;; The sole authored Library contract generation. Family declarations inherit it;
;; definitions, Scope values, Profiles, Scenarios and views carry references.
(def LibraryDeclarationContract
  (.cc YuanxuContract. 'identity 'library/declaration
       'contract-version "V1" 'value-contract LibraryDeclarationShape))
(def LibraryModelShape
  (.cc ObjectContract. 'identity 'library/model
       'responsibilities
       (.o
         identity: Symbol
         role: LibraryDefinitionRole
         family: Symbol
         declaration-contract: Type
         contract: Type
         parent: (yuanxu-predicate-type 'library/parent (lambda (value) (or (not value) (object? value))))
         revision: LibraryNonemptyString
         lifecycle: (List Symbol)
         rules: (List LibrarySymbolTriple)
         dependencies: (List LibrarySymbolPair)
         input-demands: (List Symbol)
         premises: (List LibraryPremiseContract)
         claims: (List LibraryClaimContract)
         limits: (List LibraryPremiseContract)
         qualification: Symbol
         assets: (List LibraryAssetContract)
         capabilities: (List Symbol)
         method-refs: (List LibraryReferenceContract))))
;; Ordinary descriptor construction, not a role registry or schema interpreter.
;; The expected descriptor comes from the source publication; submitted metadata
;; cannot select it. ObjectContract owns inherited shape and unknown-field checks.
(def (library-definition-contract (identity-value : :symbol) (role-value : :symbol) (family-value : :symbol) declaration-value shape-value)
  (.o (:: expected [YuanxuContract.])
      identity: identity-value
      role: role-value
      family: family-value
      declaration-contract: declaration-value
      value-contract:
      (refine
       shape-value
       (lambda (value location)
         (if (and
              (eq? (.ref value 'role) role-value)
              (eq? (.ref value 'family) family-value)
              (eq? (.ref value 'contract) expected)
              (eq? (.ref value 'declaration-contract) declaration-value))
             '()
             (list (.o
                     kind: 'library/association-mismatch
                     path: location)))))))

;; Inert expectations are definitions, not execution receipts or issuer callbacks.
(def LibraryOptionalReference
  (yuanxu-predicate-type
   'library/optional-reference
   (lambda (v) (or (not v) (element? LibraryReferenceContract v)))))
(def LibraryMethodShape
  (.cc ObjectContract. 'identity 'library/method
       'responsibilities
       (.o
         identity: Symbol
         revision: LibraryNonemptyString
         owner: Symbol
         role: LibraryDefinitionRole
         family: Symbol
         declaration-contract: Type
         contract: Type
         kind: LibraryMethodKind
         model-ids: (List Symbol)
         policy-ids: (List Symbol)
         claims: (List Symbol)
         modes: (List Symbol)
         strength: LibraryStrength
         signature: Type
         provider: Symbol
         operation: Symbol
         result-owner: Symbol
         result-kinds: (List Symbol)
         input-demands: (List Symbol)
         assets: (List LibraryAssetContract)
         premises: (List LibraryPremiseContract)
         limits: (List LibraryPremiseContract)
         program-ref: LibraryOptionalReference
         catalog-ref: LibraryOptionalReference
         mapping-ref: LibraryOptionalReference)))
;; Concrete owners specialize definition and operation with actual expected values.
(def LibraryMethodBindingShape
  (.cc ObjectContract. 'identity 'library/method-binding
       'responsibilities (.o
                           definition: LibraryMethodShape
                           provider: Symbol
                           operation-name: Symbol
                           operation: (yuanxu-predicate-type 'library/deferred-operation procedure?)
                           current!: (yuanxu-predicate-type 'library/deferred-currentness procedure?))))

;; One native Type prototype owns normalization of the shared three-node Scope.
;; Families supply their shapes and semantic contracts; no registry or issuer.
(def (library-closed-scope? shape value) => :boolean
  (if (and
       (element? shape value)
       (let (graph (.get value validation))
         (and
          (closed? graph)
          (eq? (.get value entry) (closed-ref graph 'entry))
          (eq? (.get value declaration) (closed-ref graph 'declaration))
          (eq? (.get value config) (closed-ref graph 'config))
          (eq? (.get value entry) (.get value config entry))
          (eq? (.get value declaration) (.get value config declaration)))))
      #t
      #f))
(define-type
  (LibraryScopeType. @ Type. scope-shape closed-shape entry-type declaration-type)
  .element?:
  (lambda (value)
    (if (and (object? value) (.slot? value 'validation))
        (library-closed-scope? closed-shape value)
        (and (element? scope-shape value)
             (eq? (.get value entry) (.get value config entry))
             (eq? (.get value declaration) (.get value config declaration)))))
  .validate:
  (lambda (value)
    (if (and (object? value) (.slot? value 'validation))
        (begin (unless (library-closed-scope? closed-shape value) (raise-type-error @ value)) value)
        (let ()
          (unless (element? scope-shape value) (raise-type-error @ value))
          (unless (and
                   (eq? (.get value entry) (.get value config entry))
                   (eq? (.get value declaration) (.get value config declaration)))
            (error "Library Config associations diverged before Scope normalization"))
          ;; Detach any outer ObjectContract wrapper installed by prior Config admission
          ;; so nested close-validation does not collide on active-validation-types for 'entry.
          (def raw-entry (.get value config entry))
          (def raw-declaration (.get value config declaration))
          (def plain-config (.o entry: raw-entry declaration: raw-declaration))
          (def graph
            (close-validation
             (lambda (reference)
               (def config-shape
                 (.cc ObjectContract. 'responsibilities
                      (.o
                        entry: (reference 'entry)
                        declaration: (reference 'declaration))))
               (list
                (list 'entry entry-type raw-entry)
                (list 'declaration declaration-type raw-declaration)
                (list 'config config-shape plain-config)))
             3))
          (.cc value 'entry (closed-ref graph 'entry)
               'declaration (closed-ref graph 'declaration)
               'config (closed-ref graph 'config) 'validation graph)))))
