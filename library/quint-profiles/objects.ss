;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Formal 3-Axis Orthogonal Quint Profile Namespace (RFC 45-111 & Yuanxu Design 165).
;;; Every profile is a first-class POO value exported by this owning module:
;;;   1. assurance.*  — HOW thoroughly to verify (tool-agnostic verification tier)
;;;   2. bound.*      — WHAT finite search-bound envelope (diameter-based, zero magic numbers in names)
;;;   3. governance.* — NON-NEGOTIABLE Band-5 monotonic assurance floor (meet lattice)
(import :clan/poo/object
        (only-in :clan/poo/type validate)
        (only-in :tao3k/yuanxu/module-system/convergence/types
                 make-slot-spec make-global-profile by-tag)
        (only-in :tao3k/yuanxu/module-system/convergence/bridge
                 converge-selected-graph apply-graph-runtime-overlay)
        (only-in :deterministic-engineering/library/quint-methods/types
                 LibraryGalleryProfileContract
                 QuintDomainModelType
                 QuintGalleryRenderObligationType
                 QuintProfileType))
(export QuintModelSlotSpecs
        QuintModelDefaultSlots
        QuintStatelessModelDefaultSlots
        QuintModelGovernanceFloor
        QuintAssuranceProfiles
        QuintBoundProfiles
        QuintGovernanceProfiles
        QuintRenderProfiles
        QuintProfileRegistry
        converge-quint-graph
        apply-quint-runtime-profile
        quint-model->verification-profile
        quint-model->gallery-obligation)

;; Monotonic boolean meet: once #t is demanded (e.g. by Band 5 GovernanceFloor),
;; no peer or override can weaken it back to #f.
(def (monotonic-require-meet (a : :boolean) (b : :boolean)) => :boolean
  (if (or a b) #t #f))

;; Standardized Yuanxu Design 165 slot contracts shared by all co-located Quint models.
(def QuintModelSlotSpecs
  (list
    (make-slot-spec 'verify-depth
      stage: 'assembly
      combiner: 'exclusive
      default: 12)
    (make-slot-spec 'countermodel-depth
      stage: 'assembly
      combiner: 'exclusive
      default: 6)
    (make-slot-spec 'require-countermodels?
      stage: 'assembly
      combiner: 'meet
      default: #f
      meet: monotonic-require-meet)
    (make-slot-spec 'require-emergent-invariants?
      stage: 'assembly
      combiner: 'meet
      default: #f
      meet: monotonic-require-meet)
    (make-slot-spec 'verification-mode
      stage: 'runtime
      combiner: 'exclusive
      default: 'bounded-proof
      allowed: '(syntax-only deterministic-trace bounded-proof mbt-oracle))
    (make-slot-spec 'seed
      stage: 'runtime
      combiner: 'exclusive
      default: 7)
    (make-slot-spec 'gallery-profile
      stage: 'assembly
      combiner: 'exclusive
      default: #f)))

(def QuintModelDefaultSlots
  (.o verify-depth: 12
      countermodel-depth: 6
      require-countermodels?: #t
      require-emergent-invariants?: #t
      verification-mode: 'bounded-proof
      seed: 7))

;; Defaults for pure/stateless reference Quint models (no countermodel floor).
(def QuintStatelessModelDefaultSlots
  (.o verify-depth: 12
      countermodel-depth: 4
      require-countermodels?: #f ;; defense-audit:allow-negative-control
      require-emergent-invariants?: #f ;; defense-audit:allow-negative-control
      verification-mode: 'deterministic-trace
      seed: 7))

;; Band 5 Monotonic Security/Assurance Floor for stateful Quint models.
(def QuintModelGovernanceFloor
  (.o require-countermodels?: #t
      require-emergent-invariants?: #t))

;; ── Axis 1: assurance.* (HOW thoroughly to verify; runtime-switchable without recompiling) ──
(def QuintAssuranceProfiles
  (.o
    syntax-only:
    (make-global-profile 'assurance.syntax-only
      (list (by-tag 'quint.model))
      (.o verification-mode: 'syntax-only))
    deterministic-trace:
    (make-global-profile 'assurance.deterministic-trace
      (list (by-tag 'quint.model))
      (.o verification-mode: 'deterministic-trace))
    bounded-proof:
    (make-global-profile 'assurance.bounded-proof
      (list (by-tag 'quint.model))
      (.o verification-mode: 'bounded-proof))
    mbt-oracle:
    (make-global-profile 'assurance.mbt-oracle
      (list (by-tag 'quint.property.mbt-ready))
      (.o verification-mode: 'mbt-oracle))))

;; ── Axis 2: bound.* (WHAT finite diameter envelope; no tool names or magic integers) ──
(def QuintBoundProfiles
  (.o
    fast:
    (make-global-profile 'bound.fast
      (list (by-tag 'quint.model))
      (.o verify-depth: 6 countermodel-depth: 4))
    standard:
    (make-global-profile 'bound.standard
      (list (by-tag 'quint.model))
      (.o verify-depth: 12 countermodel-depth: 6))
    compact:
    (.o verify-depth: 10 countermodel-depth: 6)
    extended-counterexample:
    (.o verify-depth: 10 countermodel-depth: 9)
    deep-counterexample:
    (.o verify-depth: 12 countermodel-depth: 9)))

;; ── Axis 3: governance.* (Band 4a/5 monotonic assurance floors) ──
(def QuintGovernanceProfiles
  (.o
    mandatory-countermodels:
    (make-global-profile 'governance.mandatory-countermodels
      (list (by-tag 'quint.property.stateful))
      (.o require-countermodels?: #t))
    zero-trust-assurance:
    (make-global-profile 'governance.zero-trust-assurance
      (list (by-tag 'quint.property.stateful))
      (.o require-countermodels?: #t
          require-emergent-invariants?: #t))))

;; ── Axis 4: render.* (Top-conference Gallery Profile values for declarative rendering, 10.223) ──
(def QuintRenderProfiles
  (.o
    iclr-framework:
    (make-global-profile 'render.iclr-framework
      (list (by-tag 'quint.model))
      (.o gallery-profile:
          (validate LibraryGalleryProfileContract
            (.o preset-id: "iclr-framework"
                venues: '(iclr neurips)
                patterns: '(framework architecture)
                tiers: '(oral spotlight)
                license-filter: 'cc-by-only
                runtime-mode: 'ar-native
                target-image: "figure.png"
                visual: (.o style: 'editorial-illustrated
                            text-density: 'minimal
                            metaphor-mode: 'narrative-scene
                            color-mood: 'vibrant-editorial
                            max-words-per-label: 4)
                prompt-hint: "Two-zone ICLR/NeurIPS architectural overview separating reusable formal invariants from bounded state transitions."))))
    cvpr-pipeline:
    (make-global-profile 'render.cvpr-pipeline
      (list (by-tag 'quint.model))
      (.o gallery-profile:
          (validate LibraryGalleryProfileContract
            (.o preset-id: "cvpr-pipeline"
                venues: '(cvpr icml)
                patterns: '(pipeline architecture)
                license-filter: 'all
                runtime-mode: 'ar-native
                target-image: "figure.png"
                prompt-hint: "Three-stage ICML/CVPR technical pipeline illustrating sequential phases, state handoffs, and safety boundaries."))))
    neurips-conceptual:
    (make-global-profile 'render.neurips-conceptual
      (list (by-tag 'quint.model))
      (.o gallery-profile:
          (validate LibraryGalleryProfileContract
            (.o preset-id: "neurips-conceptual"
                venues: '(neurips acl iclr)
                patterns: '(conceptual teaser)
                license-filter: 'all
                runtime-mode: 'ar-native
                target-image: "figure.png"
                prompt-hint: "Conceptual NeurIPS/ACL visual narrative contrasting safe transitions against adversarial countermodel failure modes."))))))

;; Canonical dotted-namespace registry auto-discovered via profile-catalog: on QuintProfiles.
;; Uses object<-alist so dotted symbols ('assurance.bounded-proof) are flat keys,
;; while QuintAssuranceProfiles / QuintBoundProfiles / QuintGovernanceProfiles / QuintRenderProfiles
;; remain clean nested POO objects for direct Scheme callers.
(def QuintProfileRegistry
  (object<-alist
    (list
      (cons 'assurance.syntax-only (.get QuintAssuranceProfiles syntax-only))
      (cons 'assurance.deterministic-trace (.get QuintAssuranceProfiles deterministic-trace))
      (cons 'assurance.bounded-proof (.get QuintAssuranceProfiles bounded-proof))
      (cons 'assurance.mbt-oracle (.get QuintAssuranceProfiles mbt-oracle))
      (cons 'bound.fast (.get QuintBoundProfiles fast))
      (cons 'bound.standard (.get QuintBoundProfiles standard))
      (cons 'bound.compact (.get QuintBoundProfiles compact))
      (cons 'bound.extended-counterexample (.get QuintBoundProfiles extended-counterexample))
      (cons 'bound.deep-counterexample (.get QuintBoundProfiles deep-counterexample))
      (cons 'governance.mandatory-countermodels (.get QuintGovernanceProfiles mandatory-countermodels))
      (cons 'governance.zero-trust-assurance (.get QuintGovernanceProfiles zero-trust-assurance))
      (cons 'render.iclr-framework (.get QuintRenderProfiles iclr-framework))
      (cons 'render.cvpr-pipeline (.get QuintRenderProfiles cvpr-pipeline))
      (cons 'render.neurips-conceptual (.get QuintRenderProfiles neurips-conceptual)))))

(def QuintGovernanceRegistry
  (object<-alist
    (list
      (cons 'governance.mandatory-countermodels (.get QuintGovernanceProfiles mandatory-countermodels))
      (cons 'governance.zero-trust-assurance (.get QuintGovernanceProfiles zero-trust-assurance)))))

(def (converge-quint-graph graph (extra-registry #f))
  ;; Merge built-in QuintProfileRegistry -> caller extra-registry -> QuintGovernanceRegistry
  ;; so custom profiles never drop built-in assurance/bound/render profiles AND untrusted
  ;; caller registries can never shadow or weaken mandatory Band-5 governance floors.
  (when (and extra-registry (not (object? extra-registry)))
    (error "converge-quint-graph: extra-registry must be a POO object or #f" extra-registry))
  (def effective-registry
    (if extra-registry
      (.+ (.+ QuintProfileRegistry extra-registry) QuintGovernanceRegistry)
      QuintProfileRegistry))
  (converge-selected-graph graph
    global-profile-registry: effective-registry
    module-profile-registry: effective-registry))

(def (apply-quint-runtime-profile graph assembly-result runtime-overrides)
  (apply-graph-runtime-overlay graph assembly-result runtime-overrides))

;; Project a validated QuintProfileType directly from a .qnt-SSOT model + optional converged slots.
(def (quint-model->verification-profile target-model (effective-slots #f))
  (validate QuintDomainModelType target-model)
  (when (and effective-slots (not (object? effective-slots)))
    (error "quint-model->verification-profile: effective-slots must be a POO object or #f" effective-slots))
  (def pos-depth
    (if (and effective-slots (.slot? effective-slots 'verify-depth))
      (.ref effective-slots 'verify-depth)
      12))
  (def neg-depth
    (if (and effective-slots (.slot? effective-slots 'countermodel-depth))
      (.ref effective-slots 'countermodel-depth)
      6))
  (def seed-val
    (if (and effective-slots (.slot? effective-slots 'seed))
      (.ref effective-slots 'seed)
      7))
  (def req-cm?
    (if (and effective-slots (.slot? effective-slots 'require-countermodels?))
      (.ref effective-slots 'require-countermodels?)
      (string-prefix? "engineering/" (.get target-model domain-dir))))
  (validate QuintProfileType
    (.o identity: (.get target-model identity)
        model: target-model
        seed: seed-val
        positive-depth: pos-depth
        negative-depth: neg-depth
        require-countermodels?: req-cm?)))

(def (suggest-preset-for-domain-dir (dir : :string)) => :string
  (cond
    ((or (string-prefix? "engineering/concurrency/" dir)
         (string-prefix? "engineering/parallel/" dir)
         (string-prefix? "engineering/gc/" dir))
     "cvpr-pipeline")
    ((string-prefix? "threat/" dir)
     "neurips-conceptual")
    (else "iclr-framework")))

;; Project a sealed QuintGalleryRenderObligationType from any Subdomain / Sub-subdomain / Case
;; model + optional converged slots, giving LLMs a progressive natural-language entry (10.223).
(def (quint-model->gallery-obligation target-model (effective-slots #f))
  (validate QuintDomainModelType target-model)
  (when (and effective-slots (not (object? effective-slots)))
    (error "quint-model->gallery-obligation: effective-slots must be a POO object or #f" effective-slots))
  (def dir (.get target-model domain-dir))
  (def id-sym (.get target-model identity))
  (def explicit-profile
    (and (.slot? target-model 'gallery-profile)
         (.ref target-model 'gallery-profile)))
  (def slot-profile
    (and effective-slots
         (.slot? effective-slots 'gallery-profile)
         (.ref effective-slots 'gallery-profile)))
  (def chosen (or explicit-profile slot-profile))
  (def suggested (suggest-preset-for-domain-dir dir))
  (if chosen
      (let* ((validated (validate LibraryGalleryProfileContract chosen))
             (preset (.get validated preset-id))
             (target (if (.slot? validated 'target-image) (.ref validated 'target-image) "figure.png")))
        (validate QuintGalleryRenderObligationType
          (.o identity: id-sym
              scope-kind: 'case
              subject-path: dir
              declared?: #t
              gallery-profile: validated
              suggested-preset-id: preset
              progressive-entry:
              (string-append
                "Case `" (symbol->string id-sym) "` (" dir ") declares gallery-profile preset `"
                preset "` targeting `" target "`. If `" target "` is missing, run "
                "@deterministic-engineering/render (/gallery + /generative) in AR-native or Marlin mode "
                "to retrieve top-conference references, induce StyleGrammar, generate the explanatory diagram, and record its FidelityAuditReport."))))
      (validate QuintGalleryRenderObligationType
        (.o identity: id-sym
            scope-kind: 'case
            subject-path: dir
            declared?: #f
            suggested-preset-id: suggested
            progressive-entry:
            (string-append
              "Case `" (symbol->string id-sym) "` (" dir ") has no declared `gallery-profile:` yet. "
              "Step 1: add a `gallery-profile:` value (LibraryGalleryProfileContract, suggested preset `"
              suggested "`) to `" dir "/objects.ss` (or select `render." suggested "` in init.ss). "
              "Step 2: invoke @deterministic-engineering/render (/gallery + /generative) to generate and audit its explanatory diagram(s) so this mechanism is never undocumented.")))))
