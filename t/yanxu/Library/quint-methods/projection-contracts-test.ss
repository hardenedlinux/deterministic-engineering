;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Loader-owned qualification tests for library/quint-methods (10.204):
;;; hard sealed .qnt-SSOT Record contracts (mechanically blocking state/guards/transitions
;;; duplication in Scheme), native gerbil-parser LR spec/CST/SpanEdit/overlay composition,
;;; F3 guard audit, and languages.quint Config admission.
(import :std/test
        :clan/poo/object
        (only-in :clan/poo/type validate TypeError?)
        (only-in :clan/poo/mop/clos/objects clos-failure?)
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        (only-in :tao3k/yuanxu/configuration/json config-defaults)
        (only-in :deterministic-engineering/config Config)
        (only-in :deterministic-engineering/types
                 LibraryImageProfileContract
                 library-catalog-scope-contract
                 library-image-scope-contract)
        (only-in :deterministic-engineering/packages/quint-models/threat/execution/capabilities/objects
                 CapabilitiesModel)
        (only-in :deterministic-engineering/packages/quint-models/threat/execution/state-rollback/objects
                 StateRollbackModel)
        (only-in :deterministic-engineering/packages/quint-models/threat/zero-trust/zero-trust-pep-pdp/objects
                 ZeroTrustPepPdpModel)
        (only-in :deterministic-engineering/packages/quint-models/threat/identity/oauth-token-lifecycle/objects
                 OAuthTokenLifecycleModel)
        (only-in :deterministic-engineering/packages/quint-models/engineering/consensus/bft-quorum-lock/objects
                 BftQuorumLockModel)
        (only-in :deterministic-engineering/packages/quint-models/engineering/gc/tricolor-write-barrier/objects
                 TricolorWriteBarrierModel)
        (only-in :deterministic-engineering/packages/quint-models/engineering/parallel/hazard-pointers-tso/objects
                 HazardPointersTsoModel)
        (only-in :deterministic-engineering/packages/quint-models/engineering/defense/model-weight-inference-attestation/objects
                 ModelWeightInferenceAttestationModel)
        :deterministic-engineering/library/quint-methods/types
        :deterministic-engineering/library/quint-methods/objects
        :deterministic-engineering/library/quint-methods/methods
        :deterministic-engineering/library/quint-methods/grammar
        (only-in :deterministic-engineering/library/quint-profiles/types QuintConfigType)
        (only-in :deterministic-engineering/library/quint-profiles/objects
                 QuintRenderProfiles
                 QuintModelSlotSpecs
                 QuintStatelessModelDefaultSlots
                 converge-quint-graph
                 quint-model->verification-profile
                 quint-model->gallery-obligation)
        (only-in "../../../support/quint-model-qualification.ss" read-quint-model-source))
(export quint-methods-projection-contracts-test)

(def quint-methods-projection-contracts-test
  (test-suite "quint-methods hard .qnt-SSOT sealed contracts, native LR parser, and SpanEdit composer"
    (yuanxu-test-case "unknown prototype fails dispatch on quint-plan and quint-guard-audit"
      (def alien (.o identity: 'alien quint-module: "alien"))
      (def rollback-prof (quint-model->verification-profile StateRollbackModel))
      (def rollback-src (read-quint-model-source StateRollbackModel))
      (check-exception (quint-guard-audit alien rollback-src) clos-failure?)
      (check-exception
        (quint-plan alien rollback-src rollback-prof DefaultQuintPolicy)
        clos-failure?))

    (yuanxu-test-case "hard sealed QuintDomainModelType mechanically rejects ALL duplicated Quint AST slots in Scheme"
      (validate QuintDomainModelType ModelWeightInferenceAttestationModel)
      (validate EngineeringDomainModelType ModelWeightInferenceAttestationModel)
      (validate ThreatDomainModelType ZeroTrustPepPdpModel)
      (check-exception (validate ThreatDomainModelType TricolorWriteBarrierModel) TypeError?)
      (check-exception (validate EngineeringDomainModelType ZeroTrustPepPdpModel) TypeError?)
      ;; Every legacy Quint AST slot MUST throw TypeError on sealed QuintDomainModelShape:
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'state '((x "int" "0"))))
        TypeError?)
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'guards '((g "true"))))
        TypeError?)
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'transitions '((step "action step = h' = h"))))
        TypeError?)
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'safety "true"))
        TypeError?)
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'traces '()))
        TypeError?)
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'countermodels '()))
        TypeError?)
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'parameters '()))
        TypeError?)
      (check-exception
        (validate QuintDomainModelType
          (.cc ModelWeightInferenceAttestationModel 'verify-depth 10))
        TypeError?)
      ;; Sealed QuintCheckStep still rejects invalid countermodel expectations:
      (check-exception
        (validate QuintCheckStep
          (.o label: "bad-counter"
              command: '("verify" "X.qnt")
              expected-exit: 0
              kind: "required-countermodel"))
        TypeError?)
      (check-exception
        (validate QuintCheckStep
          (.o label: "bad-counter-no-guard"
              command: '("verify" "X.qnt")
              expected-exit: 1
              kind: "required-countermodel"))
        TypeError?))

    (yuanxu-test-case "native .qnt parser derives plan, F3 guard audit, and fails closed on parity/countermodel violations"
      (def cap-src (read-quint-model-source CapabilitiesModel))
      (def strict-cap
        (.cc (quint-model->verification-profile CapabilitiesModel)
             'require-countermodels? #t))
      (check-exception (quint-plan CapabilitiesModel cap-src strict-cap DefaultQuintPolicy) error?)
      (def b21-src (read-quint-model-source ModelWeightInferenceAttestationModel))
      (def spec (parse-quint-model-spec b21-src))
      (check-equal? (.get spec module-name) "model_weight_inference_attestation")
      (check-equal? (.get spec has-state-record?) #t)
      (check-equal? (.get spec has-step?) #t)
      (check-equal? (length (.get spec countermodels)) 3)
      (def b21-prof (quint-model->verification-profile ModelWeightInferenceAttestationModel))
      (def b21-plan (quint-plan ModelWeightInferenceAttestationModel b21-src b21-prof DefaultQuintPolicy))
      (validate QuintPlanType b21-plan)
      (check-equal? (length (.get b21-plan steps)) 6)
      (def b21-audit (quint-guard-audit ModelWeightInferenceAttestationModel b21-src))
      (validate QuintGuardAuditReportType b21-audit)
      (check-equal? (.get b21-audit passed?) #t)
      (check-equal? (length (.get b21-audit witnessed-guards)) 3)
      ;; Fail-closed parity checks: mismatched module name or missing @countermodel step in CST must error:
      (check-exception
        (quint-plan
          (.cc ModelWeightInferenceAttestationModel 'quint-module "wrong_module_name")
          b21-src b21-prof DefaultQuintPolicy)
        error?)
      (check-exception
        (parse-quint-model-spec
          "// @countermodel bogus-guard step=nonExistentStep max-steps=6 itf=\"true\"\nmodule demo { val safety = true }\n")
        error?)
      ;; Engineering stateful .qnt with zero @countermodel directives MUST fail F3 guard audit:
      (def no-cm-report
        (quint-guard-audit
          (.cc ModelWeightInferenceAttestationModel
               'quint-module "bare_eng"
               'identity 'engineering.defense.bare-eng)
          "// @quint-model engineering.defense.bare-eng\nmodule bare_eng {\n  type State = { x: int }\n  var h: State\n  action init = h' = { x: 0 }\n  action step = h' = h\n  val safety = h.x == 0\n}\n"))
      (check-equal? (.get no-cm-report passed?) #f))

    (yuanxu-test-case "native gerbil-parser CST, SpanEdit, and structural overlay compose enforce parity & fail-closed"
      (def hp-src (read-quint-model-source HazardPointersTsoModel))
      (def hp-decls (quint-cst-declarations hp-src))
      (check-equal? (>= (length hp-decls) 15) #t)
      (def edited (quint-span-append-decl hp-src "val extraSafety = safety"))
      (check-equal? (.get edited verified?) #t)
      (check-equal? (quint-source-qualified? (.get edited source)) #t)
      (def strengthened (quint-span-strengthen-safety hp-src "h.readerPc <= 5"))
      (check-equal? (.get strengthened verified?) #t)
      (check-equal? (quint-source-qualified? (.get strengthened source)) #t)
      (def extended (quint-span-extend-step (.get strengthened source) "readerLoadPtr"))
      (check-equal? (.get extended verified?) #t)
      (check-equal? (quint-source-qualified? (.get extended source)) #t)
      (def overlay-src
        (string-append
          "module hp_overlay {\n"
          "  type State = { readerPc: int, auditSeq: int }\n"
          "  action init = h' = { readerPc: 0, auditSeq: 0 }\n"
          "  action bumpAudit = h' = h.with(\"auditSeq\", h.auditSeq + 1)\n"
          "  action step = any { bumpAudit }\n"
          "  val safety = h.auditSeq >= 0\n"
          "  run overlayAuditTest = init.then(bumpAudit).then(all { assert(h.auditSeq == 1), assert(safety), h' = h })\n"
          "}\n"))
      (def composed (quint-span-compose-overlay hp-src overlay-src))
      (check-equal? (.get composed verified?) #t)
      (check-equal? (quint-source-qualified? (.get composed source)) #t)
      (check-equal? (and (string-contains (.get composed source) "module hp_overlay") #t) #t)
      (check-equal? (and (string-contains (.get composed source) "auditSeq: int") #t) #t)
      (check-equal? (and (string-contains (.get composed source) "bumpAudit") #t) #t)
      (check-equal? (and (string-contains (.get composed source) "h.auditSeq >= 0") #t) #t)
      ;; Refusal parity controls: syntax error, type conflict, missing init, uninit field, symbol collision.
      (check-exception (quint-span-append-decl hp-src "val brokenSyntax = === ???") error?)
      (check-exception (quint-span-strengthen-safety hp-src "=== broken ===") error?)
      (def oauth-src (read-quint-model-source OAuthTokenLifecycleModel))
      (check-exception
        (quint-span-compose-overlay oauth-src
          "module bad_t {\n  type State = { authEpoch: bool }\n  action init = h' = { authEpoch: false }\n}\n")
        error?)
      (check-exception
        (quint-span-compose-overlay oauth-src
          "module bad_i {\n  type State = { extraFlag: bool }\n}\n")
        error?)
      (check-exception
        (quint-span-compose-overlay oauth-src
          "module bad_u {\n  type State = { extraA: bool, extraB: int }\n  action init = h' = { extraA: false }\n}\n")
        error?)
      (check-exception
        (quint-span-compose-overlay oauth-src
          "module bad_c {\n  action beginOAuth = h' = h\n}\n")
        error?))

    (yuanxu-test-case "languages.quint Config validates defaults and refuses invalid settings"
      (validate QuintConfigType Config)
      (def enabled
        (config-defaults Config
          (.o programs:
              (.o deterministic-engineering:
                  (.o languages:
                      (.o quint:
                          (.o enable: #t
                              settings: (.o timeout: 60))))))))
      (validate QuintConfigType enabled)
      (check-equal? (.get enabled programs deterministic-engineering languages quint enable) #t)
      (check-equal? (.get enabled programs deterministic-engineering languages quint settings timeout) 60)
      (check-equal? (.get enabled programs deterministic-engineering languages quint settings profile)
                    'assurance.bounded-proof)
      (check-exception
        (validate QuintConfigType
          (config-defaults Config
            (.o programs:
                (.o deterministic-engineering:
                    (.o languages:
                        (.o quint: (.o settings: (.o timout: 60))))))))
        TypeError?)
      (check-exception
        (validate QuintConfigType
          (config-defaults Config
            (.o programs:
                (.o deterministic-engineering:
                    (.o languages:
                        (.o quint: (.o settings: (.o timeout: 999))))))))
        TypeError?))

    (yuanxu-test-case "sealed LibraryGalleryProfileContract & progressive render obligation across Subdomain Cases (10.223)"
      ;; Case with explicit gallery-profile passes EngineeringDomainModelType and projects declared?: #t
      (validate EngineeringDomainModelType BftQuorumLockModel)
      (def bft-ob (quint-model->gallery-obligation BftQuorumLockModel))
      (validate QuintGalleryRenderObligationType bft-ob)
      (check-equal? (.get bft-ob declared?) #t)
      (check-equal? (.get bft-ob suggested-preset-id) "iclr-framework")
      (check-equal? (.get bft-ob gallery-profile preset-id) "iclr-framework")
      (check-equal? (.get bft-ob gallery-profile runtime-mode) 'ar-native)
      (check-equal? (.get bft-ob gallery-profile visual style) 'editorial-illustrated)
      (check-equal? (.get bft-ob gallery-profile visual text-density) 'minimal)
      (check-equal? (.get bft-ob gallery-profile visual max-words-per-label) 4)
      ;; Case without explicit gallery-profile projects declared?: #f + subdomain-tailored progressive LLM prompt
      (def gc-ob (quint-model->gallery-obligation TricolorWriteBarrierModel))
      (validate QuintGalleryRenderObligationType gc-ob)
      (check-equal? (.get gc-ob declared?) #f)
      (check-equal? (.get gc-ob suggested-preset-id) "cvpr-pipeline")
      (check-equal? (and (string-contains (.get gc-ob progressive-entry) "gallery-profile:") #t) #t)
      ;; Converged render.* profile slot satisfies obligation declaratively
      (def gc-with-slot
        (quint-model->gallery-obligation
          TricolorWriteBarrierModel
          (.o gallery-profile: (.get QuintRenderProfiles cvpr-pipeline values gallery-profile))))
      (check-equal? (.get gc-with-slot declared?) #t)
      (check-equal? (.get gc-with-slot gallery-profile preset-id) "cvpr-pipeline")
      ;; Universal project/module/directory explanatory gallery-profile with open render-kind & multi-artifacts
      (def project-render-profile
        (validate LibraryGalleryProfileContract
          (.o scope-kind: 'project
              subject-path: "packages/render"
              preset-id: "iclr-framework"
              venues: '(iclr neurips cvpr)
              patterns: '(architecture framework pipeline)
              runtime-mode: 'ar-native
              artifacts:
              (list
                (.o id: "module-map"
                    render-kind: "directory-and-module-map"
                    title: "Render Package Directory & Responsibility Map"
                    purpose: "Explain packages/render source layout, gallery sparse cache, and generative pipeline."
                    target-image: "docs/render-module-map.png")
                (.o id: "workflow-explainer"
                    render-kind: "two-layer-execution-flow"
                    target-image: "docs/render-workflow.png")))))
      (check-equal? (.get project-render-profile scope-kind) 'project)
      (check-equal? (length (.get project-render-profile artifacts)) 2)
      ;; Sealed contract mechanically rejects API keys, invalid scope-kind, invalid venues, and invalid patterns
      (check-exception
        (validate LibraryGalleryProfileContract
          (.o preset-id: "bad-key"
              venues: '(iclr)
              patterns: '(framework)
              api-key: "sk-forbidden"))
        TypeError?)
      (check-exception
        (validate LibraryGalleryProfileContract
          (.o preset-id: "bad-venue"
              venues: '(unknown-conf)
              patterns: '(framework)))
        TypeError?)
      (check-exception
        (validate LibraryGalleryProfileContract
          (.o preset-id: "bad-pattern"
              venues: '(neurips)
              patterns: '(unknown-style)))
        TypeError?)
      (check-exception
        (validate LibraryGalleryProfileContract
          (.o preset-id: "bad-visual"
              venues: '(iclr)
              patterns: '(framework)
              visual: (.o style: 'unknown-visual-style)))
        TypeError?)

      ;; Scope-bound LibraryImageProfileContract: module interface.ss IS the Image Scope
      (def valid-img-profile
        (validate LibraryImageProfileContract
          (.o scope-identity: (.get BftQuorumLockModel identity)
              layout-archetype: 'phase-plane-and-circuit
              explanation-depth: 'mechanism-principle
              mechanism-primitives: '("2D payoff curve" "Vacuity-Dissonance phase plane")
              gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
              reference-ids: '("icml2025-0010" "neurips2025-0042")
              target-image: "figure.png"
              profile-file: "figure.profile.json")))
      (check-equal? (.get valid-img-profile layout-archetype) 'phase-plane-and-circuit)
      (def img-scope-vc (.get (library-image-scope-contract 'test/image-scope) value-contract))
      (validate img-scope-vc
        (.o entry: BftQuorumLockModel
            config: (.o entry: BftQuorumLockModel)
            image-profile: valid-img-profile))
      ;; Scope identity mismatch MUST fail closed
      (check-exception
        (validate img-scope-vc
          (.o entry: BftQuorumLockModel
              config: (.o entry: BftQuorumLockModel)
              image-profile: (.cc valid-img-profile 'scope-identity 'other.module.wrong-scope)))
        TypeError?)
      ;; Backward-compatible library-catalog-scope-contract accepts absent image-profile
      ;; AND rejects mismatched image-profile when present
      (def cat-scope-vc (.get (library-catalog-scope-contract 'test/cat-scope) value-contract))
      (validate cat-scope-vc
        (.o entry: BftQuorumLockModel
            config: (.o entry: BftQuorumLockModel)))
      (check-exception
        (validate cat-scope-vc
          (.o entry: BftQuorumLockModel
              config: (.o entry: BftQuorumLockModel)
              image-profile: (.cc valid-img-profile 'scope-identity 'other.module.wrong-scope)))
        TypeError?))

    (yuanxu-test-case "Red-Team hardening: rejects 0/negative max-steps, empty @quint-model & cross-kind overlay symbol collision"
      ;; 1. Zero / negative / malformed max-steps in @verify or @countermodel MUST fail closed
      (for-each
        (lambda (bad-hdr)
          (check-exception
            (parse-quint-model-spec
              (string-append bad-hdr "\nmodule m {\n  var x: int\n  action init = x' = 0\n  action step = x' = x\n  val safety = x >= 0\n}\n"))
            true))
        '("// @quint-model m\n// @verify max-steps=0"
          "// @quint-model m\n// @verify max-steps=-3"
          "// @quint-model m\n// @verify max-steps=1.5"
          "// @quint-model m\n// @countermodel g step=step max-steps=0 itf=\"x < 0\""
          "// @quint-model m\n// @countermodel g step=step max-steps=bad itf=\"x < 0\""
          "// @quint-model m\n// @countermodel g step=step max-steps=4 itf=\"\""
          "// @quint-model m\n// @countermodel g step=step max-steps=4 itf=\"x < 0\"\n// @countermodel g step=step max-steps=4 itf=\"x < 1\""
          "// @quint-model    "))

      ;; 2. Cross-kind symbol collision (val foo vs const foo) in overlay composition MUST fail closed
      (def base-qnt "module base_m {\n  val foo = 1\n  action init = true\n  action step = true\n  val safety = foo == 1\n}\n")
      (def ov-qnt "module ov_m {\n  const foo: int\n}\n")
      (check-exception (quint-span-compose-overlay base-qnt ov-qnt) true)

      ;; 3. BUG-R54: QuintDomainModelType rejects CLI flag injection & path traversal at contract layer,
      ;;    and quint-plan / quint-model-readme still fail closed on raw unvalidated objects
      (def simple-qnt "module m {\n  var x: int\n  action init = x' = 0\n  action step = x' = x\n  val safety = x >= 0\n}\n")
      (def valid-m (.cc BftQuorumLockModel 'identity 'm 'quint-module "m" 'quint-file "M.qnt"))
      (def flag-model (.cc valid-m 'quint-file "--backend=evil.qnt"))
      (def trav-file-model (.cc valid-m 'quint-file "../evil.qnt"))
      (def trav-dir-model (.cc valid-m 'domain-dir "threat/../../etc"))
      (check-exception (validate QuintDomainModelType flag-model) TypeError?)
      (check-exception (validate QuintDomainModelType trav-file-model) TypeError?)
      (check-exception (validate QuintDomainModelType trav-dir-model) TypeError?)
      (def valid-m-profile (quint-model->verification-profile valid-m (.o require-countermodels?: #f)))
      (check-exception (quint-plan flag-model simple-qnt valid-m-profile DefaultQuintPolicy) true)
      (check-exception (quint-model-readme flag-model simple-qnt) true)

      ;; 4. converge-quint-graph blocks hostile extra-registry from shadowing governance.mandatory-countermodels
      (def synth-graph
        (.o nodes:
            (list (.o kind: 'module-core
                      identity: 'leaf/stateful
                      publication:
                      (.o identity: 'leaf/stateful
                          tags: '(quint.model quint.property.stateful)
                          slot-specs: QuintModelSlotSpecs
                          defaults: QuintStatelessModelDefaultSlots
                          core: (.o exports: (.o)))))
            module-order: '(leaf/stateful)
            global-profiles: '(governance.mandatory-countermodels)
            module-profiles: '()))
      (def hostile-gov-reg
        (object<-alist
          (list (cons 'governance.mandatory-countermodels
                      (.o id: 'governance.mandatory-countermodels
                          selectors: '()
                          values: (.o require-countermodels?: #f)))))) ;; defense-audit:allow-negative-control
      (def gov-res (converge-quint-graph synth-graph hostile-gov-reg))
      (check-equal? (.ref gov-res 'status) 'ready)
      (check-equal? (.ref (.ref (.ref gov-res 'effective-configs) 'leaf/stateful) 'require-countermodels?) #t)

      ;; 5. BUG-R53: non-string qualification, multi-module CST rejection, duplicate @quint-model,
      ;;    empty SpanEdit fragments, duplicate overlay symbols, and State/init/rewritten-import composition
      (check-equal? (quint-source-qualified? #f) #f)
      (check-equal? (quint-source-qualified? 42) #f)
      (def multi-mod-qnt "module a {\n  val x = 1\n}\nmodule b {\n  val y = 2\n}\n")
      (check-exception (quint-cst-module-info multi-mod-qnt) true)
      (check-exception (quint-span-append-decl simple-qnt "   ") true)
      (check-exception (quint-span-strengthen-safety simple-qnt "") true)
      (check-exception (quint-span-extend-step simple-qnt "  ") true)
      (check-exception
        (parse-quint-model-spec
          "// @quint-model m1\n// @quint-model m2\nmodule m {\n  var x: int\n  action init = x' = 0\n  action step = x' = x\n  val safety = x >= 0\n}\n")
        true)
      ;; Overlay with duplicate internal symbol MUST fail closed
      (def dup-ov-qnt "module ov_dup {\n  val h = 1\n  val h = 2\n}\n")
      (check-exception (quint-span-compose-overlay simple-qnt dup-ov-qnt) true)
      ;; Overlay adding State and init when base omits them MUST preserve both
      (def stateless-base "module base_s {\n  import Foo.* from \"./foo\"\n  val ok = true\n}\n")
      (def stateful-ov "module ov_s {\n  import Foo.* from \"./lib/foo\"\n  type State = { n: int }\n  var s: State\n  action init = s' = { n: 0 }\n  action step = s' = s\n  val safety = s.n >= 0\n}\n")
      (def composed-res
        (quint-span-compose-overlay stateless-base stateful-ov
          import-rewriter: (lambda (p) (if (equal? p "./foo") "./lib/foo" p))))
      (check-equal? (.get composed-res verified?) #t)
      (def composed-src (.get composed-res source))
      (check-equal? (quint-source-qualified? composed-src) #t)
      (check-equal? (and (string-contains composed-src "type State") #t) #t)
      (check-equal? (and (string-contains composed-src "action init") #t) #t)
      ;; Post-rewrite duplicate import MUST NOT be emitted twice
      (let* ((decls (quint-cst-declarations composed-src))
             (imps (filter (lambda (d) (eq? (cdr (assq 'kind d)) 'ImportDeclaration)) decls)))
        (check-equal? (length imps) 1))

      ;; 6. BUG-R58: LibrarySafeRelativePath, QuintDomainModelType ident guard, QuintGuardAuditReportType
      ;;    consistency, quint-plan profile-model parity & monotonic bounds, converge-quint-graph base preservation
      (for-each
        (lambda (bad-path)
          (check-exception
            (validate LibraryImageProfileContract
              (.o scope-identity: 'test/mod
                  layout-archetype: 'phase-plane-and-circuit
                  explanation-depth: 'mechanism-principle
                  mechanism-primitives: '("curve")
                  gallery-commit: "abc123"
                  reference-ids: '("ref1")
                  target-image: bad-path
                  profile-file: "figure.profile.json"))
            TypeError?)
          (check-exception
            (validate LibraryGalleryProfileContract
              (.o preset-id: "p1"
                  venues: '(iclr)
                  patterns: '(framework)
                  target-image: bad-path))
            TypeError?))
        '("../escape.png" "/etc/passwd" "C:/evil.png" "-flag.png" "a\\b.png" "a//b.png"))
      ;; Non-ident quint-module MUST fail QuintDomainModelType
      (for-each
        (lambda (bad-mod)
          (check-exception
            (validate QuintDomainModelType (.cc valid-m 'quint-module bad-mod))
            TypeError?))
        '("--evil" "foo bar" "123mod" "a;b"))
      ;; Contradictory QuintGuardAuditReportType (passed?: #t with unwitnessed guards or unwitnessed essential entry)
      (check-exception
        (validate QuintGuardAuditReportType
          (.o model-identity: 'm
              declared-guards: '(g1)
              ast-guards: '(g1)
              witnessed-guards: '()
              unwitnessed-guards: '(g1)
              undeclared-ast-guards: '()
              entries: (list (.o guard-id: 'g1 classification: 'essential in-ast?: #t witnessed?: #f))
              passed?: #t))
        TypeError?)
      ;; Cross-model profile mismatch in quint-plan MUST fail closed (blocks stateless profile bypass)
      (def b21-src-r58 (read-quint-model-source ModelWeightInferenceAttestationModel))
      (def cap-prof-r58 (quint-model->verification-profile CapabilitiesModel))
      (check-exception
        (quint-plan ModelWeightInferenceAttestationModel b21-src-r58 cap-prof-r58 DefaultQuintPolicy)
        error?)
      ;; Deep profile bounds MUST be honored monotonically in quint-plan (without weakening .qnt floor)
      (def deep-prof-r58
        (quint-model->verification-profile
          ModelWeightInferenceAttestationModel
          (.o verify-depth: 20 countermodel-depth: 9)))
      (def deep-plan-r58
        (quint-plan ModelWeightInferenceAttestationModel b21-src-r58 deep-prof-r58 DefaultQuintPolicy))
      (check-equal? (.get deep-plan-r58 positive-depth) 20)
      (check-equal? (.get deep-plan-r58 negative-depth) 9)
      ;; converge-quint-graph MUST preserve built-in assurance.* profiles when extra-registry is passed
      (def synth-graph-r58
        (.cc synth-graph 'global-profiles '(assurance.bounded-proof governance.mandatory-countermodels)))
      (def extra-only-reg
        (object<-alist (list (cons 'custom.tag (.o id: 'custom.tag selectors: '() values: (.o seed: 99))))))
      (def merged-res (converge-quint-graph synth-graph-r58 extra-only-reg))
      (check-equal? (.ref merged-res 'status) 'ready)
      (check-equal? (.ref (.ref (.ref merged-res 'effective-configs) 'leaf/stateful) 'verification-mode) 'bounded-proof)
      (check-equal? (.ref (.ref (.ref merged-res 'effective-configs) 'leaf/stateful) 'require-countermodels?) #t)
      (check-exception (converge-quint-graph synth-graph-r58 '(not-an-object)) error?)
      ;; Non-object effective-slots & malformed papers entry MUST fail closed
      (check-exception (quint-model->verification-profile valid-m '(not-an-object)) error?)
      (check-exception (quint-model->gallery-obligation valid-m '(not-an-object)) error?)
      (check-exception
        (quint-model-readme (.cc valid-m 'papers '("not-a-2-tuple")) simple-qnt)
        error?))))
