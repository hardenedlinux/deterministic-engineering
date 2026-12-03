;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure sealed contracts for the Multi-Method Fun-Flow Runnable control plane
;;; and ASCENT MR01-MR06 governance (10.154). Zero I/O, zero subprocesses.
(import
  :clan/poo/object
  (only-in :clan/poo/type define-type Any Object Function Type Type. Bool
           Record Symbol String List Exactly Or element?)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           FlowContract TaskContract)
  (only-in :deterministic-engineering/types LibraryNonemptyString))
(export
  VerificationClaimKind
  VerificationMethodFamilyId
  VerificationOutcome
  FormalMethodRole
  FormalMethodBridgeKind
  FormalMethodDispatchProfileType
  LeanLanguageSettings
  LeanLanguageConfig
  LeanConfigType
  VerificationMethodFamilyType
  VerificationStepType
  VerificationSubjectType
  VerificationInputEnvelopeType
  VerificationRawReceiptType
  VerificationEvidenceRecordType
  VerificationEvidenceBundleType
  VerificationFlowConfigType
  VerificationFlowScopeType)

(define-type VerificationClaimKind
  (Or (Exactly 'bounded-interleaving)
      (Exactly 'fault-race)
      (Exactly 'guard-countermodel)
      (Exactly 'mbt-trace)
      (Exactly 'unbounded-invariant)
      (Exactly 'algebraic-bound)
      (Exactly 'contract-refinement)
      (Exactly 'proof-transport)
      (Exactly 'aeneas-llbc-functional-proof)
      (Exactly 'lowering-soundness-proof)
      (Exactly 'source-memory-ub)
      (Exactly 'drop-unwind-safety)
      (Exactly 'api-ban-lint)
      (Exactly 'compiler-pass-dag-soundness)
      (Exactly 'bootstrap-artifact-isolation)
      (Exactly 'empirical-mbt-replay)
      (Exactly 'os-sigkill-oracle)
      (Exactly 'zero-leak-assertion)
      (Exactly 'differential-o0-o1-oracle)
      (Exactly 'asan-ubsan-lowering-oracle)))

(define-type FormalMethodRole
  (Or (Exactly 'required)
      (Exactly 'optional)
      (Exactly 'not-applicable)))

(define-type FormalMethodBridgeKind
  (Or (Exactly 'itf-to-theorem-correspondence)
      (Exactly 'aeneas-llbc-to-lean)
      (Exactly 'typed-ir-to-lean-and-quint)
      (Exactly 'lean-only-algebraic)
      (Exactly 'quint-only-protocol)))

(define-type
  (FormalMethodDispatchProfileShape @
   (Record profile-id: [Symbol]
           quint-role: [FormalMethodRole]
           quint-claims: [(List VerificationClaimKind)]
           quint-responsibility: [String]
           lean-role: [FormalMethodRole]
           lean-claims: [(List VerificationClaimKind)]
           lean-core-bases: [(List LibraryNonemptyString)]
           lean-responsibility: [String]
           bridge-kind: [FormalMethodBridgeKind]
           forbid-quint-inflation?: [Bool]))
  sealed: #t)

(define-type (FormalMethodDispatchProfileType @ FormalMethodDispatchProfileShape)
  identity: 'verification-flow/formal-method-dispatch-profile
  .element?:
  (lambda (prof)
    (and (element? FormalMethodDispatchProfileShape prof)
         (let ((qr (.get prof quint-role))
               (lr (.get prof lean-role)))
           (and (not (and (eq? qr 'not-applicable) (eq? lr 'not-applicable)))
                (or (eq? qr 'not-applicable)
                    (and (pair? (.get prof quint-claims))
                         (> (string-length (.get prof quint-responsibility)) 0)))
                (or (eq? lr 'not-applicable)
                    (and (pair? (.get prof lean-claims))
                         (pair? (.get prof lean-core-bases))
                         (> (string-length (.get prof lean-responsibility)) 0))))))))

(define-type LeanTimeout
  (.cc Any
       'identity 'verification-flow/lean-timeout
       '.element? (lambda (v) (and (exact-integer? v) (> v 0) (<= v 3600)))))

(define-type
  (LeanLanguageSettings @
   (Record profile: [Symbol]
           timeout: [LeanTimeout]
           core-bases: [(List LibraryNonemptyString)]
           require-zero-sorry?: [Bool]))
  sealed: #t)

(define-type
  (LeanLanguageConfig @
   (Record enable: [Bool]
           settings: [LeanLanguageSettings]))
  sealed: #t)

(define-type
  (LeanLanguages @
   (Record c: [Object optional: #t]
           cpp: [Object optional: #t]
           quint: [Object optional: #t]
           lean: [LeanLanguageConfig]))
  sealed: #t)

(define-type
  (LeanEngineeringProgram @
   (Record languages: [LeanLanguages]))
  sealed: #t)

(define-type
  (LeanPrograms @
   (Record deterministic-engineering: [LeanEngineeringProgram]))
  sealed: #t)

(define-type
  (LeanConfigType @
   (Record programs: [LeanPrograms]))
  sealed: #t)

(define-type VerificationMethodFamilyId
  (Or (Exactly 'de-quint)
      (Exactly 'de-lean-poo)
      (Exactly 'de-source-contract)
      (Exactly 'de-native-oracle)))

(define-type VerificationOutcome
  (Or (Exactly 'pass)
      (Exactly 'fail)
      (Exactly 'refused)
      (Exactly 'pending)))

(define-type
  (VerificationMethodFamilyShape @
   (Record identity: [VerificationMethodFamilyId]
           descriptor: [Object]
           claim-kinds: [(List VerificationClaimKind)]))
  sealed: #t)

(define-type (VerificationMethodFamilyType @ VerificationMethodFamilyShape)
  identity: 'verification-flow/method-family
  .element?:
  (lambda (fam)
    (and (element? VerificationMethodFamilyShape fam)
         (pair? (.get fam claim-kinds)))))

(define-type
  (VerificationStepType @
   (Record identity: [Symbol]
           family: [VerificationMethodFamilyType]
           obligation: [Symbol]
           claim-kind: [VerificationClaimKind]
           produces: [(List Symbol)]
           consumes: [(List Symbol)]
           requires-premises: [(List Symbol)]
           supports-premises: [(List Symbol)]
           stateful-quint?: [Bool]
           countermodels: [(List Symbol)]
           flow: [FlowContract]))
  sealed: #t)

(define-type
  (VerificationSubjectType @
   (Record identity: [Symbol]
           factors: [(List Symbol)]
           obligations: [(List Any)]
           os-containment: [(List Any)]
           steps: [(List VerificationStepType)]
           dag-edges: [(List Any)]
           correspondence-bridges: [(List Any)]
           dag-flow: [FlowContract]))
  sealed: #t)

(define-type
  (VerificationInputEnvelopeType @
   (Record subject: [Symbol]
           profile: [Symbol]
           input-digests: [(List Any)]))
  sealed: #t)

(define-type (VerificationExitCode @ Type.)
  identity: 'verification-flow/exit-code
  .element?: exact-integer?)

(define-type
  (VerificationRawReceiptType @
   (Record step: [Symbol]
           exit-code: [VerificationExitCode]
           artifacts: [(List Any)]
           summary: [LibraryNonemptyString]))
  sealed: #t)

(define-type
  (VerificationEvidenceRecordType @
   (Record step: [Symbol]
           obligation: [Symbol]
           method: [VerificationMethodFamilyId]
           claim-kind: [VerificationClaimKind]
           outcome: [VerificationOutcome]
           detail: [LibraryNonemptyString]))
  sealed: #t)

(define-type VerificationEvidenceBundleType
  (List VerificationEvidenceRecordType))

(define-type
  (VerificationFlowConfigType @
   (Record schema: [LibraryNonemptyString]
           require-mr-admission?: [Bool]
           require-countermodel-floor?: [Bool]))
  sealed: #t)

(define-type VerificationFlowScopeType
  (.cc
    (Record config: [VerificationFlowConfigType]
            config-type: [Type]
            registry: [Object]
            families: [Object]
            formal-method-matrix: [Object]
            route-formal-method: [Any]
            prototypes: [Object]
            governance-program: [Object]
            reason-governance: [(Function (list Any) (list Object))]
            governance-sources: [(Function (list Object) (list Any))]
            evidence-admission-program: [Object]
            reason-evidence-admission: [(Function (list Any) (list Object))]
            admission-sources: [(Function (list Any Any) (list Any))]
            incremental-reuse-program: [Object]
            evaluate-incremental-reuse: [(Function (list Any) (list Object))]
            ai-governance-program: [Object]
            reason-ai-governance: [(Function (list Any) (list Object))]
            evaluate-ai-patch: [Any]
            evaluate-ai-changeset: [Any]
            ai-security-posture: [Any]
            reuse-sources: [Any]
            reuse-plan: [(Function (list Object) (list Object))]
            project-sysml-json: [(Function (list Any) (list Object))]
            compile-sysml-subject: [(Function (list Object) (list Object))]
            compile-sysml-subjects: [(Function (list Object) (list Any))]
            inputs: [Any]
            flow: [Any]
            admit: [Any]
            unwrap-adapter-result: [(Function (list Any) (list Object))]
            receipt-tree->evidence: [(Function (list Any) (list Any))]
            dag-receipt: [(Function (list Object) (list Any))]
            dag-runtime-manifest: [(Function (list Object LibraryNonemptyString) (list Any))]
            monitoring-catalog: [Any]
            canonical-asp-lenses: [Any]
            lookup-monitoring-spec: [Any]
            project-yuanxu-intent: [Any]
            project-monitoring: [Any]
            formal-library-catalog: [Any]
            lookup-formal-library: [Any]
            project-formal-library: [Any]
            evaluate-dynamic-dag: [Any]
            nine-pillars-catalog: [Any]
            nine-pillar-config: [Any]
            lookup-nine-pillar: [Any]
            nine-pillar-program: [Any]
            evaluate-nine-pillar-closure: [Any]
            project-nine-pillar-context-org: [Any]
            enrich-monitoring-with-nine-pillars: [Any]
            project-nine-pillar-monitoring: [Any]
            dossier->org-report: [Any]
            parse-nine-pillars-org-bindings: [Any]
            trace-conformance-catalog: [Any]
            lookup-trace-conformance-spec: [Any]
            trace-conformance-program: [Object]
            evaluate-trace-conformance-closure: [Any]
            evaluate-runtime-trace-transitions: [Any]
            align-itf-and-runtime-traces-lcs: [Any]
            project-trace-conformance-context-org: [Any]
            trace-conformance-dossier->org-report: [Any]
            enrich-monitoring-with-trace-conformance: [Any]
            project-adaptive-hunting-monitoring: [Any]
            contracts: [Object])
    'identity 'verification-flow/scope))
