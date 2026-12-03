;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o)
        "types.ss"
        "objects.ss"
        "config.ss"
        "func.ss"
        "ascent-rules.ss"
        "sysml-projection.ss"
        "sysml-compiler.ss"
        "rules.ss"
        "methods.ss"
        "syntax.ss"
        "dynamic-dag.ss"
        (rename-in "monitoring-projection.ss"
                   (project-nine-pillar-monitoring mp-project-nine-pillar-monitoring)
                   (project-adaptive-hunting-monitoring mp-project-adaptive-hunting-monitoring))
        (prefix-in "trace-conformance.ss" tc-)
        "sub-agents.ss"
        (prefix-in "nine-pillars.ss" np-))
(export VerificationFlow)

(.def VerificationFlow
  identity: 'verification-flow
  tags: '(engineering method verification funflow ascent sysml de.layer.method)
  core:
  (.o
    admissions: (.o Config: (.o export-path: '(config) contract-path: '(config-type)))
    scope-contract: VerificationFlowScopeType
    exports:
    (.o bind-these: #f
        config: Config
        config-type: VerificationFlowConfigType
        registry: DeVerificationTaskFamilyRegistry
        families: DeVerificationMethodFamilies
        formal-method-matrix: FormalMethodResponsibilityMatrix
        route-formal-method: route-formal-method-for-obligation
        sub-agent-registry: DeSubAgentRegistry
        lookup-sub-agent: de-lookup-sub-agent
        route-sub-agents: de-route-sub-agents-for-obligation
        sub-agent-roster->alist: de-sub-agent-roster->alist
        prototypes: (.o base: RunnableTarget.
                        quint: QuintRunnableTarget.
                        lean-poo: LeanPooRunnableTarget.
                        source-contract: SourceContractRunnableTarget.
                        native-oracle: NativeOracleRunnableTarget.)
        governance-program: MultiMethodGovernanceProgram
        reason-governance: reason-multi-method-governance
        governance-sources: subject->governance-sources
        evidence-admission-program: VerificationEvidenceAdmissionProgram
        reason-evidence-admission: reason-verification-evidence-admission
        admission-sources: governance+evidence->admission-sources
        incremental-reuse-program: IncrementalReuseProgram
        evaluate-incremental-reuse: reason-incremental-reuse
        ai-governance-program: AiSecurityGovernanceProgram
        reason-ai-governance: reason-ai-security-governance
        evaluate-ai-patch: evaluate-ai-patch-admission
        evaluate-ai-changeset: evaluate-ai-changeset-admission
        ai-security-posture: project-ai-security-posture
        reuse-sources: build-incremental-reuse-sources
        reuse-plan: reuse-result->plan
        project-sysml-json: sysml-api-json->governance-facts
        compile-sysml-subject: compile-sysml-subject-spec
        compile-sysml-subjects: sysml-projected->compiled-subjects
        inputs: runnable-inputs
        flow: runnable-flow
        admit: runnable-admit
        unwrap-adapter-result: adapter-result->raw-receipt
        receipt-tree->evidence: receipt-tree->evidence-records
        dag-receipt: subject->dag-receipt
        dag-runtime-manifest: subject->dag-runtime-manifest
        monitoring-catalog: DeModuleMonitoringCatalog
        canonical-asp-lenses: DeCanonicalAspLenses
        lookup-monitoring-spec: lookup-de-monitoring-spec
        project-yuanxu-intent: project-yuanxu-init-intent
        project-monitoring: project-de-monitoring-from-yuanxu-intent
        formal-library-catalog: DeFormalLibraryCatalog
        lookup-formal-library: lookup-de-formal-library-entry
        project-formal-library: project-formal-library-catalog-for-modules
        evaluate-dynamic-dag: evaluate-dynamic-verification-dag
        nine-pillars-catalog: np-NinePillarCatalog
        nine-pillar-config: np-DefaultNinePillarConfig
        lookup-nine-pillar: np-lookup-nine-pillar
        nine-pillar-program: np-NinePillarClosureProgram
        evaluate-nine-pillar-closure: np-evaluate-nine-pillar-closure
        project-nine-pillar-context-org: np-project-nine-pillar-context-org
        enrich-monitoring-with-nine-pillars: np-enrich-monitoring-with-nine-pillars
        project-nine-pillar-monitoring: mp-project-nine-pillar-monitoring
        dossier->org-report: np-dossier->org-report
        parse-nine-pillars-org-bindings: np-parse-nine-pillars-org-bindings
        trace-conformance-catalog: tc-TraceConformanceCatalog
        lookup-trace-conformance-spec: tc-lookup-trace-conformance-spec
        trace-conformance-program: tc-TraceConformanceProgram
        evaluate-trace-conformance-closure: tc-evaluate-trace-conformance-closure
        evaluate-runtime-trace-transitions: tc-evaluate-runtime-trace-transitions
        align-itf-and-runtime-traces-lcs: tc-align-itf-and-runtime-traces-lcs
        project-trace-conformance-context-org: tc-project-trace-conformance-context-org
        trace-conformance-dossier->org-report: tc-trace-conformance-dossier->org-report
        enrich-monitoring-with-trace-conformance: tc-enrich-monitoring-with-trace-conformance
        project-adaptive-hunting-monitoring: mp-project-adaptive-hunting-monitoring
        contracts: (.o claim-kind: VerificationClaimKind
                       method-family-id: VerificationMethodFamilyId
                       method-family: VerificationMethodFamilyType
                       formal-method-role: FormalMethodRole
                       formal-method-bridge-kind: FormalMethodBridgeKind
                       formal-method-dispatch-profile: FormalMethodDispatchProfileType
                       lean-config: LeanConfigType
                       step: VerificationStepType
                       subject: VerificationSubjectType
                       input-envelope: VerificationInputEnvelopeType
                       raw-receipt: VerificationRawReceiptType
                       evidence-record: VerificationEvidenceRecordType
                       evidence-bundle: VerificationEvidenceBundleType
                       config: VerificationFlowConfigType
                       scope: VerificationFlowScopeType)))
  features: (.o))
