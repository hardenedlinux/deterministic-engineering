// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

// Formal SysML v2 architectural calibration for Feature-Activated Deterministic
// Engineering (DE) + Aitia Declarative Scheme Interface + Marlin Dual-gRPC
// Component Orchestration (ASP Component + Aitia Component + TOML Model Router).
//
// Authority Boundary:
//   1. `DeterministicEngineering` owns all library modules, tags, profiles,
//      `programs.deterministic-engineering.*` config schema, formal bases, and
//      monitoring-contract projections. Never duplicate DE catalogs in Aitia.
//   2. `AitiaDeclarativeInterface` imports `:deterministic-engineering` and
//      `:tao3k/yuanxu` through a thin `interface.ss` (analogous to nixosModules),
//      composes FunFlow + ASCENT + isolated Git worktree sandbox + native Scheme G2,
//      and ALWAYS emits `actionAuthorized == false`.
//   3. `MarlinAgentOrchestrator` drives both gRPC components (`AspComponent` and
//      `AitiaComponent`) and dispatches any TOML-configured model route/API key
//      under fail-closed read-only Cedar governance (`writeAllowed == false`).
//   4. `HumanDispositionBoundary` (Magit / MyGo Formal Review) retains sole
//      write, merge, and release authorization.

package AdaptiveFormalHuntingArchitecture {
    private import ScalarValues::*;

    part def DeterministicEngineeringLibrary {
        attribute ownsTagsAndProfiles : Boolean;
        attribute ownsUnifiedConfigSchema : Boolean;
        attribute ownsMonitoringProjection : Boolean;
        attribute ownsFormalLibraryCatalog : Boolean;
        attribute ownsAscentGovernancePrograms : Boolean;
        attribute zeroEvalDeclarations : Boolean;
        assert constraint deOwnsDomainTruth {
            ownsTagsAndProfiles
            and ownsUnifiedConfigSchema
            and ownsMonitoringProjection
            and ownsFormalLibraryCatalog
            and ownsAscentGovernancePrograms
            and zeroEvalDeclarations
        }
    }

    part def DynamicVerificationDagIR {
        attribute zeroArbitraryEval : Boolean;
        attribute ascentMrAdmitted : Boolean;
        attribute ascentArAdmitted : Boolean;
        attribute ascentPrAdmitted : Boolean;
        attribute ascentTcAdmitted : Boolean;
        attribute funflowDagAcyclic : Boolean;
        attribute triggersDeFormalLibrary : Boolean;
        attribute projectsZone1OrgContext : Boolean;
        assert constraint dynamicDagSoundness {
            zeroArbitraryEval
            and ascentMrAdmitted
            and ascentArAdmitted
            and ascentPrAdmitted
            and ascentTcAdmitted
            and funflowDagAcyclic
            and triggersDeFormalLibrary
            and projectsZone1OrgContext
        }
    }

    part def BidirectionalTraceConformance {
        attribute runsOnlyInIsolatedWorktree : Boolean;
        attribute enforcesNonoKernelBlockNet : Boolean;
        attribute zeroTargetRepoMutation : Boolean;
        attribute validatesRuntimeTraceAgainstOverlay : Boolean;
        attribute rejectsJunkFormalization : Boolean;
        attribute rejectsShadowImportOnlyCounterexample : Boolean;
        attribute rejectsConstantStateTraceProbe : Boolean;
        attribute enforcesItfValueLevelAlignment : Boolean;
        attribute enforcesDualFunctionalExploitOracle : Boolean;
        assert constraint modelCodeConformance {
            runsOnlyInIsolatedWorktree
            and enforcesNonoKernelBlockNet
            and zeroTargetRepoMutation
            and validatesRuntimeTraceAgainstOverlay
            and rejectsJunkFormalization
            and rejectsShadowImportOnlyCounterexample
            and rejectsConstantStateTraceProbe
            and enforcesItfValueLevelAlignment
            and enforcesDualFunctionalExploitOracle
        }
    }

    part def AitiaDeclarativeInterface {
        attribute importsDeViaInterface : Boolean;
        attribute duplicatesDeCatalog : Boolean;
        attribute nativeSchemeG2Auditor : Boolean;
        attribute isolatedWorktreeSandbox : Boolean;
        attribute mountsDeFormalLibraryReadOnly : Boolean;
        attribute actionAuthorized : Boolean;
        part dynamicDag : DynamicVerificationDagIR;
        part traceConformance : BidirectionalTraceConformance;
        assert constraint thinDeclarativeInterface {
            importsDeViaInterface
            and (not duplicatesDeCatalog)
            and nativeSchemeG2Auditor
            and isolatedWorktreeSandbox
            and mountsDeFormalLibraryReadOnly
        }
        assert constraint zeroAiExecutionAuthority {
            not actionAuthorized
        }
    }

    part def AspComponent {
        attribute transport : String;
        attribute providesWorkspaceSearch : Boolean;
        attribute emitsOpenEdbSignals : Boolean;
        attribute readOnly : Boolean;
        assert constraint aspReadOnlyContract {
            providesWorkspaceSearch and emitsOpenEdbSignals and readOnly
        }
    }

    part def ModelGatewayRoute {
        attribute configDrivenToml : Boolean;
        attribute supportsOneLineActiveModelSwitch : Boolean;
        attribute supportsOpenAiAndAnthropicBaseUrlEnv : Boolean;
        attribute hardcodedVendorOrLegacyModel : Boolean;
        attribute supportsDifferentiatedKeys : Boolean;
        assert constraint modelAgnosticRouting {
            configDrivenToml
            and supportsOneLineActiveModelSwitch
            and supportsOpenAiAndAnthropicBaseUrlEnv
            and (not hardcodedVendorOrLegacyModel)
            and supportsDifferentiatedKeys
        }
    }

    part def MarlinAgentOrchestrator {
        attribute drivenByGraphEngineLoop : Boolean;
        attribute bridgesAgenticAiLabSchemeGraphEngine : Boolean;
        attribute enforcesDetachedFencingEpochReconciliation : Boolean;
        attribute supportsGitopsWorktreeAndNonoSandbox : Boolean;
        attribute enforcesR3MonotonicArgumentConfinement : Boolean;
        attribute hardcodedFixedRoundLoop : Boolean;
        attribute cedarWriteAllowed : Boolean;
        attribute drivesAspGrpcComponent : Boolean;
        attribute drivesAitiaGrpcComponent : Boolean;
        part asp : AspComponent;
        part aitia : AitiaDeclarativeInterface;
        part modelRoute : ModelGatewayRoute;
        assert constraint readOnlyDualComponentGovernance {
            drivenByGraphEngineLoop
            and bridgesAgenticAiLabSchemeGraphEngine
            and enforcesDetachedFencingEpochReconciliation
            and supportsGitopsWorktreeAndNonoSandbox
            and enforcesR3MonotonicArgumentConfinement
            and (not hardcodedFixedRoundLoop)
            and (not cedarWriteAllowed)
            and drivesAspGrpcComponent
            and drivesAitiaGrpcComponent
        }
    }

    part def HumanDispositionBoundary {
        attribute soleMergeAuthority : Boolean;
        attribute acceptsOnlyMachineExecutedWitness : Boolean;
        attribute projectsGovernanceAndSandboxTelemetry : Boolean;
        assert constraint humanSovereignty {
            soleMergeAuthority
            and acceptsOnlyMachineExecutedWitness
            and projectsGovernanceAndSandboxTelemetry
        }
    }

    part def QuintBoundedExplorationRole {
        attribute handlesBoundedInterleaving : Boolean;
        attribute handlesCountermodelHunting : Boolean;
        attribute handlesItfTraceGeneration : Boolean;
        attribute claimsUnboundedAlgebraicProof : Boolean;
        assert constraint quintBoundedScopeOnly {
            handlesBoundedInterleaving
            and handlesCountermodelHunting
            and handlesItfTraceGeneration
            and (not claimsUnboundedAlgebraicProof)
        }
    }

    part def LeanPooUnboundedProofRole {
        attribute builtOnLeanPooAndLibraryMath : Boolean;
        attribute handlesUnboundedInvariants : Boolean;
        attribute handlesContractRefinementAndTransport : Boolean;
        attribute handlesAeneasAndLoweringSoundness : Boolean;
        attribute replacesEmpiricalItfTrace : Boolean;
        assert constraint leanPooUnboundedScope {
            builtOnLeanPooAndLibraryMath
            and handlesUnboundedInvariants
            and handlesContractRefinementAndTransport
            and handlesAeneasAndLoweringSoundness
            and (not replacesEmpiricalItfTrace)
        }
    }

    part def FormalMethodResponsibilityBoundary {
        part quintRole : QuintBoundedExplorationRole;
        part leanRole : LeanPooUnboundedProofRole;
        attribute explicitDispatchProfileRequired : Boolean;
        attribute ascentMr01EnforcesClaimSeparation : Boolean;
        attribute forbidsBareOptionalMethodStrings : Boolean;
        assert constraint orthogonalProverResponsibility {
            explicitDispatchProfileRequired
            and ascentMr01EnforcesClaimSeparation
            and forbidsBareOptionalMethodStrings
        }
    }

    part def CompilerAuditToolchainIsolation {
        attribute hostOracleIsolatedFromSut : Boolean;
        attribute bootstrapArtifactsFiltered : Boolean;
        attribute enforcesO0O1AsanDifferential : Boolean;
        attribute supportsAeneasLlbcLeanBridge : Boolean;
        assert constraint trustingTrustFirewall {
            hostOracleIsolatedFromSut
            and bootstrapArtifactsFiltered
            and enforcesO0O1AsanDifferential
            and supportsAeneasLlbcLeanBridge
        }
    }

    part def AdaptiveFormalHuntingSystem {
        part de : DeterministicEngineeringLibrary;
        part methodBoundary : FormalMethodResponsibilityBoundary;
        part compilerIsolation : CompilerAuditToolchainIsolation;
        part orchestrator : MarlinAgentOrchestrator;
        part human : HumanDispositionBoundary;

        dependency aitiaImportsDe from orchestrator::aitia to de;
        dependency deEnforcesMethodSplit from de to methodBoundary;
        dependency aitiaEnforcesCompilerIsolation from orchestrator::aitia to compilerIsolation;
        dependency marlinDrivesAsp from orchestrator to orchestrator::asp;
        dependency marlinDrivesAitia from orchestrator to orchestrator::aitia;
        dependency marlinRoutesModel from orchestrator to orchestrator::modelRoute;
        dependency evidenceToHuman from orchestrator::aitia to human;
    }
}
