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
        attribute zeroEvalDeclarations : Boolean;
        assert constraint deOwnsDomainTruth {
            ownsTagsAndProfiles and ownsUnifiedConfigSchema and ownsMonitoringProjection and zeroEvalDeclarations
        }
    }

    part def AitiaDeclarativeInterface {
        attribute importsDeViaInterface : Boolean;
        attribute duplicatesDeCatalog : Boolean;
        attribute nativeSchemeG2Auditor : Boolean;
        attribute isolatedWorktreeSandbox : Boolean;
        attribute actionAuthorized : Boolean;
        assert constraint thinDeclarativeInterface {
            importsDeViaInterface and (not duplicatesDeCatalog) and nativeSchemeG2Auditor and isolatedWorktreeSandbox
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
        attribute hardcodedVendorOrLegacyModel : Boolean;
        attribute supportsDifferentiatedKeys : Boolean;
        assert constraint modelAgnosticRouting {
            configDrivenToml and (not hardcodedVendorOrLegacyModel) and supportsDifferentiatedKeys
        }
    }

    part def MarlinAgentOrchestrator {
        attribute cedarWriteAllowed : Boolean;
        attribute drivesAspGrpcComponent : Boolean;
        attribute drivesAitiaGrpcComponent : Boolean;
        part asp : AspComponent;
        part aitia : AitiaDeclarativeInterface;
        part modelRoute : ModelGatewayRoute;
        assert constraint readOnlyDualComponentGovernance {
            (not cedarWriteAllowed) and drivesAspGrpcComponent and drivesAitiaGrpcComponent
        }
    }

    part def HumanDispositionBoundary {
        attribute soleMergeAuthority : Boolean;
        attribute acceptsOnlyMachineExecutedWitness : Boolean;
        assert constraint humanSovereignty {
            soleMergeAuthority and acceptsOnlyMachineExecutedWitness
        }
    }

    part def AdaptiveFormalHuntingSystem {
        part de : DeterministicEngineeringLibrary;
        part orchestrator : MarlinAgentOrchestrator;
        part human : HumanDispositionBoundary;

        dependency aitiaImportsDe from orchestrator::aitia to de;
        dependency marlinDrivesAsp from orchestrator to orchestrator::asp;
        dependency marlinDrivesAitia from orchestrator to orchestrator::aitia;
        dependency marlinRoutesModel from orchestrator to orchestrator::modelRoute;
        dependency evidenceToHuman from orchestrator::aitia to human;
    }
}
