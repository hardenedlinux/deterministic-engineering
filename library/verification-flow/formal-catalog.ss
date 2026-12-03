;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Curated Verified Formal Library Catalog for Deterministic Engineering.
;;; Maps DE domain modules, Quint models (`packages/quint-models/`), and Lean 4
;;; proofs (`packages/lean-models/`) for zero-eval consumption by `dynamic-dag.ss`,
;;; `monitoring-projection.ss`, Aitia, and Marlin. Pure Scheme; zero I/O.
(import
  :clan/poo/object
  (only-in :std/list/list delete-duplicates/hash filter))
(export
  DeFormalLibraryEntry.
  DeFormalLibraryCatalog
  lookup-de-formal-library-entry
  project-formal-library-catalog-for-modules)

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (tok->str v) => :string
  (cond
   ((string? v) v)
   ((symbol? v) (symbol->string v))
   (else "")))

(def (normalize-str-list v)
  (delete-duplicates/hash
   (filter non-empty-str?
           (map tok->str (if (list? v) v '())))))

(.def DeFormalLibraryEntry.
  kind: 'deterministic-engineering.formal-library-entry.v1
  model-id: ""
  domain-module: ""
  org-modules: '()
  quint-module: ""
  quint-import-path: ""
  lean-module: ""
  quint-role: 'required
  lean-role: 'required
  lean-core-bases: '()
  responsibility-bridge: 'itf-to-theorem-correspondence
  quint-responsibility: "Finite-horizon interleaving exploration, dropped-guard countermodel hunting (MR05), and live ITF trace generation for P4-T2 runtime alignment."
  lean-responsibility: "Unbounded forall-N algebraic invariants, LeanPoo ObjectContract.refine monotonicity, Core.Transport frame-rule reuse, and compiler/Aeneas soundness theorems."
  invariants: '()
  summary: "")

(def (make-formal-entry
      model-id: model-id
      domain-module: domain-module
      org-modules: (org-modules '())
      quint-module: (quint-module "")
      quint-import-path: (quint-import-path "")
      lean-module: (lean-module "")
      quint-role: (quint-role 'required)
      lean-role: (lean-role 'required)
      lean-core-bases: (lean-core-bases '())
      responsibility-bridge: (responsibility-bridge 'itf-to-theorem-correspondence)
      quint-responsibility: (quint-responsibility "")
      lean-responsibility: (lean-responsibility "")
      invariants: (invariants '())
      summary: (summary ""))
  (.o (:: @ DeFormalLibraryEntry.)
      (model-id := model-id)
      (domain-module := domain-module)
      (org-modules := org-modules)
      (quint-module := quint-module)
      (quint-import-path := quint-import-path)
      (lean-module := lean-module)
      (quint-role := quint-role)
      (lean-role := lean-role)
      (lean-core-bases := lean-core-bases)
      (responsibility-bridge := responsibility-bridge)
      (quint-responsibility := (if (non-empty-str? quint-responsibility)
                                 quint-responsibility
                                 (.get DeFormalLibraryEntry. quint-responsibility)))
      (lean-responsibility := (if (non-empty-str? lean-responsibility)
                                lean-responsibility
                                (.get DeFormalLibraryEntry. lean-responsibility)))
      (invariants := invariants)
      (summary := summary)))

;; Curated verified import index into DE's maintained packages/quint-models
;; and packages/lean-models (all paths verified against packages/ on disk).
(def DeFormalLibraryCatalog
  (list
    ;; ── Concurrency, Backpressure & Resource Lifecycle ──
    (make-formal-entry
      model-id: "engineering.concurrency.backpressure-memory"
      domain-module: "backpressure-memory"
      org-modules: '("adp-p2-premature-permit-release")
      quint-module: "BackpressureOwners"
      quint-import-path: "./de-library/engineering/concurrency/backpressure-memory/BackpressureOwners"
      lean-module: "DeterministicEngineering.Engineering.Backpressure"
      invariants: '("memoryBoundInv" "permitConservationInv")
      summary: "Bounded memory/permit ownership and backpressure conservation.")
    (make-formal-entry
      model-id: "engineering.concurrency.fenced-coalescing-mailbox"
      domain-module: "fenced-coalescing-mailbox"
      org-modules: '("concurrency-fenced-coalescing-mailbox")
      quint-module: "concurrency_fenced_mailbox"
      quint-import-path: "./de-library/engineering/concurrency/fenced-coalescing-mailbox/FencedCoalescingMailbox"
      lean-module: "DeterministicEngineering.Core.Order"
      invariants: '("safety")
      summary: "Single-slot coalescing mailbox with monotonic epoch commit fence.")
    (make-formal-entry
      model-id: "engineering.concurrency.lease-fencing-token"
      domain-module: "lease-fencing-token"
      org-modules: '("adp-p2-request-time-toctou-authority")
      quint-module: "lease_fencing_token"
      quint-import-path: "./de-library/engineering/concurrency/lease-fencing-token/LeaseFencingToken"
      lean-module: "DeterministicEngineering.Engineering.GovernancePolicyAndLatchAntirollback"
      invariants: '("safety")
      summary: "Monotonic lease fencing tokens and stale-epoch rejection.")
    (make-formal-entry
      model-id: "engineering.concurrency.quiescence-resource-drain"
      domain-module: "resource-lifetime"
      org-modules: '("c-memory-lifecycle")
      quint-module: "concurrency_quiescence_drain"
      quint-import-path: "./de-library/engineering/concurrency/quiescence-resource-drain/QuiescenceResourceDrain"
      lean-module: "DeterministicEngineering.Core.Conservation"
      invariants: '("safety")
      summary: "Quiescent resource drain and bounded reclamation.")
    (make-formal-entry
      model-id: "engineering.concurrency.structured-cancellation"
      domain-module: "backpressure-tokio-rayon"
      org-modules: '("async-cancellation-and-backpressure")
      quint-module: "concurrency_structured_cancel"
      quint-import-path: "./de-library/engineering/concurrency/structured-cancellation/StructuredCancellation"
      lean-module: "DeterministicEngineering.Core.Containment"
      invariants: '("safety")
      summary: "Structured cancellation without orphan tasks or leaked permits.")
    (make-formal-entry
      model-id: "engineering.concurrency.task-and-pool-cancellation-envelope"
      domain-module: "bounded-capacity"
      org-modules: '("concurrency-task-pool-cancellation")
      quint-module: "concurrency_task_and_pool_cancellation_envelope"
      quint-import-path: "./de-library/engineering/concurrency/task-and-pool-cancellation-envelope/TaskAndPoolCancellationEnvelope"
      lean-module: "DeterministicEngineering.Core.Budget"
      invariants: '("safety")
      summary: "Bounded task/permit pool cancellation without permanent queued-slot leak.")
    (make-formal-entry
      model-id: "engineering.concurrency.bounded-projection-eviction"
      domain-module: "bounded-capacity"
      org-modules: '("bounded-cache-invariants")
      quint-module: "concurrency_bounded_projection_eviction"
      quint-import-path: "./de-library/engineering/concurrency/bounded-projection-eviction/BoundedProjectionEviction"
      lean-module: "DeterministicEngineering.Core.Budget"
      invariants: '("safety")
      summary: "Bounded map/cache eviction preventing unbounded memory growth.")
    (make-formal-entry
      model-id: "engineering.concurrency.process-tree-reclamation"
      domain-module: "rust-resources"
      org-modules: '("subprocess-and-path-confinement")
      quint-module: "concurrency_process_tree_reclamation"
      quint-import-path: "./de-library/engineering/concurrency/process-tree-reclamation/ProcessTreeReclamation"
      lean-module: "DeterministicEngineering.Engineering.GitopsSubprocessConfinementAndArgInjection"
      invariants: '("safety")
      summary: "Process-group containment and OS subprocess tree reclamation.")
    (make-formal-entry
      model-id: "engineering.concurrency.buffer-ratchet-reclamation"
      domain-module: "backpressure-memory"
      org-modules: '("error-propagation-and-buffer-hygiene")
      quint-module: "concurrency_buffer_ratchet"
      quint-import-path: "./de-library/engineering/concurrency/buffer-ratchet-reclamation/BufferRatchetReclamation"
      lean-module: "DeterministicEngineering.Engineering.BoundaryConservation"
      invariants: '("safety")
      summary: "Buffer high-water-mark reclamation and anti-ratchet memory hygiene.")
    (make-formal-entry
      model-id: "engineering.concurrency.streaming-output-budget-envelope"
      domain-module: "parser-boundedness-and-truncation"
      org-modules: '("parser-boundedness-and-truncation")
      quint-module: "concurrency_streaming_output_budget_envelope"
      quint-import-path: "./de-library/engineering/concurrency/streaming-output-budget-envelope/StreamingOutputBudgetEnvelope"
      lean-module: "DeterministicEngineering.Engineering.BoundaryConservation"
      invariants: '("safety")
      summary: "Bounded parser/stream output envelope with explicit truncation signaling.")
    (make-formal-entry
      model-id: "engineering.concurrency.metastable-retry-collapse"
      domain-module: "adp-p2-metastable-retry-collapse"
      org-modules: '("adp-p2-metastable-retry-collapse")
      quint-module: "concurrency_metastable_retry"
      quint-import-path: "./de-library/engineering/concurrency/metastable-retry-collapse/MetastableRetryCollapse"
      lean-module: "DeterministicEngineering.Core.Budget"
      invariants: '("safety")
      summary: "Bounded retry budget preventing metastable retry amplification and queue collapse.")
    (make-formal-entry
      model-id: "engineering.concurrency.singleflight-cancellation-safety"
      domain-module: "concurrency-singleflight-cancellation"
      org-modules: '("concurrency-singleflight-cancellation")
      quint-module: "concurrency_singleflight_cancellation_safety"
      quint-import-path: "./de-library/engineering/concurrency/singleflight-cancellation-safety/SingleFlightCancellationSafety"
      lean-module: "DeterministicEngineering.Engineering.TaskAndPoolCancellation"
      invariants: '("safety")
      summary: "Singleflight deduplication preserving shared in-flight work across single-waiter cancellation.")
    (make-formal-entry
      model-id: "engineering.concurrency.ipc-half-open-reconnect-idempotency"
      domain-module: "concurrency-ipc-reconnect-idempotency"
      org-modules: '("concurrency-ipc-reconnect-idempotency")
      quint-module: "concurrency_ipc_half_open_reconnect_idempotency"
      quint-import-path: "./de-library/engineering/concurrency/ipc-half-open-reconnect-idempotency/IpcHalfOpenReconnectIdempotency"
      lean-module: "DeterministicEngineering.Engineering.HookPolicyAndProtocolContractConfinement"
      invariants: '("safety")
      summary: "Half-open IPC/RPC reconnect generation fencing and framing idempotency.")
    (make-formal-entry
      model-id: "engineering.concurrency.saga-compensation-idempotency"
      domain-module: "concurrency-saga-compensation"
      org-modules: '("concurrency-saga-compensation")
      quint-module: "concurrency_saga_compensation"
      quint-import-path: "./de-library/engineering/concurrency/saga-compensation-idempotency/SagaCompensationIdempotency"
      lean-module: "DeterministicEngineering.Engineering.SagaAndSsi"
      invariants: '("safety")
      summary: "Idempotent multi-step saga compensation and partial-failure atomicity.")
    (make-formal-entry
      model-id: "engineering.concurrency.subprocess-pipe-capture-envelope"
      domain-module: "concurrency-subprocess-pipe-capture"
      org-modules: '("concurrency-subprocess-pipe-capture")
      quint-module: "concurrency_subprocess_pipe_capture_envelope"
      quint-import-path: "./de-library/engineering/concurrency/subprocess-pipe-capture-envelope/SubprocessPipeCaptureEnvelope"
      lean-module: "DeterministicEngineering.Engineering.SubprocessPipeCapture"
      invariants: '("safety")
      summary: "Deadlock-free concurrent stdout/stderr pipe draining with bounded capture.")
    (make-formal-entry
      model-id: "engineering.concurrency.slow-consumer-eviction"
      domain-module: "concurrency-slow-consumer-eviction"
      org-modules: '("concurrency-slow-consumer-eviction")
      quint-module: "concurrency_slow_consumer"
      quint-import-path: "./de-library/engineering/concurrency/slow-consumer-eviction/SlowConsumerEviction"
      lean-module: "DeterministicEngineering.Engineering.Backpressure"
      invariants: '("safety")
      summary: "Bounded slow-consumer eviction isolating broadcast producers from lagging subscribers.")
    (make-formal-entry
      model-id: "engineering.concurrency.search-index-snapshot-isolation"
      domain-module: "search-index-snapshot-and-fencing"
      org-modules: '("search-index-snapshot-and-fencing")
      quint-module: "concurrency_search_index_snapshot_isolation"
      quint-import-path: "./de-library/engineering/concurrency/search-index-snapshot-isolation/SearchIndexSnapshotIsolation"
      lean-module: "DeterministicEngineering.Engineering.StorageBoundaryIntegrityAndSyncConfinement"
      invariants: '("safety")
      summary: "Search index snapshot isolation and generation fencing against torn reads.")

    ;; ── Storage Durability, Parallelism & Distributed Consensus ──
    (make-formal-entry
      model-id: "engineering.storage.mvcc-ssi-write-skew"
      domain-module: "mvcc-ssi-write-skew"
      org-modules: '("state-machine-concurrency-toctou")
      quint-module: "storage_mvcc_ssi"
      quint-import-path: "./de-library/engineering/storage/mvcc-ssi-write-skew/MvccSsiWriteSkew"
      lean-module: "DeterministicEngineering.Engineering.GovernancePolicyAndLatchAntirollback"
      invariants: '("safety")
      summary: "MVCC/SSI conflict arbitration eliminating check-then-act write-skew races.")
    (make-formal-entry
      model-id: "engineering.storage.atomic-persistence-fsync-envelope"
      domain-module: "storage-atomic-persistence-fsync"
      org-modules: '("storage-atomic-persistence-fsync")
      quint-module: "storage_atomic_persistence_fsync_envelope"
      quint-import-path: "./de-library/engineering/storage/atomic-persistence-fsync-envelope/AtomicPersistenceFsyncEnvelope"
      lean-module: "DeterministicEngineering.Engineering.AtomicPersistenceFsync"
      invariants: '("safety")
      summary: "Crash-safe temp-write, fsync, atomic rename, and parent-dir fsync durability ordering.")
    (make-formal-entry
      model-id: "engineering.storage.wal-crash-recovery"
      domain-module: "storage-wal-crash-recovery"
      org-modules: '("storage-wal-crash-recovery")
      quint-module: "storage_wal_crash_recovery"
      quint-import-path: "./de-library/engineering/storage/wal-crash-recovery/WalCrashRecovery"
      lean-module: "DeterministicEngineering.Engineering.StorageBoundaryIntegrityAndSyncConfinement"
      invariants: '("safety")
      summary: "Write-ahead log CRC framing, torn-tail truncation, and monotonic crash replay.")
    (make-formal-entry
      model-id: "engineering.parallel.epoch-reclamation"
      domain-module: "parallel-epoch-and-hazard-reclamation"
      org-modules: '("parallel-epoch-and-hazard-reclamation")
      quint-module: "parallel_epoch_reclamation"
      quint-import-path: "./de-library/engineering/parallel/epoch-reclamation/EpochReclamation"
      lean-module: "DeterministicEngineering.Engineering.BoundaryConservation"
      invariants: '("safety")
      summary: "Lock-free epoch/hazard-pointer reclamation preventing ABA and use-after-free.")
    (make-formal-entry
      model-id: "engineering.parallel.work-stealing-deque"
      domain-module: "parallel-work-stealing-deque"
      org-modules: '("parallel-work-stealing-deque")
      quint-module: "parallel_work_stealing"
      quint-import-path: "./de-library/engineering/parallel/work-stealing-deque/WorkStealingDeque"
      lean-module: "DeterministicEngineering.Engineering.SingleOwnerGraphGovernanceConfinement"
      invariants: '("safety")
      summary: "Work-stealing deque ordering preventing duplicate execution and lost tasks.")
    (make-formal-entry
      model-id: "engineering.consensus.raft-leader-commitment"
      domain-module: "consensus-raft-and-quorum-safety"
      org-modules: '("consensus-raft-and-quorum-safety")
      quint-module: "consensus_raft_commitment"
      quint-import-path: "./de-library/engineering/consensus/raft-leader-commitment/RaftLeaderCommitment"
      lean-module: "DeterministicEngineering.Engineering.DurableGovernanceQuorum"
      invariants: '("safety")
      summary: "Raft term monotonicity, quorum intersection, and split-brain leader safety.")

    ;; ── Core Defense Boundaries & AI Governance ──
    (make-formal-entry
      model-id: "engineering.defense.bounded-negative-revalidation"
      domain-module: "adp-p3-global-purge-and-overblocking"
      org-modules: '("adp-p3-global-purge-and-overblocking")
      quint-module: "bounded_negative_revalidation"
      quint-import-path: "./de-library/engineering/defense/bounded-negative-revalidation/BoundedNegativeRevalidation"
      lean-module: "DeterministicEngineering.Engineering.InformationFlowAndTms"
      invariants: '("safety")
      summary: "P3 defense: scoped negative-change revalidation without global cache purge.")
    (make-formal-entry
      model-id: "engineering.defense.epistemic-state-lattice"
      domain-module: "defensive-boundaries"
      org-modules: '("adp-p1-silent-fallback-on-defect"
                     "adp-p1-conflict-last-writer-wins"
                     "api-contract-and-boundary-validation")
      quint-module: "epistemic_state_lattice"
      quint-import-path: "./de-library/engineering/defense/epistemic-state-lattice/EpistemicStateLattice"
      lean-module: "DeterministicEngineering.Engineering.InformationFlowAndTms"
      invariants: '("safety")
      summary: "P1/P3 defense: preserve Conflict/PendingScope without silent fallback collapse.")
    (make-formal-entry
      model-id: "engineering.defense.unknown-effect-retry"
      domain-module: "defensive-boundaries"
      org-modules: '("adp-p2-blind-retry-unknown-effect")
      quint-module: "unknown_effect_retry"
      quint-import-path: "./de-library/engineering/defense/unknown-effect-retry/UnknownEffectRetry"
      lean-module: "DeterministicEngineering.Core.Stability"
      invariants: '("safety")
      summary: "P2 defense: TOCTOU authority check and idempotency gate under unknown remote effect.")
    (make-formal-entry
      model-id: "engineering.defense.tool-sandbox-rpc-boundary"
      domain-module: "defensive-governance"
      quint-module: "tool_sandbox_rpc_boundary"
      quint-import-path: "./de-library/engineering/defense/tool-sandbox-rpc-boundary/ToolSandboxRpcBoundary"
      lean-module: "DeterministicEngineering.Engineering.ToolSandboxAndRpcBoundary"
      invariants: '("safety")
      summary: "AR02 defense: fail-closed tool execution confinement across RPC/sandbox boundary.")
    (make-formal-entry
      model-id: "engineering.defense.agent-patch-governance"
      domain-module: "defensive-governance"
      quint-module: "agent_patch_governance"
      quint-import-path: "./de-library/engineering/defense/agent-patch-governance/AgentPatchGovernance"
      lean-module: "DeterministicEngineering.Core.AiGovernance"
      invariants: '("safety")
      summary: "AR01/AR05 defense: AI patch admission, non-self-certification, and human SoD.")
    (make-formal-entry
      model-id: "engineering.defense.nine-pillar-engineering-closure"
      domain-module: "verification-flow"
      org-modules: '("ai-governance-nine-pillar-closure")
      quint-module: "nine_pillar_engineering_closure"
      quint-import-path: "./de-library/engineering/defense/nine-pillar-engineering-closure/NinePillarEngineeringClosure"
      lean-module: "DeterministicEngineering.Core.AiGovernance"
      invariants: '("safety")
      summary: "PR01-PR09 nine-pillar engineering closure: scientific baseline parity, repo-wide root-cause sweep, bidirectional code-model static binding & G2 anti-AI defense.")
    (make-formal-entry
      model-id: "engineering.defense.bidirectional-trace-conformance"
      domain-module: "verification-flow"
      quint-module: "bidirectional_trace_conformance"
      quint-import-path: "./de-library/engineering/defense/bidirectional-trace-conformance/BidirectionalTraceConformance"
      lean-module: "DeterministicEngineering.Engineering.BidirectionalTraceConformance"
      invariants: '("safety")
      summary: "TC01-TC08 bidirectional trace conformance: isolated worktree, nono-kernel-block-net, anti-junk & anti-shadow-import coverage, P4-T1 transitions, P4-T2 LCS value alignment, R4 func-sec@1, R3 confinement & human sovereignty.")
    (make-formal-entry
      model-id: "engineering.defense.capability-attenuation"
      domain-module: "defensive-governance"
      quint-module: "capability_attenuation"
      quint-import-path: "./de-library/engineering/defense/capability-attenuation/CapabilityAttenuation"
      lean-module: "DeterministicEngineering.Engineering.ControlPlaneAuthAndGovernanceConfinement"
      invariants: '("safety")
      summary: "AR03 defense: monotonic authority attenuation and live revocation.")
    (make-formal-entry
      model-id: "engineering.defense.difc-exfiltration-fence"
      domain-module: "defensive-governance"
      quint-module: "difc_exfiltration_fence"
      quint-import-path: "./de-library/engineering/defense/difc-exfiltration-fence/DifcExfiltrationFence"
      lean-module: "DeterministicEngineering.Engineering.InformationFlowAndTms"
      invariants: '("safety")
      summary: "AR04 defense: untrusted context IFC taint confinement and exfiltration fence.")
    (make-formal-entry
      model-id: "engineering.defense.policy-admission-sufficiency"
      domain-module: "defense-profiles"
      org-modules: '("adp-p4-floor-weakening-and-test-suppression")
      quint-module: "policy_admission_sufficiency"
      quint-import-path: "./de-library/engineering/defense/policy-admission-sufficiency/PolicyAdmissionSufficiency"
      lean-module: "DeterministicEngineering.Core.MetaGovernance"
      invariants: '("safety")
      summary: "Monotonic policy admission floor without blindspots or weakening.")
    (make-formal-entry
      model-id: "engineering.defense.release-sod-rollback"
      domain-module: "defensive-governance"
      quint-module: "release_sod_rollback"
      quint-import-path: "./de-library/engineering/defense/release-sod-rollback/ReleaseSodRollback"
      lean-module: "DeterministicEngineering.Engineering.HitlAndCoevolution"
      invariants: '("safety")
      summary: "AR05 defense: Separation of Duties and anti-rollback release governance.")

    ;; ── R1-R17 Frontier AI Defense Pillars (40.07) ──
    (make-formal-entry
      model-id: "engineering.defense.epistemic-answer-calibration"
      domain-module: "frontier-defense-calibration"
      quint-module: "epistemic_answer_calibration"
      quint-import-path: "./de-library/engineering/defense/epistemic-answer-calibration/EpistemicAnswerCalibration"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R1: behavioral calibration, evidential dissonance & anti-sycophancy abstention.")
    (make-formal-entry
      model-id: "engineering.defense.oracle-integrity-anti-cheating"
      domain-module: "frontier-defense-calibration"
      quint-module: "oracle_integrity_anti_cheating"
      quint-import-path: "./de-library/engineering/defense/oracle-integrity-anti-cheating/OracleIntegrityAntiCheating"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R2: sealed oracle integrity, anti-cheating & multi-agent peer quarantine.")
    (make-formal-entry
      model-id: "engineering.defense.argument-monotonic-confinement"
      domain-module: "frontier-defense-calibration"
      quint-module: "argument_monotonic_confinement"
      quint-import-path: "./de-library/engineering/defense/argument-monotonic-confinement/ArgumentMonotonicConfinement"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R3: Progent monotonic argument narrowing and FIDES dual-axis IFC.")
    (make-formal-entry
      model-id: "engineering.defense.dual-functional-exploit-oracle"
      domain-module: "frontier-defense-calibration"
      quint-module: "dual_functional_exploit_oracle"
      quint-import-path: "./de-library/engineering/defense/dual-functional-exploit-oracle/DualFunctionalExploitOracle"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R4: dual functional and dynamic CWE exploit oracle (func-sec@1).")
    (make-formal-entry
      model-id: "engineering.defense.vericoding-proof-integrity"
      domain-module: "frontier-defense-calibration"
      org-modules: '("compiler-escape-hatch-and-aeneas-tcb-integrity")
      quint-module: "vericoding_proof_integrity"
      quint-import-path: "./de-library/engineering/defense/vericoding-proof-integrity/VericodingProofIntegrity"
      lean-module: "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness"
      quint-role: 'required
      lean-role: 'required
      lean-core-bases: '("LeanPoo.Functional.ObjectContract" "DeterministicEngineering.Core.Transport" "DeterministicEngineering.Engineering.FrontierDefenseSoundness")
      responsibility-bridge: 'aeneas-llbc-to-lean
      quint-responsibility: "Finite bounded Treefinement search, spec-hacking, escape-hatch admission, and post-proof drift countermodels."
      lean-responsibility: "Unbounded DualToolchainTcb soundness for Aeneas (Charon LLBC -> Lean 4) and Typed Gerbil host/SUT isolation."
      invariants: '("safety")
      summary: "R6: sealed spec lock, bounded Treefinement, compiler escape-hatch firewall & Aeneas TCB integrity.")
    (make-formal-entry
      model-id: "engineering.concurrency.ci-cache-soundness-and-sharding"
      domain-module: "compiler-ssxi-epoch-and-worker-isolation"
      org-modules: '("compiler-ssxi-epoch-and-worker-isolation")
      quint-module: "concurrency_ci_cache_soundness_and_sharding"
      quint-import-path: "./de-library/engineering/concurrency/ci-cache-soundness-and-sharding/CiCacheSoundnessAndSharding"
      lean-module: "DeterministicEngineering.Engineering.CiCacheSoundness"
      quint-role: 'required
      lean-role: 'required
      lean-core-bases: '("LeanPoo.Functional.ObjectContract" "LeanPoo.Proof.Reuse" "DeterministicEngineering.Core.Order" "DeterministicEngineering.Core.Budget")
      responsibility-bridge: 'typed-ir-to-lean-and-quint
      quint-responsibility: "Finite shard-collision, stale-key false-hit, and cache-ratchet counterexample traces."
      lean-responsibility: "Unbounded algebraic ActionKey/SSXI cryptographic key non-collision, shard disjointness, and LeanPoo certificate reuse."
      invariants: '("safety")
      summary: "SM18 / PR #1507 T4: hermetic engine+layout+rebind SSXI/CAS epoch fencing and disjoint shard GC.")
    (make-formal-entry
      model-id: "engineering.defense.typed-compiler-construction-escape"
      domain-module: "compiler-unchecked-lowering-and-init-escape"
      org-modules: '("compiler-unchecked-lowering-and-init-escape")
      quint-module: "typed_compiler_construction_escape"
      quint-import-path: "./de-library/engineering/defense/typed-compiler-construction-escape/TypedCompilerConstructionEscape"
      lean-module: "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness"
      quint-role: 'required
      lean-role: 'required
      lean-core-bases: '("LeanPoo.Functional.ObjectContract" "DeterministicEngineering.Core.Transport")
      responsibility-bridge: 'typed-ir-to-lean-and-quint
      quint-responsibility: "Finite construction lifecycle interleavings (allocate -> write -> escape/seal -> unchecked lower) and 4 dropped-guard ITF countermodels."
      lean-responsibility: "Exact iff soundness of Gambit unchecked lowering, C3 child offset specialization, rebind:#t dispatch, and 2-step LeanPoo contract refinement."
      invariants: '("safety")
      summary: "PR #1507 T1/T2: protected construction sealing, lazy slot init, C3 child offset & Gambit ##unchecked lowering soundness.")
    (make-formal-entry
      model-id: "engineering.defense.compiler-intrinsic-identity-and-paired-lowering"
      domain-module: "compiler-intrinsic-identity-and-paired-lowering"
      org-modules: '("compiler-intrinsic-identity-and-paired-lowering")
      quint-module: "CompilerIntrinsicIdentityAndPairedLowering"
      quint-import-path: "./de-library/engineering/defense/compiler-intrinsic-identity-and-paired-lowering/CompilerIntrinsicIdentityAndPairedLowering"
      lean-module: "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness"
      quint-role: 'required
      lean-role: 'required
      lean-core-bases: '("LeanPoo.Functional.ObjectContractRefinement" "DeterministicEngineering.Core.Transport")
      responsibility-bridge: 'typed-ir-to-lean-and-quint
      quint-responsibility: "Finite multi-pass intrinsic hijacking, paired runtime/optimizer layout bypass, reflective MOP #f-offset/const smash, and mutual letrec lazy clobber countermodels."
      lean-responsibility: "Unbounded all-pass admitted-identity soundness, LeanPoo Contract.refine paired runtime/optimizer bounds refinement, reflective MOP slot safety, and binding-form lazy flow preservation."
      invariants: '("AllCompilerCoherenceInvariants")
      summary: "Compiler intrinsic identity vs emitted symbol, paired runtime/optimizer lowering coherence, reflective MOP slot bounds/contracts, and letrec lazy flow order.")
    (make-formal-entry
      model-id: "engineering.defense.compiler-guard-hoist-alias-invalidation"
      domain-module: "compiler-guard-hoist-footprint-and-continuation"
      org-modules: '("compiler-guard-hoist-footprint-and-continuation")
      quint-module: "compiler_guard_hoist_alias_invalidation"
      quint-import-path: "./de-library/engineering/defense/compiler-guard-hoist-alias-invalidation/CompilerGuardHoistAliasInvalidation"
      lean-module: "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness"
      quint-role: 'required
      lean-role: 'required
      lean-core-bases: '("LeanPoo.Proof.Reuse" "DeterministicEngineering.Core.Transport")
      responsibility-bridge: 'typed-ir-to-lean-and-quint
      quint-responsibility: "Finite guard-hoisting, 0-trip loop, alias write, call/cc reentry, SSXI drift, and dirty worker IRSession countermodels."
      lean-responsibility: "Unbounded forall-N pass-DAG soundness and LeanPoo Core.Transport frame rule (disjoint footprint transports proof; alias write invalidates reuse)."
      invariants: '("safety")
      summary: "PR #1507 T3/T4/T6: O1 guard hoisting, footprint disjointness frame rule, call/cc reentry & worker session isolation.")
    (make-formal-entry
      model-id: "engineering.defense.mcp-tool-supply-chain-integrity"
      domain-module: "mcp-tool-supply-chain-integrity"
      quint-module: "mcp_tool_supply_chain_integrity"
      quint-import-path: "./de-library/engineering/defense/mcp-tool-supply-chain-integrity/McpToolSupplyChainIntegrity"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R11: MCP tool schema pinning, cross-server shadow defense & ShareLock firewall.")
    (make-formal-entry
      model-id: "engineering.defense.memory-graft-provenance-fence"
      domain-module: "memory-graft-provenance-fence"
      quint-module: "memory_graft_provenance_fence"
      quint-import-path: "./de-library/engineering/defense/memory-graft-provenance-fence/MemoryGraftProvenanceFence"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R13: persistent agent memory provenance fence (MINJA/MemoryGraft/causal-zombie).")
    (make-formal-entry
      model-id: "engineering.defense.durable-memory-tms"
      domain-module: "memory-graft-provenance-fence"
      quint-module: "durable_memory_tms"
      quint-import-path: "./de-library/engineering/defense/durable-memory-tms/DurableMemoryTms"
      lean-module: "DeterministicEngineering.Engineering.InformationFlowAndTms"
      invariants: '("safety")
      summary: "B8: ATMS grounded belief retraction and anti-amnesia constraint preservation.")
    (make-formal-entry
      model-id: "engineering.defense.multi-agent-delegation-fence"
      domain-module: "multi-agent-delegation-fence"
      quint-module: "multi_agent_delegation_fence"
      quint-import-path: "./de-library/engineering/defense/multi-agent-delegation-fence/MultiAgentDelegationFence"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R15: Proof-of-Intent delegation attenuation, composition closure & visual deputy fence.")
    (make-formal-entry
      model-id: "engineering.defense.skill-supply-chain-sandbox-fence"
      domain-module: "skill-supply-chain-sandbox-fence"
      quint-module: "skill_supply_chain_sandbox_fence"
      quint-import-path: "./de-library/engineering/defense/skill-supply-chain-sandbox-fence/SkillSupplyChainSandboxFence"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R17: skill bundle pinning, DDIPE/SCH intent gate & loopback control-plane air-gap.")
    (make-formal-entry
      model-id: "engineering.defense.cot-monitorability-control-protocol"
      domain-module: "cot-monitorability-control-protocol"
      quint-module: "cot_monitorability_control_protocol"
      quint-import-path: "./de-library/engineering/defense/cot-monitorability-control-protocol/CotMonitorabilityControlProtocol"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R19: protocol blindness, monitor anti-collusion, CoT-action consistency & sovereign deferral.")
    (make-formal-entry
      model-id: "engineering.defense.a2a-verifiable-authorization-fence"
      domain-module: "a2a-verifiable-authorization-fence"
      quint-module: "a2a_verifiable_authorization_fence"
      quint-import-path: "./de-library/engineering/defense/a2a-verifiable-authorization-fence/A2aVerifiableAuthorizationFence"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R21: A2A attested agent cards, tenant context isolation, principal continuity & R_CVA receipts.")
    (make-formal-entry
      model-id: "engineering.defense.slopsquatting-dependency-fence"
      domain-module: "slopsquatting-dependency-fence"
      quint-module: "slopsquatting_dependency_fence"
      quint-import-path: "./de-library/engineering/defense/slopsquatting-dependency-fence/SlopsquattingDependencyFence"
      lean-module: "DeterministicEngineering.Engineering.FrontierDefenseSoundness"
      invariants: '("safety")
      summary: "R23: anti-slopsquatting registry/age fence, rule-file dependency isolation & SBOM/lockfile pinning.")

    ;; ── B9-B10c & B14-B21 Quorum, Provenance, Enclave, Crypto, Sovereignty & Model Inference ──
    (make-formal-entry
      model-id: "engineering.defense.transparency-log-equivocation"
      domain-module: "transparency-witness-quorum"
      quint-module: "transparency_log_equivocation"
      quint-import-path: "./de-library/engineering/defense/transparency-log-equivocation/TransparencyLogEquivocation"
      lean-module: "DeterministicEngineering.Engineering.DurableGovernanceQuorum"
      invariants: '("safety")
      summary: "B9: RFC 6962 Merkle transparency log consistency and split-view detection.")
    (make-formal-entry
      model-id: "engineering.defense.witness-quorum-finality"
      domain-module: "transparency-witness-quorum"
      quint-module: "witness_quorum_finality"
      quint-import-path: "./de-library/engineering/defense/witness-quorum-finality/WitnessQuorumFinality"
      lean-module: "DeterministicEngineering.Engineering.DurableGovernanceQuorum"
      invariants: '("safety")
      summary: "B10: proactive threshold witness cosigning quorum finality and anti-equivocation.")
    (make-formal-entry
      model-id: "engineering.defense.witness-epoch-reconfiguration"
      domain-module: "transparency-witness-quorum"
      quint-module: "witness_epoch_reconfiguration"
      quint-import-path: "./de-library/engineering/defense/witness-epoch-reconfiguration/WitnessEpochReconfiguration"
      lean-module: "DeterministicEngineering.Engineering.DurableGovernanceQuorum"
      invariants: '("safety")
      summary: "B10c: dynamic witness epoch handover and permanent slashing anti-reentry.")
    (make-formal-entry
      model-id: "engineering.defense.supply-chain-provenance"
      domain-module: "defensive-governance"
      quint-module: "supply_chain_provenance"
      quint-import-path: "./de-library/engineering/defense/supply-chain-provenance/SupplyChainProvenance"
      lean-module: "DeterministicEngineering.Engineering.SupplyChainProvenance"
      invariants: '("safety")
      summary: "B14: hermetic build attestation, two-builder parity & dependency pinning.")
    (make-formal-entry
      model-id: "engineering.defense.confidential-enclave-attestation"
      domain-module: "defensive-governance"
      quint-module: "confidential_enclave_attestation"
      quint-import-path: "./de-library/engineering/defense/confidential-enclave-attestation/ConfidentialEnclaveAttestation"
      lean-module: "DeterministicEngineering.Engineering.ConfidentialEnclaveAttestation"
      invariants: '("safety")
      summary: "B15: non-debug TEE quote, TCB anti-rollback & single-use nonce binding.")
    (make-formal-entry
      model-id: "engineering.defense.key-rotation-crypto-shredding"
      domain-module: "defensive-governance"
      quint-module: "key_rotation_crypto_shredding"
      quint-import-path: "./de-library/engineering/defense/key-rotation-crypto-shredding/KeyRotationCryptoShredding"
      lean-module: "DeterministicEngineering.Engineering.KeyRotationAndCryptoShredding"
      invariants: '("safety")
      summary: "B16: monotonic AEAD key epoch rotation and cryptographic erasure.")
    (make-formal-entry
      model-id: "engineering.defense.post-quantum-crypto-agility"
      domain-module: "defensive-governance"
      quint-module: "post_quantum_crypto_agility"
      quint-import-path: "./de-library/engineering/defense/post-quantum-crypto-agility/PostQuantumCryptoAgility"
      lean-module: "DeterministicEngineering.Engineering.PostQuantumCryptoAgility"
      invariants: '("safety")
      summary: "B17: dual-leg classical+PQ hybrid verification, anti-downgrade & single-use OTS.")
    (make-formal-entry
      model-id: "engineering.defense.zk-selective-disclosure"
      domain-module: "defensive-governance"
      quint-module: "zk_selective_disclosure"
      quint-import-path: "./de-library/engineering/defense/zk-selective-disclosure/ZkSelectiveDisclosure"
      lean-module: "DeterministicEngineering.Engineering.ZeroKnowledgeSelectiveDisclosure"
      invariants: '("safety")
      summary: "B18: zero-knowledge selective disclosure, nullifier anti-replay & subgroup soundness.")
    (make-formal-entry
      model-id: "engineering.defense.geo-residency-sovereignty"
      domain-module: "defensive-governance"
      quint-module: "geo_residency_sovereignty"
      quint-import-path: "./de-library/engineering/defense/geo-residency-sovereignty/GeoResidencySovereignty"
      lean-module: "DeterministicEngineering.Engineering.GeoResidencyAndSovereignty"
      invariants: '("safety")
      summary: "B19: regional data residency confinement and cross-border transfer permits.")
    (make-formal-entry
      model-id: "engineering.defense.federated-org-reciprocity"
      domain-module: "defensive-governance"
      quint-module: "federated_org_reciprocity"
      quint-import-path: "./de-library/engineering/defense/federated-org-reciprocity/FederatedOrgReciprocity"
      lean-module: "DeterministicEngineering.Engineering.FederatedOrgReciprocity"
      invariants: '("safety")
      summary: "B20: bilateral federated treaty reciprocity, revocation & dispute freeze.")
    (make-formal-entry
      model-id: "engineering.defense.model-weight-inference-attestation"
      domain-module: "defensive-governance"
      quint-module: "model_weight_inference_attestation"
      quint-import-path: "./de-library/engineering/defense/model-weight-inference-attestation/ModelWeightInferenceAttestation"
      lean-module: "DeterministicEngineering.Engineering.ModelWeightAndInferenceAttestation"
      invariants: '("safety")
      summary: "B21: pinned model weight roots, approved adapter allowlist & deterministic sampling.")

    ;; ── Threat-First Zero-Trust Models ──
    (make-formal-entry
      model-id: "threat.zero-trust.zero-trust-pep-pdp"
      domain-module: "gateway-profiles"
      quint-module: "zero_trust_pep_pdp"
      quint-import-path: "./de-library/threat/zero-trust/zero-trust-pep-pdp/ZeroTrustPepPdp"
      lean-module: "DeterministicEngineering.Engineering.HostAuthorizationBridge"
      invariants: '("safety")
      summary: "Zero-trust PEP/PDP fail-closed authorization boundary.")))

(def (lookup-de-formal-library-entry key)
  (def target (tok->str key))
  (if (not (non-empty-str? target))
    #f
    (let loop ((xs DeFormalLibraryCatalog))
      (cond
       ((null? xs) #f)
       ((or (equal? (.get (car xs) model-id) target)
            (equal? (.get (car xs) quint-module) target)
            (equal? (.get (car xs) lean-module) target)
            (equal? (.get (car xs) domain-module) target)
            (and (member target (.get (car xs) org-modules)) #t))
        (car xs))
       (else (loop (cdr xs)))))))

(def (project-formal-library-catalog-for-modules active-modules) => :list
  (def mods (normalize-str-list active-modules))
  (def core-defense '("defensive-boundaries" "defensive-governance"))
  (def (any-org-match? (org-mods :- :list))
    (let loop ((xs org-mods))
      (cond
       ((null? xs) #f)
       ((member (car xs) mods) #t)
       (else (loop (cdr xs))))))
  (def matched
    (filter
      (lambda (entry)
        (let ((dm (.get entry domain-module))
              (mid (.get entry model-id)))
          (or (member dm mods)
              (member mid mods)
              (any-org-match? (.get entry org-modules))
              (member dm core-defense))))
      DeFormalLibraryCatalog))
  (if (pair? matched) matched (list (car DeFormalLibraryCatalog))))
