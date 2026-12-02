;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Multi-window Yuanxu root declaration for deterministic-engineering.
;;; Core Scheme methods/contracts live in ./library; co-located Quint model units
;;; mount by symmetric 3-level formal domain hierarchy (<domain>/<subdomain>/<model>/)
;;; with orthogonal dotted tags and 3-axis Profiles (assurance.*, bound.*, governance.*).
(import :tao3k/yuanxu/module-system/selection/init-syntax)

(yuanxu!
  ;; Upstream Fun-Flow control plane selected on demand from agentic-ai-lab.
  :load-modules (from: :tao3k/agentic-ai-lab/init ModulesSource)
    mode: explicit
    mount: LabModules
    (funflow)

  ;; Core Gerbil/Yuanxu Scheme library (methods, contracts, profiles, organization).
  :load-modules "./library"
    mode: auto
    profile: engineering
    mount: Library
    :test-dir "./t"

  ;; ── Engineering Formal State Models (5 subdomains) ──
  :load-modules "./packages/quint-models/engineering/storage"
    mode: auto
    mount: Quint.Engineering.Storage
    export: QuintEngineeringStorageSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"
  (mvcc-ssi-write-skew profiles: (bound.extended-counterexample))

  :load-modules "./packages/quint-models/engineering/consensus"
    mode: auto
    mount: Quint.Engineering.Consensus
    export: QuintEngineeringConsensusSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"
  (raft-leader-commitment profiles: (bound.extended-counterexample))
  (bft-quorum-lock profiles: (bound.extended-counterexample))

  :load-modules "./packages/quint-models/engineering/concurrency"
    mode: auto
    mount: Quint.Engineering.Concurrency
    export: QuintEngineeringConcurrencySource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"
  (backpressure-memory profiles: (bound.compact))

  :load-modules "./packages/quint-models/engineering/parallel"
    mode: auto
    mount: Quint.Engineering.Parallel
    export: QuintEngineeringParallelSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"
  (hazard-pointers-tso profiles: (bound.deep-counterexample))

  :load-modules "./packages/quint-models/engineering/gc"
    mode: auto
    mount: Quint.Engineering.GC
    export: QuintEngineeringGcSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"

  :load-modules "./packages/quint-models/engineering/defense"
    mode: auto
    mount: Quint.Engineering.Defense
    export: QuintEngineeringDefenseSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"
  (epistemic-state-lattice profiles: (bound.extended-counterexample))
  (epistemic-answer-calibration profiles: (bound.extended-counterexample))
  (oracle-integrity-anti-cheating profiles: (bound.extended-counterexample))
  (argument-monotonic-confinement profiles: (bound.extended-counterexample))
  (dual-functional-exploit-oracle profiles: (bound.extended-counterexample))
  (vericoding-proof-integrity profiles: (bound.extended-counterexample))
  (bounded-negative-revalidation profiles: (bound.compact))
  (unknown-effect-retry profiles: (bound.compact))
  (policy-admission-sufficiency profiles: (bound.compact))
  (partial-order-delivery profiles: (bound.compact))
  (agent-patch-governance profiles: (bound.compact))
  (durable-agent-persistence profiles: (bound.compact))
  (async-merkle-cut profiles: (bound.compact))
  (byzantine-encrypted-store profiles: (bound.compact))
  (durable-ai-context-ssi profiles: (bound.compact))
  (release-sod-rollback profiles: (bound.compact))
  (hitl-durable-approval profiles: (bound.compact))
  (capability-attenuation profiles: (bound.compact))
  (durable-saga-budget profiles: (bound.compact))
  (difc-exfiltration-fence profiles: (bound.compact))
  (durable-memory-tms profiles: (bound.compact))
  (search-evidence-chain-integrity profiles: (bound.compact))
  (search-diversity-exploration profiles: (bound.compact))
  (transparency-log-equivocation profiles: (bound.compact))
  (witness-quorum-finality profiles: (bound.compact))
  (witness-epoch-reconfiguration profiles: (bound.compact))

  ;; ── Threat-First Formal Security Models (5 subdomains) ──
  :load-modules "./packages/quint-models/threat/zero-trust"
    mode: auto
    mount: Quint.Threat.ZeroTrust
    export: QuintThreatZeroTrustSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"

  :load-modules "./packages/quint-models/threat/identity"
    mode: auto
    mount: Quint.Threat.Identity
    export: QuintThreatIdentitySource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"

  :load-modules "./packages/quint-models/threat/protocol"
    mode: auto
    mount: Quint.Threat.Protocol
    export: QuintThreatProtocolSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"
  (tls13-0rtt-forward-secrecy profiles: (bound.compact))

  :load-modules "./packages/quint-models/threat/supply-chain"
    mode: auto
    mount: Quint.Threat.SupplyChain
    export: QuintThreatSupplyChainSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t"

  :load-modules "./packages/quint-models/threat/execution"
    mode: auto
    mount: Quint.Threat.Execution
    export: QuintThreatExecutionSource
    :profiles (assurance.bounded-proof bound.standard governance.mandatory-countermodels)
    :test-dir "./t")
