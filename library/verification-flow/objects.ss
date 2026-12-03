;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Fun-Flow TaskFamily descriptors, registry extension, and Runnable
;;; prototypes for multi-method verification (10.154). Zero I/O.
(import
  :clan/poo/object
  (only-in :clan/poo/type validate)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           make-task-family-descriptor
           default-task-family-registry
           task-family-registry-extend)
  "types.ss")
(export
  DefaultVerificationFlowConfig
  DeQuintTaskFamily
  DeLeanPooTaskFamily
  DeSourceContractTaskFamily
  DeNativeOracleTaskFamily
  DeVerificationMethodFamilies
  DeVerificationTaskFamilyRegistry
  FormalMethodResponsibilityMatrix
  route-formal-method-for-obligation
  RunnableTarget.
  QuintRunnableTarget.
  LeanPooRunnableTarget.
  SourceContractRunnableTarget.
  NativeOracleRunnableTarget.)

(def DefaultVerificationFlowConfig
  (validate VerificationFlowConfigType
    (.o schema: "deterministic-engineering.verification-flow.v1"
        require-mr-admission?: #t
        require-countermodel-floor?: #t)))

(def (make-method-family (id : :symbol) (capability : :symbol) (runtime-owner : :symbol) (adapter-op : :symbol) (allowed-claims : :list))
  (validate VerificationMethodFamilyType
    (.o identity: id
        descriptor: (make-task-family-descriptor id capability 'adapter runtime-owner adapter-op)
        claim-kinds: allowed-claims)))

(def DeQuintTaskFamily
  (make-method-family
    'de-quint
    'quint-apalache-mbt
    'quint-modules-resolver
    'run-quint-plan
    '(bounded-interleaving fault-race guard-countermodel mbt-trace)))

(def DeLeanPooTaskFamily
  (make-method-family
    'de-lean-poo
    'lean4-lake-kernel
    'lake-lean
    'run-lean-lake-check
    '(unbounded-invariant
      algebraic-bound
      contract-refinement
      proof-transport
      aeneas-llbc-functional-proof
      lowering-soundness-proof)))

(def DeSourceContractTaskFamily
  (make-method-family
    'de-source-contract
    'cbmc-kani-clippy
    'native-toolchain
    'run-source-contract
    '(source-memory-ub
      drop-unwind-safety
      api-ban-lint
      compiler-pass-dag-soundness
      bootstrap-artifact-isolation)))

(def DeNativeOracleTaskFamily
  (make-method-family
    'de-native-oracle
    'mbt-fault-oracle
    'ops-contained-runner
    'run-contained-oracle
    '(empirical-mbt-replay
      os-sigkill-oracle
      zero-leak-assertion
      differential-o0-o1-oracle
      asan-ubsan-lowering-oracle)))

(def (make-dispatch-profile
      profile-id: pid
      quint-role: qr
      quint-claims: qc
      quint-responsibility: qresp
      lean-role: lr
      lean-claims: lc
      lean-core-bases: lbases
      lean-responsibility: lresp
      bridge-kind: bkind)
  (validate FormalMethodDispatchProfileType
    (.o profile-id: pid
        quint-role: qr
        quint-claims: qc
        quint-responsibility: qresp
        lean-role: lr
        lean-claims: lc
        lean-core-bases: lbases
        lean-responsibility: lresp
        bridge-kind: bkind
        forbid-quint-inflation?: #t)))

;; Explicit SysML-grounded Quint vs Lean (LeanPoo + library math + Aeneas)
;; responsibility matrix. Replaces bare optional QNT/Lean attributes so LLM agents
;; never inflate Quint into unbounded algebraic/refinement proofs or underuse LeanPoo.
(def FormalMethodResponsibilityMatrix
  (.o
    bounded-state-machine-protocol:
    (make-dispatch-profile
      profile-id: 'bounded-state-machine-protocol
      quint-role: 'required
      quint-claims: '(bounded-interleaving fault-race guard-countermodel mbt-trace)
      quint-responsibility: "Explore finite-horizon concurrent interleavings, fire MR05 dropped-guard countermodels, and emit live ITF traces for P4-T2 runtime alignment."
      lean-role: 'optional
      lean-claims: '(unbounded-invariant algebraic-bound)
      lean-core-bases: '("DeterministicEngineering.Core.Order" "DeterministicEngineering.Core.Conservation")
      lean-responsibility: "Optional lift when finite protocol invariants must generalize to unbounded forall-N epochs or queues."
      bridge-kind: 'quint-only-protocol)

    unbounded-algebraic-or-refinement:
    (make-dispatch-profile
      profile-id: 'unbounded-algebraic-or-refinement
      quint-role: 'not-applicable
      quint-claims: '()
      quint-responsibility: ""
      lean-role: 'required
      lean-claims: '(unbounded-invariant algebraic-bound contract-refinement proof-transport)
      lean-core-bases: '("LeanPoo.Functional.ObjectContract" "LeanPoo.Proof.Reuse" "DeterministicEngineering.Core.Transport" "DeterministicEngineering.Core.Budget" "DeterministicEngineering.Core.Conservation")
      lean-responsibility: "Prove unbounded forall-N arithmetic/conservation bounds, monotonic LeanPoo ObjectContract.refine strengthening, and Core.Transport frame-rule reuse without inflating Quint."
      bridge-kind: 'lean-only-algebraic)

    aeneas-llbc-functional-verification:
    (make-dispatch-profile
      profile-id: 'aeneas-llbc-functional-verification
      quint-role: 'not-applicable
      quint-claims: '()
      quint-responsibility: ""
      lean-role: 'required
      lean-claims: '(aeneas-llbc-functional-proof unbounded-invariant contract-refinement proof-transport)
      lean-core-bases: '("LeanPoo.Functional.ObjectContract" "DeterministicEngineering.Core.Transport" "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness")
      lean-responsibility: "Verify pure functional Lean 4 models extracted from Rust via Charon (LLBC) -> Aeneas (OCaml) -> Lean 4 under zero-sorry, zero-unsafe TCB integrity."
      bridge-kind: 'aeneas-llbc-to-lean)

    compiler-lowering-and-escape-soundness:
    (make-dispatch-profile
      profile-id: 'compiler-lowering-and-escape-soundness
      quint-role: 'required
      quint-claims: '(bounded-interleaving fault-race guard-countermodel mbt-trace)
      quint-responsibility: "Hunt finite construction-escape, lazy-slot, 0-trip guard-hoist, alias-mutation, call/cc reentry, and stale-SSXI counterexample traces (ITF -> O0/O1+ASan repro)."
      lean-role: 'required
      lean-claims: '(lowering-soundness-proof unbounded-invariant contract-refinement proof-transport)
      lean-core-bases: '("LeanPoo.Functional.ObjectContract" "LeanPoo.Proof.Reuse" "DeterministicEngineering.Core.Transport" "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness")
      lean-responsibility: "Prove exact iff unchecked-lowering soundness, unbounded forall-N ir-pass-sequence premise closure, and LeanPoo Core.Transport footprint-disjointness frame rule."
      bridge-kind: 'typed-ir-to-lean-and-quint)

    dual-protocol-and-conservation:
    (make-dispatch-profile
      profile-id: 'dual-protocol-and-conservation
      quint-role: 'required
      quint-claims: '(bounded-interleaving fault-race guard-countermodel mbt-trace)
      quint-responsibility: "Check finite protocol schedules, dropped-guard countermodels, and ITF replay parity."
      lean-role: 'required
      lean-claims: '(unbounded-invariant algebraic-bound contract-refinement proof-transport)
      lean-core-bases: '("LeanPoo.Functional.ObjectContract" "DeterministicEngineering.Core.Conservation" "DeterministicEngineering.Core.Budget" "DeterministicEngineering.Core.Containment" "DeterministicEngineering.Core.Transport")
      lean-responsibility: "Prove unbounded conservation/budget/containment laws and monotonic LeanPoo contract refinement across all parameter scales."
      bridge-kind: 'itf-to-theorem-correspondence)))

;; Mechanical zero-eval router selecting the exact Quint-vs-Lean responsibility profile
;; for a given claim-kind or problem-class symbol.
(def (route-formal-method-for-obligation key)
  (cond
   ((memq key '(aeneas-llbc-functional-proof aeneas-llbc-functional-verification aeneas))
    (.get FormalMethodResponsibilityMatrix aeneas-llbc-functional-verification))
   ((memq key '(lowering-soundness-proof compiler-lowering-and-escape-soundness compiler-soundness typed-gerbil))
    (.get FormalMethodResponsibilityMatrix compiler-lowering-and-escape-soundness))
   ((memq key '(unbounded-invariant algebraic-bound contract-refinement proof-transport unbounded-algebraic-or-refinement))
    (.get FormalMethodResponsibilityMatrix unbounded-algebraic-or-refinement))
   ((memq key '(bounded-interleaving fault-race guard-countermodel mbt-trace bounded-state-machine-protocol))
    (.get FormalMethodResponsibilityMatrix bounded-state-machine-protocol))
   (else
    (.get FormalMethodResponsibilityMatrix dual-protocol-and-conservation))))

(def DeVerificationMethodFamilies
  (.o quint: DeQuintTaskFamily
      lean-poo: DeLeanPooTaskFamily
      source-contract: DeSourceContractTaskFamily
      native-oracle: DeNativeOracleTaskFamily))

(def DeVerificationTaskFamilyRegistry
  (let* ((r1 (task-family-registry-extend default-task-family-registry (.get DeQuintTaskFamily descriptor)))
         (r2 (task-family-registry-extend r1 (.get DeLeanPooTaskFamily descriptor)))
         (r3 (task-family-registry-extend r2 (.get DeSourceContractTaskFamily descriptor))))
    (task-family-registry-extend r3 (.get DeNativeOracleTaskFamily descriptor))))

;; Pure POO prototypes for unified CLOS Runnable dispatch.
(.def RunnableTarget.
  identity: 'runnable.base
  obligation: 'unspecified
  claim-kind: 'bounded-interleaving
  inputs: '()
  produces: '()
  consumes: '()
  requires-premises: '()
  supports-premises: '())

(.def (QuintRunnableTarget. @ RunnableTarget.)
  family: DeQuintTaskFamily
  claim-kind: 'bounded-interleaving
  responsibility-scope: "Finite-horizon interleaving, dropped-guard countermodel hunting (MR05), and ITF trace emission for MBT / P4-T2 alignment."
  forbidden-claims: '(unbounded-invariant algebraic-bound contract-refinement proof-transport aeneas-llbc-functional-proof lowering-soundness-proof)
  dispatch-profile: (.get FormalMethodResponsibilityMatrix bounded-state-machine-protocol)
  quint-file: ""
  quint-module: ""
  stateful-quint?: #t
  countermodels: '())

(.def (LeanPooRunnableTarget. @ RunnableTarget.)
  family: DeLeanPooTaskFamily
  claim-kind: 'unbounded-invariant
  responsibility-scope: "Unbounded forall-N mathematical invariants, LeanPoo ObjectContract.refine monotonicity, Core.Transport frame-rule reuse, and Aeneas/compiler soundness proofs."
  forbidden-claims: '(bounded-interleaving fault-race guard-countermodel mbt-trace)
  lean-core-bases: '("LeanPoo.Functional.ObjectContract" "LeanPoo.Proof.Reuse" "DeterministicEngineering.Core.Transport")
  dispatch-profile: (.get FormalMethodResponsibilityMatrix unbounded-algebraic-or-refinement)
  lake-root: "packages/lean-models"
  lean-module: ""
  refines-core: ""
  require-zero-sorry?: #t)

(.def (SourceContractRunnableTarget. @ RunnableTarget.)
  family: DeSourceContractTaskFamily
  claim-kind: 'source-memory-ub
  subject-dir: ""
  tool: 'cbmc)

(.def (NativeOracleRunnableTarget. @ RunnableTarget.)
  family: DeNativeOracleTaskFamily
  claim-kind: 'os-sigkill-oracle
  crate-dir: ""
  fault-controls: '())
