;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Deterministic Engineering (DE) Sub-Agent Domain Framework
;;; (`library/verification-flow/sub-agents.ss`).
;;;
;;; Boundary:
;;;   - DE owns ONLY Deterministic Engineering verification domain roles,
;;;     formal-method responsibility bindings (`FormalMethodResponsibilityMatrix`),
;;;     and DE sub-agent contracts (`de-quint-modeler`, `de-lean-poo-prover`,
;;;     `de-source-contract-auditor`, `de-native-oracle-runner`,
;;;     `de-org-dossier-certifier`).
;;;   - Generic agentic Evidence Chain, Temporal Causality, and Frontier
;;;     Deduplication live in `agentic-ai-lab` (`modules/evidence-assessment/`
;;;     & `modules/temporal-causality/`), composed by host runtimes (`marlin-agent-core`).
;;;   - Zero I/O, zero eval, read-only (`action-authorized?: #f`).

(import (only-in :clan/poo/object .def .get .o .ref .slot? object?)
        (only-in :clan/poo/type Type. define-type element? validate)
        (only-in :std/list/list every filter find)
        "types.ss"
        "objects.ss")

(export DeSubAgentSpec.
        DeSubAgentSpecType
        de-sub-agent-spec?
        DeQuintModelerSubAgent
        DeLeanPooProverSubAgent
        DeSourceContractAuditorSubAgent
        DeNativeOracleRunnerSubAgent
        DeOrgDossierCertifierSubAgent
        DeSubAgentRegistry
        de-lookup-sub-agent
        de-route-sub-agents-for-obligation
        de-sub-agent-roster->alist)

(def (%text? x) => :boolean
  (if (and (string? x) (> (string-length x) 0)) #t #f))

(def (%sym-list? xs) => :boolean
  (if (and (list? xs) (every symbol? xs)) #t #f))

(def (%text-list? xs) => :boolean
  (if (and (list? xs) (every %text? xs)) #t #f))

(.def DeSubAgentSpec.
  kind: 'deterministic-engineering.sub-agent.v1
  agent-id: 'de-sub-agent
  method-family: 'de-quint
  role-summary: ""
  allowed-claim-kinds: '()
  required-library-bases: '()
  produces-artifacts: '()
  consumes-artifacts: '()
  forbid-quint-inflation?: #t
  action-authorized?: #f)

(def (de-sub-agent-spec? v) => :boolean
  (if (and (object? v)
           (every (lambda (k) (.slot? v k))
                  '(kind agent-id method-family role-summary allowed-claim-kinds
                    required-library-bases produces-artifacts consumes-artifacts
                    forbid-quint-inflation? action-authorized?))
           (eq? (.ref v 'kind) 'deterministic-engineering.sub-agent.v1)
           (symbol? (.ref v 'agent-id))
           (symbol? (.ref v 'method-family))
           (%text? (.ref v 'role-summary))
           (%sym-list? (.ref v 'allowed-claim-kinds))
           (%text-list? (.ref v 'required-library-bases))
           (%text-list? (.ref v 'produces-artifacts))
           (%text-list? (.ref v 'consumes-artifacts))
           (eq? (.ref v 'forbid-quint-inflation?) #t)
           (eq? (.ref v 'action-authorized?) #f))
    #t #f))

(define-type (DeSubAgentSpecType @ Type.)
  .element?: de-sub-agent-spec?)

(def (make-de-sub-agent
      (id-val : :symbol) (family-val : :symbol) (role-val : :string)
      (claims-val : :list) (bases-val : :list)
      (produces-val : :list) (consumes-val : :list))
  (validate DeSubAgentSpecType
    (.o (:: @ DeSubAgentSpec.)
        (agent-id := id-val)
        (method-family := family-val)
        (role-summary := role-val)
        (allowed-claim-kinds := claims-val)
        (required-library-bases := bases-val)
        (produces-artifacts := produces-val)
        (consumes-artifacts := consumes-val)
        (forbid-quint-inflation? := #t)
        (action-authorized? := #f))))

(def DeQuintModelerSubAgent
  (make-de-sub-agent
   'de-quint-modeler
   'de-quint
   "Explore finite-horizon state-machine interleavings, dropped-guard countermodels, and live ITF witness traces without inflating Quint into unbounded proofs."
   '(bounded-interleaving fault-race guard-countermodel mbt-trace)
   '("packages/quint-models/engineering/defense")
   '("quint-overlay" "itf-trace")
   '("source-observation" "de-monitoring-projection")))

(def DeLeanPooProverSubAgent
  (make-de-sub-agent
   'de-lean-poo-prover
   'de-lean-poo
   "Prove unbounded forall-N invariants, algebraic bounds, LeanPoo ObjectContract refinement, Aeneas LLBC functional theorems, and lowering-soundness iff proofs."
   '(unbounded-invariant algebraic-bound contract-refinement proof-transport
     aeneas-llbc-functional-proof lowering-soundness-proof)
   '("LeanPoo.Functional.ObjectContract"
     "LeanPoo.Proof.Reuse"
     "DeterministicEngineering.Core.Transport"
     "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness")
   '("lean4-overlay" "zero-sorry-theorem-receipt")
   '("source-observation" "de-monitoring-projection")))

(def DeSourceContractAuditorSubAgent
  (make-de-sub-agent
   'de-source-contract-auditor
   'de-source-contract
   "Verify source-level memory safety, pass-DAG contracts, bootstrap isolation, and anti-defensive-programming (P1-P4) structural invariants."
   '(source-memory-ub drop-unwind-safety api-ban-lint
     compiler-pass-dag-soundness bootstrap-artifact-isolation)
   '("library/source-contracts" "library/defensive-boundaries")
   '("source-contract-receipt" "adp-hotspot-inventory")
   '("source-observation")))

(def DeNativeOracleRunnerSubAgent
  (make-de-sub-agent
   'de-native-oracle-runner
   'de-native-oracle
   "Execute isolated offline P4-T2 @TRACE conformance and Base-Fail -> Patch-Pass -> R4 func-sec@1 differential/ASan repro witnesses under host-configured sandbox."
   '(empirical-mbt-replay os-sigkill-oracle zero-leak-assertion
     differential-o0-o1-oracle asan-ubsan-lowering-oracle)
   '("library/verification-flow/trace-conformance.ss")
   '("trace-conformance-receipt" "repro-patch-witness")
   '("itf-trace" "candidate-patch")))

(def DeOrgDossierCertifierSubAgent
  (make-de-sub-agent
   'de-org-dossier-certifier
   'de-source-contract
   "Certify Org case dossiers against DE's native Orgize :org-contract and canonical RULE_ID <-> catalog bijection (PR01-PR09)."
   '(api-ban-lint compiler-pass-dag-soundness)
   '("library/org-contracts" "catalog/rule-id-contract.org")
   '("certified-org-dossier")
   '("itf-trace" "zero-sorry-theorem-receipt" "repro-patch-witness")))

(def DeSubAgentRegistry
  (list DeQuintModelerSubAgent
        DeLeanPooProverSubAgent
        DeSourceContractAuditorSubAgent
        DeNativeOracleRunnerSubAgent
        DeOrgDossierCertifierSubAgent))

(def (de-lookup-sub-agent (agent-id : :symbol))
  (find (lambda (a) (eq? (.ref a 'agent-id) agent-id)) DeSubAgentRegistry))

;;; Route an obligation key or claim-kind strictly through DE's SysML-grounded
;;; `FormalMethodResponsibilityMatrix` to the exact DE sub-agents required.
(def (de-route-sub-agents-for-obligation key)
  (let* ((profile (route-formal-method-for-obligation key))
         (q-role (.ref profile 'quint-role))
         (l-role (.ref profile 'lean-role))
         (selected
          (append
           (if (eq? q-role 'required) (list DeQuintModelerSubAgent) '())
           (if (eq? l-role 'required) (list DeLeanPooProverSubAgent) '())
           (list DeNativeOracleRunnerSubAgent DeOrgDossierCertifierSubAgent))))
    (.o (obligation-key := key)
        (dispatch-profile := (.ref profile 'profile-id))
        (bridge-kind := (.ref profile 'bridge-kind))
        (quint-role := q-role)
        (lean-role := l-role)
        (forbid-quint-inflation? := #t)
        (sub-agents := selected))))

(def (de-sub-agent-roster->alist) => :list
  (map (lambda (a)
         (list (cons 'agent-id (.ref a 'agent-id))
               (cons 'method-family (.ref a 'method-family))
               (cons 'role-summary (.ref a 'role-summary))
               (cons 'allowed-claim-kinds (.ref a 'allowed-claim-kinds))
               (cons 'produces-artifacts (.ref a 'produces-artifacts))
               (cons 'consumes-artifacts (.ref a 'consumes-artifacts))
               (cons 'forbid-quint-inflation? (.ref a 'forbid-quint-inflation?))
               (cons 'action-authorized? (.ref a 'action-authorized?))))
       DeSubAgentRegistry))
