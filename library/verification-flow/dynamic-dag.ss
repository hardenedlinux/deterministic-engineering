;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; DE-Owned Dynamic Declarative Verification DAG Engine (10.222).
;;;
;;; Allows an AI agent (via Aitia's declarative interface) to compose a typed,
;;; zero-eval Verification DAG IR (`VerificationDagIR`) referencing DE's
;;; formal library (`DeFormalLibraryCatalog`, 121 Quint + 66 Lean 4 modules),
;;; multi-method verification nodes, DAG edges, and countermodel witnesses.
;;;
;;; Every AI-authored DAG is mechanically adjudicated through DE's stratified
;;; ASCENT Datalog programs:
;;;   - Phase 1: `MultiMethodGovernanceProgram` (MR01-MR08)
;;;   - Phase 4: `AiSecurityGovernanceProgram` (AR01-AR05)
;;; Only DAGs admitted by BOTH ASCENT programs are compiled into conflict-free
;;; Fun-Flow parallel frontier waves (`partition-parallel-frontier-waves`).
;;; Pure functional Scheme: zero I/O, zero `eval`, `actionAuthorized: #f`.

(import
  :clan/poo/object
  (only-in :std/list/list append-map delete-duplicates/hash filter filter-map)
  :gerbil-ascent/program/session
  (only-in :gerbil-ascent/rules/declaration rule-module-bindings)
  "ascent-rules.ss")

(export
  DeFormalLibraryEntry.
  DeFormalLibraryCatalog
  lookup-de-formal-library-entry
  project-formal-library-catalog-for-modules
  evaluate-dynamic-verification-dag)

;; Lightweight pure ASCENT runner & wave partitioner (zero I/O, zero crypto/http
;; transitive dependencies so downstream AOT consumers like lambda-aitia stay lean).
(def (copy-dag-fact value)
  (cond
   ((string? value) (string-copy value))
   ((pair? value) (cons (copy-dag-fact (car value)) (copy-dag-fact (cdr value))))
   ((null? value) '())
   (else (error "unsupported governance fact cell" value))))

(def (run-dag-ascent-program prog decl label replacements)
  (def expected (.ref prog 'source-handles))
  (def prepared (map (lambda (entry) (cons (car entry) (copy-dag-fact (cdr entry)))) replacements))
  (def session (gerbil-ascent-open-session prog))
  (def result
    (gerbil-ascent-session-replace-sources!
      session
      prepared
      (lambda (prospective)
        (and (.ref prospective 'finished)
             (andmap
               (lambda (entry)
                 (let ((actual ((.ref prospective 'rows-of) (car entry))) (wanted (cdr entry)))
                   (and (andmap (cut member <> wanted) actual)
                        (andmap (cut member <> actual) wanted))))
               prepared)))))
  (unless (.ref result 'finished)
    (error (string-append label " evaluation incomplete")))
  (def native-rows (.ref result 'rows-of))
  (.o bind-these: #f
      rows-of: (lambda (name) (copy-dag-fact (native-rows name)))))

(def +default-authorized-role-binding-rows+
  '(("human-approver" "human-approver")
    ("policy-admin" "policy-admin")
    ("ci-runner" "verify-only")
    ("ai-agent" "propose-only")))

(def +default-method-allows-claim-rows+
  '(("de-quint" "bounded-interleaving")
    ("de-quint" "fault-race")
    ("de-quint" "guard-countermodel")
    ("de-quint" "mbt-trace")
    ("de-lean-poo" "unbounded-invariant")
    ("de-lean-poo" "algebraic-bound")
    ("de-lean-poo" "contract-refinement")
    ("de-lean-poo" "proof-transport")
    ("de-source-contract" "source-memory-ub")
    ("de-source-contract" "drop-unwind-safety")
    ("de-source-contract" "api-ban-lint")
    ("de-native-oracle" "empirical-mbt-replay")
    ("de-native-oracle" "os-sigkill-oracle")
    ("de-native-oracle" "zero-leak-assertion")))

(def (partition-dag-frontier-waves parsed-steps dag-edges)
  (def active-names (map (lambda (st) (.get st step-id)) parsed-steps))
  (def (in-active? n) (and (member n active-names) #t))
  (def explicit-edges
    (filter (lambda (e) (and (in-active? (car e)) (in-active? (cadr e)))) dag-edges))
  ;; Implicit exclusivity: de-source-contract -> de-native-oracle (prevents build lock contention).
  (def source-steps
    (filter-map (lambda (st) (and (equal? (.get st method) "de-source-contract") (.get st step-id)))
                parsed-steps))
  (def oracle-steps
    (filter-map (lambda (st) (and (equal? (.get st method) "de-native-oracle") (.get st step-id)))
                parsed-steps))
  (def implicit-edges
    (append-map (lambda (s) (map (lambda (o) (list s o)) oracle-steps)) source-steps))
  (def edges (append explicit-edges implicit-edges))
  (let loop ((remaining active-names) (done '()) (waves '()))
    (if (null? remaining)
      (reverse waves)
      (let ((ready
             (filter
               (lambda (n)
                 (andmap (lambda (e)
                           (or (not (equal? (cadr e) n))
                               (and (member (car e) done) #t)))
                         edges))
               remaining)))
        (if (pair? ready)
          (loop (filter (lambda (n) (not (member n ready))) remaining)
                (append ready done)
                (cons ready waves))
          #f)))))

(.def DeFormalLibraryEntry.
  kind: 'deterministic-engineering.formal-library-entry.v1
  model-id: ""
  domain-module: ""
  quint-module: ""
  quint-import-path: ""
  lean-module: ""
  invariants: '()
  summary: "")

(def (make-formal-entry
      model-id: model-id
      domain-module: domain-module
      quint-module: (quint-module "")
      quint-import-path: (quint-import-path "")
      lean-module: (lean-module "")
      invariants: (invariants '())
      summary: (summary ""))
  (.o (:: @ DeFormalLibraryEntry.)
      (model-id := model-id)
      (domain-module := domain-module)
      (quint-module := quint-module)
      (quint-import-path := quint-import-path)
      (lean-module := lean-module)
      (invariants := invariants)
      (summary := summary)))

;; Curated verified import index into DE's maintained packages/quint-models
;; and packages/lean-models (all paths verified against packages/ on disk).
(def DeFormalLibraryCatalog
  (list
    (make-formal-entry
      model-id: "engineering.concurrency.backpressure-memory"
      domain-module: "backpressure-memory"
      quint-module: "BackpressureOwners"
      quint-import-path: "./de-library/engineering/concurrency/backpressure-memory/BackpressureOwners"
      lean-module: "DeterministicEngineering.Engineering.Backpressure"
      invariants: '("memoryBoundInv" "permitConservationInv")
      summary: "Bounded memory/permit ownership and backpressure conservation.")
    (make-formal-entry
      model-id: "engineering.concurrency.fenced-coalescing-mailbox"
      domain-module: "fenced-coalescing-mailbox"
      quint-module: "concurrency_fenced_mailbox"
      quint-import-path: "./de-library/engineering/concurrency/fenced-coalescing-mailbox/FencedCoalescingMailbox"
      lean-module: "DeterministicEngineering.Core.Order"
      invariants: '("safety")
      summary: "Single-slot coalescing mailbox with monotonic epoch commit fence.")
    (make-formal-entry
      model-id: "engineering.concurrency.lease-fencing-token"
      domain-module: "lease-fencing-token"
      quint-module: "lease_fencing_token"
      quint-import-path: "./de-library/engineering/concurrency/lease-fencing-token/LeaseFencingToken"
      lean-module: "DeterministicEngineering.Engineering.GovernancePolicyAndLatchAntirollback"
      invariants: '("safety")
      summary: "Monotonic lease fencing tokens and stale-epoch rejection.")
    (make-formal-entry
      model-id: "engineering.concurrency.quiescence-resource-drain"
      domain-module: "resource-lifetime"
      quint-module: "concurrency_quiescence_drain"
      quint-import-path: "./de-library/engineering/concurrency/quiescence-resource-drain/QuiescenceResourceDrain"
      lean-module: "DeterministicEngineering.Core.Conservation"
      invariants: '("safety")
      summary: "Quiescent resource drain and bounded reclamation.")
    (make-formal-entry
      model-id: "engineering.concurrency.structured-cancellation"
      domain-module: "backpressure-tokio-rayon"
      quint-module: "concurrency_structured_cancel"
      quint-import-path: "./de-library/engineering/concurrency/structured-cancellation/StructuredCancellation"
      lean-module: "DeterministicEngineering.Core.Containment"
      invariants: '("safety")
      summary: "Structured cancellation without orphan tasks or leaked permits.")
    (make-formal-entry
      model-id: "engineering.concurrency.task-and-pool-cancellation-envelope"
      domain-module: "bounded-capacity"
      quint-module: "concurrency_task_and_pool_cancellation_envelope"
      quint-import-path: "./de-library/engineering/concurrency/task-and-pool-cancellation-envelope/TaskAndPoolCancellationEnvelope"
      lean-module: "DeterministicEngineering.Core.Budget"
      invariants: '("safety")
      summary: "Bounded task/permit pool cancellation without permanent queued-slot leak.")
    (make-formal-entry
      model-id: "engineering.concurrency.bounded-projection-eviction"
      domain-module: "bounded-capacity"
      quint-module: "concurrency_bounded_projection_eviction"
      quint-import-path: "./de-library/engineering/concurrency/bounded-projection-eviction/BoundedProjectionEviction"
      lean-module: "DeterministicEngineering.Core.Budget"
      invariants: '("safety")
      summary: "Bounded map/cache eviction preventing unbounded memory growth.")
    (make-formal-entry
      model-id: "engineering.concurrency.process-tree-reclamation"
      domain-module: "rust-resources"
      quint-module: "concurrency_process_tree_reclamation"
      quint-import-path: "./de-library/engineering/concurrency/process-tree-reclamation/ProcessTreeReclamation"
      lean-module: "DeterministicEngineering.Engineering.GitopsSubprocessConfinementAndArgInjection"
      invariants: '("safety")
      summary: "Process-group containment and OS subprocess tree reclamation.")
    (make-formal-entry
      model-id: "engineering.concurrency.buffer-ratchet-reclamation"
      domain-module: "backpressure-memory"
      quint-module: "concurrency_buffer_ratchet"
      quint-import-path: "./de-library/engineering/concurrency/buffer-ratchet-reclamation/BufferRatchetReclamation"
      lean-module: "DeterministicEngineering.Engineering.BoundaryConservation"
      invariants: '("safety")
      summary: "Buffer high-water-mark reclamation and anti-ratchet memory hygiene.")
    (make-formal-entry
      model-id: "engineering.defense.epistemic-state-lattice"
      domain-module: "defensive-boundaries"
      quint-module: "epistemic_state_lattice"
      quint-import-path: "./de-library/engineering/defense/epistemic-state-lattice/EpistemicStateLattice"
      lean-module: "DeterministicEngineering.Engineering.InformationFlowAndTms"
      invariants: '("safety")
      summary: "P1/P3 defense: preserve Conflict/PendingScope without silent fallback collapse.")
    (make-formal-entry
      model-id: "engineering.defense.unknown-effect-retry"
      domain-module: "defensive-boundaries"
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
      lean-module: "DeterministicEngineering.Engineering.HookPolicyAndProtocolContractConfinement"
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
    (make-formal-entry
      model-id: "threat.zero-trust.zero-trust-pep-pdp"
      domain-module: "gateway-profiles"
      quint-module: "zero_trust_pep_pdp"
      quint-import-path: "./de-library/threat/zero-trust/zero-trust-pep-pdp/ZeroTrustPepPdp"
      lean-module: "DeterministicEngineering.Engineering.HostAuthorizationBridge"
      invariants: '("safety")
      summary: "Zero-trust PEP/PDP fail-closed authorization boundary.")))

(def (non-empty-str? v)
  (and (string? v) (> (string-length v) 0)))

(def (tok->str v)
  (cond
   ((string? v) v)
   ((symbol? v) (symbol->string v))
   (else "")))

(def (dag-ref datum key (default #f))
  (cond
   ((hash-table? datum)
    (let ((skey (if (symbol? key) (symbol->string key) key)))
      (cond
       ((hash-key? datum skey) (hash-get datum skey))
       ((hash-key? datum key) (hash-get datum key))
       (else default))))
   ((and (list? datum) (pair? datum))
    (let* ((skey (if (symbol? key) (symbol->string key) key))
           (symkey (if (string? key) (string->symbol key) key))
           (hit (or (assoc key datum) (assoc skey datum) (assoc symkey datum))))
      (if hit (cdr hit) default)))
   (else default)))

(def (normalize-str-list v)
  (delete-duplicates/hash
   (filter non-empty-str?
           (map tok->str (if (list? v) v '())))))

(def (lookup-de-formal-library-entry key)
  (def target (tok->str key))
  (let loop ((xs DeFormalLibraryCatalog))
    (cond
     ((null? xs) #f)
     ((or (equal? (.get (car xs) model-id) target)
          (equal? (.get (car xs) quint-module) target)
          (equal? (.get (car xs) lean-module) target)
          (equal? (.get (car xs) domain-module) target))
      (car xs))
     (else (loop (cdr xs))))))

(def (project-formal-library-catalog-for-modules active-modules)
  (def mods (normalize-str-list active-modules))
  (def core-defense '("defensive-boundaries" "defensive-governance"))
  (def matched
    (filter
      (lambda (entry)
        (let ((dm (.get entry domain-module))
              (mid (.get entry model-id)))
          (or (member dm mods)
              (member mid mods)
              (member dm core-defense))))
      DeFormalLibraryCatalog))
  (if (pair? matched) matched (list (car DeFormalLibraryCatalog))))

(def (normalize-pair-rows raw key-a key-b)
  (filter-map
    (lambda (item)
      (cond
       ((and (list? item) (= (length item) 2))
        (let ((a (tok->str (car item)))
              (b (tok->str (cadr item))))
          (and (non-empty-str? a) (non-empty-str? b) (list a b))))
       ((or (hash-table? item) (and (list? item) (pair? item) (pair? (car item))))
        (let ((a (tok->str (dag-ref item key-a "")))
              (b (tok->str (dag-ref item key-b ""))))
          (and (non-empty-str? a) (non-empty-str? b) (list a b))))
       (else #f)))
    (if (list? raw) raw '())))

(def (normalize-triple-rows raw key-a key-b key-c)
  (filter-map
    (lambda (item)
      (cond
       ((and (list? item) (= (length item) 3))
        (let ((a (tok->str (car item)))
              (b (tok->str (cadr item)))
              (c (tok->str (caddr item))))
          (and (non-empty-str? a) (non-empty-str? b) (non-empty-str? c) (list a b c))))
       ((or (hash-table? item) (and (list? item) (pair? item) (pair? (car item))))
        (let ((a (tok->str (dag-ref item key-a "")))
              (b (tok->str (dag-ref item key-b "")))
              (c (tok->str (dag-ref item key-c ""))))
          (and (non-empty-str? a) (non-empty-str? b) (non-empty-str? c) (list a b c))))
       (else #f)))
    (if (list? raw) raw '())))

;; Evaluate a typed declarative AI-authored Verification DAG IR against DE's
;; ASCENT MR01-MR08 + AR01-AR05 programs and compile admitted nodes into
;; deterministic Fun-Flow parallel frontier waves. Zero `eval`, fail-closed.
(def (evaluate-dynamic-verification-dag dag-datum)
  (def subject-raw (tok->str (dag-ref dag-datum 'subject "")))
  (def subject (if (non-empty-str? subject-raw) subject-raw "unspecified-subject"))
  (def de-modules (normalize-str-list (dag-ref dag-datum 'deModules '())))
  (def raw-factors (normalize-str-list (dag-ref dag-datum 'factors '())))
  ;; Fail-closed AR01 floor: every AI-authored DAG carries `ai-authored-change`.
  (def factors (delete-duplicates/hash (cons "ai-authored-change" raw-factors)))
  (def raw-steps (let ((xs (dag-ref dag-datum 'steps (dag-ref dag-datum 'nodes '())))) (if (list? xs) xs '())))
  (def parsed-steps
    (filter-map
      (lambda (st)
        (let ((step-id (tok->str (dag-ref st 'step (dag-ref st 'id ""))))
              (obl (tok->str (dag-ref st 'obligation "")))
              (method (tok->str (dag-ref st 'method "")))
              (ck (tok->str (dag-ref st 'claimKind (dag-ref st 'claim-kind ""))))
              (lib-ref (tok->str (dag-ref st 'deLibraryRef (dag-ref st 'de-library-ref ""))))
              (produces (normalize-str-list (dag-ref st 'produces '())))
              (consumes (normalize-str-list (dag-ref st 'consumes '())))
              (req-prem (normalize-str-list (dag-ref st 'requiresPremises (dag-ref st 'requires-premises '()))))
              (sup-prem (normalize-str-list (dag-ref st 'supportsPremises (dag-ref st 'supports-premises '()))))
              (cm (normalize-str-list (dag-ref st 'countermodels '())))
              (stateful-raw (dag-ref st 'statefulQuint (dag-ref st 'stateful-quint? 'unset))))
          (and (non-empty-str? step-id)
               (non-empty-str? obl)
               (non-empty-str? method)
               (non-empty-str? ck)
               (.o bind-these: #f
                   step-id: step-id
                   obligation: obl
                   method: method
                   claim-kind: ck
                   de-library-ref: lib-ref
                   produces: produces
                   consumes: consumes
                   requires-premises: req-prem
                   supports-premises: sup-prem
                   ;; BUG-R34: de-quint steps are monotonically stateful; AI DAGs cannot opt out of MR05/AR02 countermodels.
                   stateful-quint?: (if (equal? method "de-quint")
                                      #t
                                      (if (eq? stateful-raw 'unset)
                                        #f
                                        (and stateful-raw #t)))
                   countermodels: cm))))
      raw-steps))
  (def obligations-from-dag
    (normalize-pair-rows (dag-ref dag-datum 'obligations '()) 'id 'claimKind))
  (def obligation-rows
    (delete-duplicates/hash
      (append
        (map (lambda (p) (list subject (car p) (cadr p))) obligations-from-dag)
        (map (lambda (st) (list subject (.get st obligation) (.get st claim-kind))) parsed-steps))))
  (def factor-rows (map (lambda (f) (list subject f)) factors))
  (def flow-step-rows
    (map (lambda (st)
           (list (.get st step-id) subject (.get st obligation) (.get st method) (.get st claim-kind)))
         parsed-steps))
  (def dag-edges (normalize-pair-rows (dag-ref dag-datum 'dagEdges (dag-ref dag-datum 'edges (dag-ref dag-datum 'dag-edges '()))) 'from 'to))
  (def step-produces-rows
    (append-map (lambda (st) (map (lambda (a) (list (.get st step-id) a)) (.get st produces))) parsed-steps))
  (def step-consumes-rows
    (append-map (lambda (st) (map (lambda (a) (list (.get st step-id) a)) (.get st consumes))) parsed-steps))
  (def step-req-prem-rows
    (append-map (lambda (st) (map (lambda (p) (list (.get st step-id) p)) (.get st requires-premises))) parsed-steps))
  (def step-sup-prem-rows
    (append-map (lambda (st) (map (lambda (p) (list (.get st step-id) p)) (.get st supports-premises))) parsed-steps))
  (def bridge-rows
    (normalize-triple-rows
      (dag-ref dag-datum 'correspondenceBridges (dag-ref dag-datum 'correspondence-bridges '()))
      'obligation 'methodA 'methodB))
  (def stateful-quint-rows
    (filter-map (lambda (st) (and (.get st stateful-quint?) (list (.get st step-id)))) parsed-steps))
  (def step-countermodel-rows
    (append-map (lambda (st) (map (lambda (g) (list (.get st step-id) g)) (.get st countermodels))) parsed-steps))
  (def os-containment-rows
    (map (lambda (p) (list subject (car p) (cadr p)))
         (normalize-pair-rows
           (dag-ref dag-datum 'osContainment (dag-ref dag-datum 'os-containment '()))
           'platform 'strategy)))
  (def ai-control-rows
    (map (lambda (c) (list subject c))
         (normalize-str-list (dag-ref dag-datum 'aiControls (dag-ref dag-datum 'ai-controls '())))))
  (def role-binding-rows
    (map (lambda (p) (list subject (car p) (cadr p)))
         (normalize-pair-rows
           (dag-ref dag-datum 'roleBindings (dag-ref dag-datum 'role-bindings '()))
           'role 'authority)))
  ;; Run Phase 1 ASCENT (MR01-MR08)
  (def mr-res
    (run-dag-ascent-program
      MultiMethodGovernanceProgram
      MultiMethodGovernanceDeclaration
      "multi-method governance"
      (list
        (cons 'subject_obligation obligation-rows)
        (cons 'subject_factor factor-rows)
        (cons 'method_allows_claim +default-method-allows-claim-rows+)
        (cons 'flow_step flow-step-rows)
        (cons 'flow_dag_edge dag-edges)
        (cons 'step_produces step-produces-rows)
        (cons 'step_consumes step-consumes-rows)
        (cons 'step_requires_premise step-req-prem-rows)
        (cons 'step_supports_premise step-sup-prem-rows)
        (cons 'correspondence_bridge bridge-rows)
        (cons 'stateful_quint_step stateful-quint-rows)
        (cons 'step_countermodel step-countermodel-rows)
        (cons 'declared_os_containment os-containment-rows))))
  (def mr-rows-of (.get mr-res rows-of))
  (def mr-findings (mr-rows-of 'mr_finding))
  (def mr-open-premises (mr-rows-of 'mr03_open_premise))
  ;; Run Phase 4 ASCENT (AR01-AR05)
  (def ar-res
    (run-dag-ascent-program
      AiSecurityGovernanceProgram
      AiSecurityGovernanceDeclaration
      "ai security governance"
      (list
        (cons 'subject_factor factor-rows)
        (cons 'method_allows_claim +default-method-allows-claim-rows+)
        (cons 'authorized_role_binding +default-authorized-role-binding-rows+)
        (cons 'flow_step flow-step-rows)
        (cons 'step_countermodel step-countermodel-rows)
        (cons 'declared_ai_control ai-control-rows)
        (cons 'declared_role_binding role-binding-rows)
        (cons 'ai_patch_touches_dep '())
        (cons 'step_security_dep '())
        (cons 'ai_claimed_proof_reuse '()))))
  (def ar-rows-of (.get ar-res rows-of))
  (def ar-findings (ar-rows-of 'ar_finding))
  (def step-ids (map (lambda (st) (.get st step-id)) parsed-steps))
  (def unique-step-ids (delete-duplicates/hash step-ids))
  (def has-duplicate-steps? (not (= (length step-ids) (length unique-step-ids))))
  (def dangling-edges
    (filter (lambda (e)
              (or (not (member (car e) unique-step-ids))
                  (not (member (cadr e) unique-step-ids))))
            dag-edges))
  (def computed-waves
    (if (and (pair? parsed-steps) (not has-duplicate-steps?) (null? dangling-edges))
      (partition-dag-frontier-waves parsed-steps dag-edges)
      #f))
  (def wave-cycle?
    (and (pair? parsed-steps) (not has-duplicate-steps?) (null? dangling-edges) (not computed-waves)))
  (def schema-errors
    (append
      (if (non-empty-str? subject-raw) '() '("verificationDag missing non-empty `subject`"))
      (if (pair? parsed-steps) '() '("verificationDag requires at least one well-formed `nodes`/`steps` entry"))
      (if (= (length parsed-steps) (length raw-steps))
        '()
        '("one or more verificationDag `nodes`/`steps` entries missed required fields (`step`/`id`, `obligation`, `method`, `claimKind`)"))
      (if has-duplicate-steps?
        '("verificationDag contains duplicate step/node identifiers")
        '())
      (if (pair? dangling-edges)
        '("verificationDag contains dagEdges referencing unknown step identifiers")
        '())
      (if wave-cycle?
        '("verificationDag contains a dependency cycle across explicit and implicit exclusivity edges")
        '())))
  (def mr-admitted? (and (null? schema-errors) (null? mr-findings) (pair? (mr-rows-of 'runnable_admitted))))
  (def ar-admitted? (and (null? schema-errors) (null? ar-findings) (pair? (ar-rows-of 'ai_governance_admitted))))
  (def admitted? (and mr-admitted? ar-admitted?))
  ;; Compile Fun-Flow parallel frontier waves ONLY when ASCENT admits the DAG and waves are acyclic.
  (def funflow-waves
    (if (and admitted? (list? computed-waves))
      computed-waves
      '()))
  ;; Resolve all DE Formal Library references triggered by the DAG.
  (def step-lib-refs
    (delete-duplicates/hash
      (filter non-empty-str? (map (lambda (st) (.get st de-library-ref)) parsed-steps))))
  (def resolved-library-entries
    (delete-duplicates/hash
      (append
        (filter-map lookup-de-formal-library-entry step-lib-refs)
        (project-formal-library-catalog-for-modules de-modules))))
  (.o bind-these: #f
      schema: "deterministic-engineering.dynamic-verification-dag.v1"
      subject: subject
      admitted?: admitted?
      mr-admitted?: mr-admitted?
      ar-admitted?: ar-admitted?
      action-authorized?: #f
      schema-errors: schema-errors
      mr-findings: mr-findings
      mr-open-premises: mr-open-premises
      ar-findings: ar-findings
      funflow-waves: funflow-waves
      de-modules: de-modules
      step-library-refs: step-lib-refs
      resolved-library-entries: resolved-library-entries
      step-count: (length parsed-steps)))
