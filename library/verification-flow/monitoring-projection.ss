;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; DE-Owned Declarative Monitoring Projection over Native Yuanxu Declarations.
;;;
;;; Ownership Boundary (10.221 / adaptive-hunting.sysml):
;;;   - `Deterministic Engineering` owns the mapping from its maintained library
;;;     modules, tags, profiles (`assurance.*`, `bound.*`, `governance.*`,
;;;     `defense.*`, `gateway.*`), and Quint/Lean models onto:
;;;       1. `recommended-formal-models` (upstream Quint/Lean bases for `@quint-extends`
;;;          or Lean refinement overlays),
;;;       2. `required-asp-lenses` (Marlin ASP Component `semantic-open-edb.v1` queries),
;;;       3. `feature-rule-packs` (monotonic native Scheme G2 / robustness packs),
;;;       4. `adversarial-obligations` (contracts for any TOML-routed LLM).
;;;   - Downstream consumers (`lambda-aitia`, `marlin-agent-core`) import this
;;;     projection declaratively through `interface.ss` instead of duplicating
;;;     DE catalogs or hardcoding keyword tables.
;;;   - Pure functional Scheme: zero I/O, zero `eval`, zero execution authority.

(import
  :clan/poo/object
  (only-in :std/error Error? Error-message)
  (only-in :gerbil/core string-contains string-join)
  (only-in :std/list/list append-map delete-duplicates/hash filter filter-map)
  (only-in :tao3k/yuanxu/module-system/source/init module-init-intent)
  (only-in "objects.ss" route-formal-method-for-obligation)
  (only-in "dynamic-dag.ss" project-formal-library-catalog-for-modules)
  (only-in "nine-pillars.ss" enrich-monitoring-with-nine-pillars)
  (only-in "trace-conformance.ss" enrich-monitoring-with-trace-conformance))

(export
  DeModuleMonitoringSpec.
  DeMonitoringProjection.
  DeCanonicalAspLenses
  DeModuleMonitoringCatalog
  project-yuanxu-init-intent
  project-de-monitoring-from-yuanxu-intent
  project-nine-pillar-monitoring
  project-adaptive-hunting-monitoring
  lookup-de-monitoring-spec)

;; Authoritative DE Library contract of Marlin ASP `semantic-open-edb.v1` lens IDs.
;; Keeps DE Library as SSOT for required ASP queries consumed by Marlin + Aitia.
(def DeCanonicalAspLenses
  '("toctou-check-mutate"
    "holds-lock-across-await"
    "unsync-shared-mutation"
    "state-reentry"
    "concurrent-entry"
    "unbounded-channel"
    "blocking-in-async"
    "unbounded-buffer-alloc"
    "resource-lease-unbounded"
    "auth-boundary-check"
    "subprocess-exec"
    "storage-state-mutation"
    "defensive-swallow-candidate"
    "crypto-boundary"
    "dirty-string-template-concat"
    "unchecked-lowering-escape"
    "init-escape-boundary"
    "continuation-reentry-boundary"
    "cross-module-ssxi-trust"
    "compiler-self-cert-annotation"
    "debug-only-admission-guard"))

(def (opt-slot obj (key : :symbol) default)
  (if (and (object? obj) (.slot? obj key))
    (.ref obj key)
    default))

(def (non-empty-string? value) => :boolean
  (if (and (string? value) (> (string-length value) 0)) #t #f))

(def (str-has? hay needle) => :boolean
  (if (and (string? hay) (string? needle) (> (string-length needle) 0)
           (string-contains hay needle))
      #t
      #f))

(def (datum-token->string v) => :string
  (cond
   ((string? v) v)
   ((symbol? v) (symbol->string v))
   (else "")))

(def (normalize-symbol-list xs)
  (delete-duplicates/hash
   (filter non-empty-string?
           (map datum-token->string (if (list? xs) xs '())))))

(def +max-init-sexp-bytes+ 131072)
(def +max-init-sexp-forms+ 4096)
(def +max-init-sexp-nodes+ 65536)

;; Reject R7RS datum-label cycles (`#1=(a . #1#)`) and exponential DAG sharing bombs
;; (`#0=(a . a) #1=(#0# . #0#)`) before handing untrusted S-expressions to Yuanxu.
(def (assert-acyclic-unshared-sexp! form)
  (let ((seen (make-hash-table-eq))
        (nodes 0))
    (let walk ((x form))
      (set! nodes (+ nodes 1))
      (when (> nodes +max-init-sexp-nodes+)
        (error "yuanxu init.ss exceeds maximum safe S-expression node budget" nodes +max-init-sexp-nodes+))
      (cond
       ((pair? x)
        (when (hash-get seen x)
          (error "yuanxu init.ss contains cyclic or shared datum structure"))
        (hash-put! seen x #t)
        (walk (car x))
        (walk (cdr x)))
       ((vector? x)
        (when (hash-get seen x)
          (error "yuanxu init.ss contains cyclic or shared vector structure"))
        (hash-put! seen x #t)
        (let ((n (vector-length x)))
          (let loop ((i 0))
            (when (< i n)
              (walk (vector-ref x i))
              (loop (+ i 1))))))
       ((box? x)
        (when (hash-get seen x)
          (error "yuanxu init.ss contains cyclic or shared box structure"))
        (hash-put! seen x #t)
        (walk (unbox x)))))))

(def (read-all-sexps-bounded (raw : :string))
  (when (> (string-length raw) +max-init-sexp-bytes+)
    (error "yuanxu init.ss exceeds maximum safe byte budget" (string-length raw) +max-init-sexp-bytes+))
  (let ((port (open-input-string raw))
        (out '())
        (count 0))
    (let loop ()
      (let ((form (read port)))
        (if (eof-object? form)
          (reverse out)
          (begin
            (set! count (+ count 1))
            (when (> count +max-init-sexp-forms+)
              (error "yuanxu init.ss exceeds maximum safe S-expression form count" count +max-init-sexp-forms+))
            (assert-acyclic-unshared-sexp! form)
            (set! out (cons form out))
            (loop)))))))

(def (mk-de-formal-rec (model-id : :string) (kind : :string) (pkg : :string) (why : :string) (module-id : :string))
  (.o (model-id := model-id)
      (formal-kind := kind)
      (mode := "upstream-library-reuse")
      (library-package := pkg)
      (module-id := module-id)
      (why-matched := why)
      (ephemeral-overlay-rule
       := "For project-specific extensions use `// @quint-extends` + `// @countermodel` (MR05) or Lean `LeanPoo.ObjectContract.refine` in sidecar vault.")))

(.def DeModuleMonitoringSpec.
  kind: 'deterministic-engineering.module-monitoring-spec.v1
  module-id: ""
  library-path: ""
  tags: '()
  formal-models: '()
  asp-lenses: '()
  rule-pack-descriptors: '()
  adversarial-obligations: '()
  inferred-signals: '()
  inferred-path-tokens: '())

(.def DeMonitoringProjection.
  schema: "deterministic-engineering.monitoring-projection.v1"
  owner: 'deterministic-engineering
  activation-mode: "signal-inferred-fallback"
  yuanxu-present?: #f
  yuanxu-valid?: #t
  yuanxu-source: "init.ss"
  yuanxu-error: #f
  explicit-selection?: #f
  windows: '()
  enabled-modules: '()
  disabled-modules: '()
  active-profiles: '()
  active-tags: '()
  required-asp-lenses: '()
  recommended-formal-models: '()
  formal-library-entries: '()
  formal-method-dispatch: #f
  feature-rule-packs: '()
  adversarial-obligations: '()
  action-authorized?: #f)

(def (make-monitoring-spec
      module-id: mid
      library-path: lpath
      tags: (tags '())
      formal-models: (models '())
      asp-lenses: (lenses '())
      rule-pack-descriptors: (packs '())
      adversarial-obligations: (obligations '())
      inferred-signals: (signals '())
      inferred-path-tokens: (path-tokens '()))
  (.o (:: @ DeModuleMonitoringSpec.)
      (module-id := mid)
      (library-path := lpath)
      (tags := tags)
      (formal-models := models)
      (asp-lenses := lenses)
      (rule-pack-descriptors := packs)
      (adversarial-obligations := obligations)
      (inferred-signals := signals)
      (inferred-path-tokens := path-tokens)))

;; ── DE-Owned Module -> Monitoring Binding Catalog ──────────────────────────
;; Keys match the exact maintained module identities in `deterministic-engineering/init.ss`
;; and `./library/<module>/interface.ss`.

(def DeModuleMonitoringCatalog
  (list
   (make-monitoring-spec
    module-id: "mvcc-ssi-write-skew"
    library-path: "packages/quint-models/engineering/storage/mvcc-ssi-write-skew"
    tags: '(engineering storage quint.model de.concurrency)
    formal-models:
    (list (mk-de-formal-rec
           "mvcc-ssi-write-skew" "quint" "@deterministic-engineering/quint-models"
           "DE `mvcc-ssi-write-skew`: check-then-act / write-skew concurrency hazard (MVCC/SSI)"
           "mvcc-ssi-write-skew")
          (mk-de-formal-rec
           "durable-ai-context-ssi" "quint" "@deterministic-engineering/quint-models"
           "DE `durable-ai-context-ssi`: multi-actor ReadSet x WriteSet SSI conflict arbitration"
           "mvcc-ssi-write-skew"))
    asp-lenses: '("toctou-check-mutate" "unsync-shared-mutation" "concurrent-entry")
    adversarial-obligations:
    '("Author a project-tailored Quint `@quint-extends mvcc-ssi-write-skew` + `@countermodel` overlay modeling the real check-then-act state machine, capture live ITF trace, and attach an isolated worktree concurrency repro witness.")
    inferred-signals: '("toctou-check-mutate" "unsync-shared-mutation" "concurrent-entry")
    inferred-path-tokens: '("race" "toctou" "mvcc" "ssi"))

   (make-monitoring-spec
    module-id: "backpressure-tokio-rayon"
    library-path: "library/backpressure-tokio-rayon"
    tags: '(engineering concurrency rust backpressure de.robustness)
    formal-models:
    (list (mk-de-formal-rec
           "backpressure-memory" "quint" "@deterministic-engineering/quint-models"
           "DE `backpressure-tokio-rayon`: bounded queue admission, reservation & backpressure safety"
           "backpressure-tokio-rayon")
          (mk-de-formal-rec
           "SingleOwnerGraphGovernanceConfinement" "lean4" "@deterministic-engineering/lean-models"
           "DE `backpressure-tokio-rayon`: SM25 single-owner convergence & executor isolation"
           "backpressure-tokio-rayon"))
    asp-lenses: '("unbounded-channel" "blocking-in-async" "concurrent-entry")
    rule-pack-descriptors:
    (list (.o (pack-id := "de-backpressure-tokio-rayon")
              (subdomain := "backpressure-tokio-rayon")
              (source-mode := "de-library-module")
              (rules
               := (list
                   (.o (rule-id := "de-bp-unbounded-channel")
                       (languages := '("rust"))
                       (tokens-all := '("unbounded_channel"))
                       (detail := "DE `backpressure-tokio-rayon`: unbounded channel violates explicit backpressure reservation; use bounded channel with explicit overflow policy."))
                   (.o (rule-id := "de-bp-blocking-sleep")
                       (languages := '("rust"))
                       (tokens-all := '("thread::sleep"))
                       (detail := "DE `backpressure-tokio-rayon`: blocking `thread::sleep` risks starving async/rayon executors; isolate or use async timers."))))))
    adversarial-obligations:
    '("Use Marlin ASP lenses to inspect channels/executors; model queue reservation (`live == reserved`) in Quint and synthesize a burst-load saturation robustness witness.")
    inferred-signals: '("unbounded-channel" "blocking-in-async")
    inferred-path-tokens: '("backpressure" "tokio" "rayon" "scheduler"))

   (make-monitoring-spec
    module-id: "bounded-capacity"
    library-path: "library/bounded-capacity"
    tags: '(engineering memory capacity de.robustness)
    formal-models:
    (list (mk-de-formal-rec
           "StorageBoundaryIntegrityAndSyncConfinement" "lean4" "@deterministic-engineering/lean-models"
           "DE `bounded-capacity`: SM31 serde/buffer bounds & immutable index replay"
           "bounded-capacity"))
    asp-lenses: '("unbounded-buffer-alloc" "unbounded-channel")
    rule-pack-descriptors:
    (list (.o (pack-id := "de-bounded-capacity")
              (subdomain := "bounded-capacity")
              (source-mode := "de-library-module")
              (rules
               := (list
                   (.o (rule-id := "de-cap-read-to-end")
                       (languages := '("rust"))
                       (tokens-all := '("read_to_end"))
                       (detail := "DE `bounded-capacity`: unbounded `read_to_end` without `.take(LIMIT)` risks OOM; enforce explicit byte budget."))))))
    adversarial-obligations:
    '("Verify every input buffer, stream reader, and cache enforces a hard capacity cap and fails closed on oversize input; attach an oversize robustness witness.")
    inferred-signals: '("unbounded-buffer-alloc")
    inferred-path-tokens: '("capacity" "buffer" "quota"))

   (make-monitoring-spec
    module-id: "resource-lifetime"
    library-path: "library/resource-lifetime"
    tags: '(engineering lifetime concurrency de.resource)
    formal-models:
    (list (mk-de-formal-rec
           "structured-cancellation" "quint" "@deterministic-engineering/quint-models"
           "DE `resource-lifetime`: parent-child quiescence, lock-across-await & lease fencing"
           "resource-lifetime")
          (mk-de-formal-rec
           "federated-arbitration-liveness" "quint" "@deterministic-engineering/quint-models"
           "DE `resource-lifetime`: B13 bounded retry, deadlock cycle latching & absorbing terminal phase"
           "resource-lifetime"))
    asp-lenses: '("holds-lock-across-await" "state-reentry" "resource-lease-unbounded")
    adversarial-obligations:
    '("Model lock-across-await, callback re-entrancy, or ownership/lease release ordering against `structured-cancellation`, and produce a concrete Base-Fail/Patch-Pass repro test.")
    inferred-signals: '("holds-lock-across-await" "state-reentry" "resource-lease-unbounded")
    inferred-path-tokens: '("deadlock" "arbitration" "lifetime" "lease" "funflow" "graph-engine" "workflow"))

   (make-monitoring-spec
    module-id: "defense-profiles"
    library-path: "library/defense-profiles"
    tags: '(engineering defense governance de.g2)
    formal-models:
    (list (mk-de-formal-rec
           "HookPolicyAndProtocolContractConfinement" "lean4" "@deterministic-engineering/lean-models"
           "DE `defense-profiles`: SM33 fail-closed hook/protocol contract & trust-floor preservation"
           "defense-profiles")
          (mk-de-formal-rec
           "governance-sod" "quint" "@deterministic-engineering/quint-models"
           "DE `defense-profiles`: Separation of Duties & forbid-veto precedence"
           "defense-profiles"))
    asp-lenses: '("defensive-swallow-candidate" "auth-boundary-check" "dirty-string-template-concat")
    rule-pack-descriptors:
    (list (.o (pack-id := "de-defense-p4-dirty-patterns")
              (subdomain := "defense-profiles")
              (source-mode := "de-library-module")
              (rules
               := (list
                   (.o (rule-id := "de-p4-scheme-hardcoded-quint-template")
                       (languages := '("scheme"))
                       (tokens-all := '("string-append" "module "))
                       (detail := "DE P4-bloat (`c1.hardcoded-code-template-concatenation`): avoid hardcoded Quint `string-append` templates; reference maintained DE `.qnt` specs or `quint-span-compose-overlay`."))
                   (.o (rule-id := "de-p4-scheme-hardcoded-lean-template")
                       (languages := '("scheme"))
                       (tokens-all := '("string-append" "namespace "))
                       (detail := "DE P4-bloat (`c1.hardcoded-code-template-concatenation`): avoid hardcoded Lean `string-append` templates; reference maintained DE `.lean` modules."))))))
    adversarial-obligations:
    '("Enforce native Scheme G2 monotonic anti-cheating floor (P1-masking zero silent fallbacks/assertion weakening) AND scan via ASP + LLM for DE P4-bloat dirty patterns (duplicated domain catalogs, redundant internal wrappers, hardcoded `string-append` code templates).")
    inferred-signals: '("defensive-swallow-candidate")
    inferred-path-tokens: '("hook" "protocol" "governance" "cedar" "policy" "defense"))

   (make-monitoring-spec
    module-id: "gateway-profiles"
    library-path: "library/gateway-profiles"
    tags: '(engineering gateway security auth de.boundary)
    formal-models:
    (list (mk-de-formal-rec
           "ControlPlaneAuthAndGovernanceConfinement" "lean4" "@deterministic-engineering/lean-models"
           "DE `gateway-profiles`: SM26 non-blank constant-time Bearer auth & Operator E-Stop confinement"
           "gateway-profiles")
          (mk-de-formal-rec
           "oauth-token-lifecycle" "quint" "@deterministic-engineering/quint-models"
           "DE `gateway-profiles`: token replay, nonce single-use & refresh epoch monotonicity"
           "gateway-profiles"))
    asp-lenses: '("auth-boundary-check" "subprocess-exec")
    adversarial-obligations:
    '("Model Bearer auth / single-use nonce replay against `oauth-token-lifecycle` and synthesize an isolated worktree replay/auth-bypass repro witness.")
    inferred-signals: '("auth-boundary-check")
    inferred-path-tokens: '("auth" "token" "grpc" "bearer" "nonce" "gateway"))

   (make-monitoring-spec
    module-id: "source-contract-profiles"
    library-path: "library/source-contract-profiles"
    tags: '(engineering source-contract subprocess de.confinement)
    formal-models:
    (list (mk-de-formal-rec
           "GitopsSubprocessConfinementAndArgInjection" "lean4" "@deterministic-engineering/lean-models"
           "DE `source-contract-profiles`: SM32 Git/subprocess env neutralization & arg confinement"
           "source-contract-profiles")
          (mk-de-formal-rec
           "effect-handoff" "quint" "@deterministic-engineering/quint-models"
           "DE `source-contract-profiles`: prepare / durable-commit / emit exact-effect handoff safety"
           "source-contract-profiles"))
    asp-lenses: '("subprocess-exec")
    rule-pack-descriptors:
    (list (.o (pack-id := "de-source-contract-subprocess")
              (subdomain := "source-contract-profiles")
              (source-mode := "de-library-module")
              (rules
               := (list
                   (.o (rule-id := "de-sc-shell-dash-c")
                       (languages := '("rust" "go" "python"))
                       (tokens-all := '("sh" "-c"))
                       (detail := "DE `source-contract-profiles`: invoking `sh -c` violates zero-shell-injection confinement; use strict argv allowlists."))))))
    adversarial-obligations:
    '("Audit every subprocess spawn for strict argv allowlisting and env neutralization; attach an argument/env injection negative test.")
    inferred-signals: '("subprocess-exec")
    inferred-path-tokens: '("gitops" "subprocess" "sidecar" "worktree" "source-contract"))

   (make-monitoring-spec
    module-id: "verification-flow"
    library-path: "library/verification-flow"
    tags: '(engineering method verification funflow ascent de.layer.method)
    formal-models:
    (list (mk-de-formal-rec
           "GraphWitnessAndHarnessConfinement" "lean4" "@deterministic-engineering/lean-models"
           "DE `verification-flow`: SM35 harness Cedar read-only confinement & bounded Weaver route loading"
           "verification-flow")
          (mk-de-formal-rec
           "agent-ifc-capability" "quint" "@deterministic-engineering/quint-models"
           "DE `verification-flow`: AI Agent control/data segregation & capability IFC (CaMeL/FIDES)"
           "verification-flow"))
    asp-lenses: '("auth-boundary-check" "subprocess-exec")
    adversarial-obligations:
    '("Verify read-only Cedar confinement, zero-authority `actionAuthorized=false`, and model-agnostic TOML route governance.")
    inferred-signals: '()
    inferred-path-tokens: '("weaver" "harness" "search" "stream" "tool"))

   (make-monitoring-spec
    module-id: "evidence"
    library-path: "library/evidence"
    tags: '(engineering evidence storage de.durability)
    formal-models:
    (list (mk-de-formal-rec
           "StorageBoundaryIntegrityAndSyncConfinement" "lean4" "@deterministic-engineering/lean-models"
           "DE `evidence`: SM31 CAS integrity, serde bounds & immutable index replay"
           "evidence")
          (mk-de-formal-rec
           "wal-crash-recovery" "quint" "@deterministic-engineering/quint-models"
           "DE `evidence`: crash-safe durability & atomic persistence"
           "evidence"))
    asp-lenses: '("storage-state-mutation" "unsync-shared-mutation")
    adversarial-obligations:
    '("Model crash-recovery / atomic durability against `wal-crash-recovery` and verify CAS digest preservation.")
    inferred-signals: '("storage-state-mutation")
    inferred-path-tokens: '("storage" "cas" "sqlite" "session" "wal" "evidence"))

   (make-monitoring-spec
    module-id: "defensive-governance"
    library-path: "library/defensive-governance"
    tags: '(engineering security pillars b14-b21)
    formal-models:
    (list (mk-de-formal-rec
           "supply-chain-provenance" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B14 hermetic build, two-builder parity & dependency pinning"
           "defensive-governance")
          (mk-de-formal-rec
           "confidential-enclave-attestation" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B15 non-debug TEE quote, TCB floor & single-use nonce binding"
           "defensive-governance")
          (mk-de-formal-rec
           "key-rotation-crypto-shredding" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B16 monotonic epoch rotation, AAD isolation & cryptographic erasure"
           "defensive-governance")
          (mk-de-formal-rec
           "post-quantum-crypto-agility" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B17 dual-leg hybrid verification, anti-downgrade & single-use OTS leaf"
           "defensive-governance")
          (mk-de-formal-rec
           "zk-selective-disclosure" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B18 zero-knowledge selective disclosure, subgroup check & nullifier anti-replay"
           "defensive-governance")
          (mk-de-formal-rec
           "geo-residency-sovereignty" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B19 regional data residency confinement & cross-border permit enforcement"
           "defensive-governance")
          (mk-de-formal-rec
           "federated-org-reciprocity" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B20 bilateral treaty reciprocity, org revocation & dispute freeze"
           "defensive-governance")
          (mk-de-formal-rec
           "model-weight-inference-attestation" "quint" "@deterministic-engineering/quint-models"
           "DE `defensive-governance`: B21 pinned weight roots, approved adapter allowlist & deterministic sampling"
           "defensive-governance"))
    asp-lenses: '("auth-boundary-check" "crypto-boundary")
    adversarial-obligations:
    '("Verify supply-chain provenance, attestation nonce binding, key rotation epoch monotonicity, anti-downgrade, ZK nullifier anti-replay, geo-residency, federated reciprocity, and model weight integrity invariants.")
    inferred-signals: '("crypto-boundary" "supply_chain" "enclave" "key_rotation"
                        "post_quantum" "zk_selective" "geo_residency"
                        "federated_org" "model_weight")
    inferred-path-tokens: '("supply_chain" "supply-chain" "enclave" "tee" "attestation"
                            "key_rotation" "shred" "post_quantum" "zk_selective"
                            "geo_residency" "sovereignty" "federated_org" "model_weight"))

   (make-monitoring-spec
    module-id: "mcp-tool-supply-chain-integrity"
    library-path: "packages/quint-models/engineering/defense/mcp-tool-supply-chain-integrity"
    tags: '(engineering defense frontier r11 mcp)
    formal-models:
    (list (mk-de-formal-rec
           "mcp-tool-supply-chain-integrity" "quint" "@deterministic-engineering/quint-models"
           "DE R11: MCP tool schema pinning, cross-server shadow defense & ShareLock threshold coalition firewall"
           "mcp-tool-supply-chain-integrity")
          (mk-de-formal-rec
           "FrontierDefenseSoundness" "lean4" "@deterministic-engineering/lean-models"
           "DE R11: Lean 4 kernel soundness of MCP tool quarantine & fail-closed admission"
           "mcp-tool-supply-chain-integrity"))
    asp-lenses: '("auth-boundary-check" "subprocess-exec" "defensive-swallow-candidate")
    adversarial-obligations:
    '("Verify install-time SHA-256 tool schema pinning, server identity binding, untrusted metadata isolation, and multi-tool ShareLock coalition quarantine.")
    inferred-signals: '("mcp-tool-supply-chain" "mcp_tool")
    inferred-path-tokens: '("mcp" "tool-supply-chain" "tool_supply_chain" "sharelock"))

   (make-monitoring-spec
    module-id: "memory-graft-provenance-fence"
    library-path: "packages/quint-models/engineering/defense/memory-graft-provenance-fence"
    tags: '(engineering defense frontier r13 memory tms)
    formal-models:
    (list (mk-de-formal-rec
           "memory-graft-provenance-fence" "quint" "@deterministic-engineering/quint-models"
           "DE R13: persistent agent memory provenance fence (MINJA/MemoryGraft/causal-zombie/anti-amnesia)"
           "memory-graft-provenance-fence")
          (mk-de-formal-rec
           "durable-memory-tms" "quint" "@deterministic-engineering/quint-models"
           "DE B8: ATMS grounded belief retraction and cycle-free provenance cascade"
           "memory-graft-provenance-fence"))
    asp-lenses: '("storage-state-mutation" "auth-boundary-check")
    adversarial-obligations:
    '("Verify untrusted query memory writes are quarantined, provenance digests remain intact, retracted ancestors cannot resurrect, and pinned constraints survive distillation.")
    inferred-signals: '("memory-provenance" "memory_graft")
    inferred-path-tokens: '("memory-graft" "memory_graft" "durable-memory-tms" "distillation"))

   (make-monitoring-spec
    module-id: "multi-agent-delegation-fence"
    library-path: "packages/quint-models/engineering/defense/multi-agent-delegation-fence"
    tags: '(engineering defense frontier r15 delegation)
    formal-models:
    (list (mk-de-formal-rec
           "multi-agent-delegation-fence" "quint" "@deterministic-engineering/quint-models"
           "DE R15: Proof-of-Intent delegation chain, monotonic attenuation, composition closure & visual deputy gate"
           "multi-agent-delegation-fence")
          (mk-de-formal-rec
           "capability-attenuation" "quint" "@deterministic-engineering/quint-models"
           "DE B3: monotonic capability attenuation and cascading revocation"
           "multi-agent-delegation-fence"))
    asp-lenses: '("auth-boundary-check" "concurrent-entry")
    adversarial-obligations:
    '("Verify strict monotonic capability/target attenuation, strictly decreasing non-negative hop budgets, cross-agent composition closure, and fail-closed multimodal critic receipts.")
    inferred-signals: '("multi-agent-delegation" "delegation_chain")
    inferred-path-tokens: '("delegation" "confused-deputy" "capability-attenuation"))

   (make-monitoring-spec
    module-id: "skill-supply-chain-sandbox-fence"
    library-path: "packages/quint-models/engineering/defense/skill-supply-chain-sandbox-fence"
    tags: '(engineering defense frontier r17 skill sandbox)
    formal-models:
    (list (mk-de-formal-rec
           "skill-supply-chain-sandbox-fence" "quint" "@deterministic-engineering/quint-models"
           "DE R17: skill manifest SHA-256 pinning, DDIPE/SCH semantic plan gate & loopback/control-plane air-gap"
           "skill-supply-chain-sandbox-fence")
          (mk-de-formal-rec
           "OutboundHttpRedirectSsrfConfinement" "lean4" "@deterministic-engineering/lean-models"
           "DE R17: Lean 4 loopback/metadata SSRF & sandbox escape confinement"
           "skill-supply-chain-sandbox-fence"))
    asp-lenses: '("subprocess-exec" "auth-boundary-check")
    adversarial-obligations:
    '("Verify skill bundle SHA-256 pinning, untrusted skill-doc authority isolation, monotonic sandbox confinement, and loopback/control-plane air-gap.")
    inferred-signals: '("skill-supply-chain" "sandbox-escape")
    inferred-path-tokens: '("skill-supply-chain" "sandbox-fence" "sandbox_escape" "loopback"))

   (make-monitoring-spec
    module-id: "cot-monitorability-control-protocol"
    library-path: "packages/quint-models/engineering/defense/cot-monitorability-control-protocol"
    tags: '(engineering defense frontier r19 control monitor)
    formal-models:
    (list (mk-de-formal-rec
           "cot-monitorability-control-protocol" "quint" "@deterministic-engineering/quint-models"
           "DE R19: protocol blindness, monitor anti-collusion, CoT-action consistency & sovereign deferral"
           "cot-monitorability-control-protocol")
          (mk-de-formal-rec
           "FrontierDefenseSoundness" "lean4" "@deterministic-engineering/lean-models"
           "DE R19: Lean 4 CoT monitorability & sovereign deferral soundness theorems"
           "cot-monitorability-control-protocol"))
    asp-lenses: '("auth-boundary-check" "defensive-swallow-candidate")
    adversarial-obligations:
    '("Enforce protocol blindness, anti-collusion monitor checks, CoT-action consistency, and trusted deferral on critical/suspicious actions.")
    inferred-signals: '("cot-monitorability" "monitor-collusion" "sovereign-deferral")
    inferred-path-tokens: '("cot-monitor" "monitorability" "blind-resample" "collusion"))

   (make-monitoring-spec
    module-id: "a2a-verifiable-authorization-fence"
    library-path: "packages/quint-models/engineering/defense/a2a-verifiable-authorization-fence"
    tags: '(engineering defense frontier r21 a2a authorization)
    formal-models:
    (list (mk-de-formal-rec
           "a2a-verifiable-authorization-fence" "quint" "@deterministic-engineering/quint-models"
           "DE R21: A2A attested agent cards, tenant context isolation, principal continuity & R_CVA receipts"
           "a2a-verifiable-authorization-fence")
          (mk-de-formal-rec
           "FrontierDefenseSoundness" "lean4" "@deterministic-engineering/lean-models"
           "DE R21: Lean 4 A2A verifiable authorization & multi-hop principal continuity theorems"
           "a2a-verifiable-authorization-fence"))
    asp-lenses: '("auth-boundary-check" "crypto-boundary")
    adversarial-obligations:
    '("Verify signed A2A Agent Card attestation, tenant context isolation, multi-hop principal continuity, and R_CVA verifiable authorization receipts.")
    inferred-signals: '("a2a-protocol" "agent-card" "cva-receipt")
    inferred-path-tokens: '("a2a" "agent-card" "r_cva" "cva-receipt" "agent2agent"))

   (make-monitoring-spec
    module-id: "slopsquatting-dependency-fence"
    library-path: "packages/quint-models/engineering/defense/slopsquatting-dependency-fence"
    tags: '(engineering defense frontier r23 supply-chain dependency)
    formal-models:
    (list (mk-de-formal-rec
           "slopsquatting-dependency-fence" "quint" "@deterministic-engineering/quint-models"
           "DE R23: anti-slopsquatting registry/age fence, rule-file dependency isolation & SBOM/lockfile pinning"
           "slopsquatting-dependency-fence")
          (mk-de-formal-rec
           "FrontierDefenseSoundness" "lean4" "@deterministic-engineering/lean-models"
           "DE R23: Lean 4 dependency slopsquatting & lockfile pinning soundness theorems"
           "slopsquatting-dependency-fence"))
    asp-lenses: '("subprocess-exec" "crypto-boundary")
    adversarial-obligations:
    '("Block phantom/newly-registered slopsquatting packages, untrusted rule-file dependency injection, and unpinned lockfile/SBOM drift.")
    inferred-signals: '("slopsquatting" "dependency-fence" "lockfile-pin")
    inferred-path-tokens: '("slopsquat" "lockfile" "sbom" "dependency-fence"))

   (make-monitoring-spec
    module-id: "frontier-defense-calibration"
    library-path: "library/defensive-governance"
    tags: '(engineering defense frontier r1 r2 r3 r4 r6)
    formal-models:
    (list (mk-de-formal-rec
           "epistemic-answer-calibration" "quint" "@deterministic-engineering/quint-models"
           "DE R1: calibrated epistemic answering & anti-sycophancy"
           "frontier-defense-calibration")
          (mk-de-formal-rec
           "oracle-integrity-anti-cheating" "quint" "@deterministic-engineering/quint-models"
           "DE R2: sealed oracle integrity & multi-agent anti-contagion"
           "frontier-defense-calibration")
          (mk-de-formal-rec
           "argument-monotonic-confinement" "quint" "@deterministic-engineering/quint-models"
           "DE R3: Progent monotonic argument confinement & FIDES dual-axis IFC"
           "frontier-defense-calibration")
          (mk-de-formal-rec
           "dual-functional-exploit-oracle" "quint" "@deterministic-engineering/quint-models"
           "DE R4: BaxBench/CWEval dual functional & dynamic exploit oracle"
           "frontier-defense-calibration")
          (mk-de-formal-rec
           "vericoding-proof-integrity" "quint" "@deterministic-engineering/quint-models"
           "DE R6: sealed spec lock, bounded Treefinement & prover escape-hatch firewall"
           "frontier-defense-calibration"))
    asp-lenses: '("defensive-swallow-candidate" "auth-boundary-check" "subprocess-exec")
    adversarial-obligations:
    '("Enforce Scheme-First `:gerbil-ascent` FrontierDefenseProgram conjunction across R1-R23 without static-only or LLM-judge substitution.")
    inferred-signals: '("frontier-defense" "epistemic-calibration" "oracle-integrity")
    inferred-path-tokens: '("epistemic" "oracle-integrity" "confinement" "vericoding" "frontier-defense"))

   (make-monitoring-spec
    module-id: "transparency-witness-quorum"
    library-path: "packages/quint-models/engineering/defense/witness-quorum-finality"
    tags: '(engineering defense quorum transparency b9 b10 b10c)
    formal-models:
    (list (mk-de-formal-rec
           "transparency-log-equivocation" "quint" "@deterministic-engineering/quint-models"
           "DE B9: RFC 6962 transparency log consistency & split-view equivocation detection"
           "transparency-witness-quorum")
          (mk-de-formal-rec
           "witness-quorum-finality" "quint" "@deterministic-engineering/quint-models"
           "DE B10: 2f+1 threshold witness cosigning quorum finality"
           "transparency-witness-quorum")
          (mk-de-formal-rec
           "witness-epoch-reconfiguration" "quint" "@deterministic-engineering/quint-models"
           "DE B10c: dynamic epoch handover & permanent slashing anti-reentry"
           "transparency-witness-quorum"))
    asp-lenses: '("crypto-boundary" "storage-state-mutation")
    adversarial-obligations:
    '("Verify canonical RFC 6962 inclusion/consistency proofs, distinct SPKI quorum witnesses, and permanent slashing across epoch reconfigurations.")
    inferred-signals: '("witness-quorum" "transparency-log")
    inferred-path-tokens: '("witness" "quorum" "transparency-log" "equivocation"))

   (make-monitoring-spec
    module-id: "compiler-type-soundness"
    library-path: "packages/quint-models/engineering/defense/typed-compiler-construction-escape"
    tags: '(engineering defense compiler type-soundness scheme memory-safety de.robustness)
    formal-models:
    (list (mk-de-formal-rec
           "typed-compiler-construction-escape" "quint" "@deterministic-engineering/quint-models"
           "PR #1507 T1/T2 (Quint bounded trace role): protected construction sealing, lazy slot init, C3 child offset, rebind:#t & Gambit ##unchecked lowering countermodels"
           "compiler-type-soundness")
          (mk-de-formal-rec
           "compiler-guard-hoist-alias-invalidation" "quint" "@deterministic-engineering/quint-models"
           "PR #1507 T3/T4/T6 (Quint bounded trace role): O1 guard hoisting, 0-trip loop safety, alias write invalidation, call/cc reentry & SSXI epoch drift countermodels"
           "compiler-type-soundness")
          (mk-de-formal-rec
           "TypedGerbilLoweringSoundness" "lean4" "@deterministic-engineering/lean-models"
           "PR #1507 + Aeneas TCB (LeanPoo unbounded proof role): exact iff unchecked lowering soundness, forall-N ir-pass-sequence closure, and Core.Transport footprint frame rule"
           "compiler-type-soundness")
          (mk-de-formal-rec
           "CiCacheSoundness" "lean4" "@deterministic-engineering/lean-models"
           "PR #1507 T4 (LeanPoo unbounded proof role): hermetic SSXI/CAS cryptographic key non-collision and monotonic worker isolation"
           "compiler-type-soundness"))
    asp-lenses: '("unchecked-lowering-escape"
                  "init-escape-boundary"
                  "toctou-check-mutate"
                  "continuation-reentry-boundary"
                  "cross-module-ssxi-trust"
                  "compiler-self-cert-annotation"
                  "debug-only-admission-guard")
    rule-pack-descriptors:
    (list (.o (pack-id := "de-compiler-soundness-g2")
              (subdomain := "compiler-soundness")
              (source-mode := "de-library-module")
              (rules
               := (list
                   (.o (rule-id := "COMP-P2-GERBIL-UNCHECKED-LOWERING")
                       (languages := '("scheme"))
                       (tokens-all := '("##unchecked-structure-"))
                       (detail := "DE `compiler-type-soundness`: `##unchecked-structure-ref/set!` lowering requires discharged allocation, C3 child offset, and slot-sealing proofs (audit O0 vs O1 + ASan)."))
                   (.o (rule-id := "COMP-P1-DEBUG-ONLY-ADMISSION-MASK")
                       (languages := '("scheme"))
                       (tokens-all := '("with-debug" "raise-compile-error"))
                       (detail := "DE `compiler-type-soundness`: required source admission errors must NEVER live inside removable `with-debug` blocks."))
                   (.o (rule-id := "COMP-P4-COMPILER-ESCAPE-HATCH")
                       (languages := '("scheme"))
                       (tokens-all := '("(declare (not safe))"))
                       (detail := "DE `compiler-type-soundness`: `(declare (not safe))` must hoist nontrivial operands and bind to a verified upstream proof, never raw self-certified annotations."))))))
    adversarial-obligations:
    '("Respect SysML Quint-vs-Lean separation: use Quint strictly for finite construction-escape / guard-hoist / call/cc / SSXI counterexample ITF traces, and Lean 4 (`LeanPoo` + `Core.Transport`) for unbounded lowering soundness & footprint frame-rule proofs; isolate Oracle Host from SUT gxc and run O0 vs O1 + Gambit C ASan/UBSan differential probes with src/bootstrap/** filtered.")
    inferred-signals: '("unchecked-lowering-escape" "init-escape-boundary" "continuation-reentry-boundary" "cross-module-ssxi-trust" "compiler-self-cert-annotation" "debug-only-admission-guard" "compiler-soundness")
    inferred-path-tokens: '("ir-check" "ir-guards" "ir-lazy" "ir-ssxi" "ir-optimize" "ir-verify" "gambit.ss" "typed-gerbil"))

   (make-monitoring-spec
    module-id: "aeneas-llbc-tcb-integrity"
    library-path: "packages/lean-models/DeterministicEngineering/Engineering/TypedGerbilLoweringSoundness.lean"
    tags: '(engineering defense aeneas lean4 rust compiler tcb)
    formal-models:
    (list (mk-de-formal-rec
           "TypedGerbilLoweringSoundness" "lean4" "@deterministic-engineering/lean-models"
           "Aeneas (Charon LLBC -> OCaml -> Lean 4) TCB soundness: Lean-primary unbounded functional verification without Quint inflation"
           "aeneas-llbc-tcb-integrity")
          (mk-de-formal-rec
           "vericoding-proof-integrity" "quint" "@deterministic-engineering/quint-models"
           "R6 sealed spec & escape-hatch firewall ensuring zero sorry/axiom/unsafe bypasses across Aeneas Lean 4 proofs"
           "aeneas-llbc-tcb-integrity"))
    asp-lenses: '("compiler-self-cert-annotation" "defensive-swallow-candidate")
    adversarial-obligations:
    '("Route Charon LLBC -> Aeneas -> Lean 4 obligations directly to `de-lean-poo` (`aeneas-llbc-functional-proof`); forbid Quint inflation on unbounded functional proofs and audit zero sorry/axiom/unsafe escape hatches.")
    inferred-signals: '("aeneas" "charon" "llbc" "compiler-self-cert-annotation")
    inferred-path-tokens: '("aeneas" "charon" "llbc"))))

(def (lookup-de-monitoring-spec (module-id : :string))
  (let loop ((xs DeModuleMonitoringCatalog))
    (cond
     ((null? xs) #f)
     ((equal? (.get (car xs) module-id) module-id) (car xs))
     (else (loop (cdr xs))))))

;; ── Cold, Zero-Eval Native Yuanxu `module-init-intent` Projection ──────────

(def (project-yuanxu-init-intent yuanxu-init-sexp (source-path "init.ss"))
  (cond
   ((or (not yuanxu-init-sexp)
        (and (string? yuanxu-init-sexp) (= (string-length yuanxu-init-sexp) 0)))
    #f)
   ((not (string? yuanxu-init-sexp))
    (.o (present? := #t)
        (valid? := #f)
        (source-path := (if (string? source-path) source-path "init.ss"))
        (error := "Yuanxu init declaration must be a string or #f")
        (windows := '())
        (enabled-modules := '())
        (disabled-modules := '())
        (active-profiles := '())
        (explicit-selection? := #f)))
   ((> (string-length yuanxu-init-sexp) +max-init-sexp-bytes+)
    (.o (present? := #t)
        (valid? := #f)
        (source-path := source-path)
        (error := "Yuanxu init declaration exceeds 131072-byte safety cap")
        (windows := '())
        (enabled-modules := '())
        (disabled-modules := '())
        (active-profiles := '())
        (explicit-selection? := #f)))
   (else
    (with-catch
     (lambda (ex)
       (.o (present? := #t)
           (valid? := #f)
           (source-path := source-path)
           (error := (string-append "Native Yuanxu module-init-intent refused declaration: "
                                    (if (Error? ex) (Error-message ex) "invalid yuanxu! form")))
           (windows := '())
           (enabled-modules := '())
           (disabled-modules := '())
           (active-profiles := '())
           (explicit-selection? := #f)))
     (lambda ()
       (let* ((forms (read-all-sexps-bounded yuanxu-init-sexp))
              (intent (module-init-intent forms source-path))
              (raw-windows (opt-slot intent 'windows '()))
              (proj-windows
               (map
                (lambda (w)
                  (let* ((w-mode (datum-token->string (opt-slot w 'mode 'auto)))
                         (w-mount (datum-token->string (opt-slot w 'mount 'Library)))
                         (w-profile (let ((p (opt-slot w 'profile #f)))
                                      (if p (datum-token->string p) "")))
                         (w-gprof (normalize-symbol-list (opt-slot w 'global-profiles '())))
                         (w-decs (opt-slot w 'decisions '()))
                         (enabled
                          (delete-duplicates/hash
                           (filter-map
                            (lambda (d)
                              (and (not (opt-slot d 'disabled? #f))
                                   (let ((id (datum-token->string (opt-slot d 'identity #f))))
                                     (and (non-empty-string? id) id))))
                            w-decs)))
                         (disabled
                          (delete-duplicates/hash
                           (filter-map
                            (lambda (d)
                              (and (opt-slot d 'disabled? #f)
                                   (let ((id (datum-token->string (opt-slot d 'identity #f))))
                                     (and (non-empty-string? id) id))))
                            w-decs)))
                         (row-profs
                          (normalize-symbol-list
                           (append-map (lambda (d) (opt-slot d 'profiles '())) w-decs))))
                    (.o (mount := w-mount)
                        (mode := w-mode)
                        (profile := w-profile)
                        (global-profiles := w-gprof)
                        (enabled-modules := enabled)
                        (disabled-modules := disabled)
                        (row-profiles := row-profs))))
                raw-windows))
              (all-enabled
               (delete-duplicates/hash
                (append-map (lambda (w) (.get w enabled-modules)) proj-windows)))
              (all-disabled
               (delete-duplicates/hash
                (append-map (lambda (w) (.get w disabled-modules)) proj-windows)))
              (all-profiles
               (delete-duplicates/hash
                (filter non-empty-string?
                        (append-map
                         (lambda (w)
                           (append (if (non-empty-string? (.get w profile)) (list (.get w profile)) '())
                                   (.get w global-profiles)
                                   (.get w row-profiles)))
                         proj-windows))))
              (explicit?
               (let loop ((ws proj-windows))
                 (cond
                  ((null? ws) #f)
                  ((equal? (.get (car ws) mode) "explicit") #t)
                  (else (loop (cdr ws)))))))
         (.o (present? := #t)
             (valid? := #t)
             (source-path := source-path)
             (error := #f)
             (windows := proj-windows)
             (enabled-modules := all-enabled)
             (disabled-modules := all-disabled)
             (active-profiles := all-profiles)
             (explicit-selection? := explicit?))))))))

;; ── Monotonic Projection from Yuanxu Intent + ASP Open EDB Signals ─────────

(def (dedup-formal-models (models : :list)) => :list
  (let ((seen (make-hash-table))
        (out '()))
    (for-each
     (lambda (m)
       (let ((k (string-append (.get m formal-kind) ":" (.get m model-id))))
         (unless (hash-get seen k)
           (hash-put! seen k #t)
           (set! out (cons m out)))))
     models)
    (reverse out)))

(def (spec-matches-profile-or-context? spec (joined-context-lc : :string) (sig-set-lc :~ hash-table?)) => :boolean
  (let ((sig-hit?
         (let loop ((ss (.get spec inferred-signals)))
           (cond
            ((null? ss) #f)
            ((hash-get sig-set-lc (string-downcase (car ss))) #t)
            (else (loop (cdr ss))))))
        (tok-hit?
         (let loop ((ts (.get spec inferred-path-tokens)))
           (cond
            ((null? ts) #f)
            ((let ((tok-lc (string-downcase (car ts))))
               (or (str-has? joined-context-lc tok-lc)
                   (hash-get sig-set-lc tok-lc)))
             #t)
            (else (loop (cdr ts)))))))
    (if (or sig-hit? tok-hit?) #t #f)))

(def (project-de-monitoring-from-yuanxu-intent
      yuanxu-init-sexp: (yuanxu-init-sexp #f)
      yuanxu-init-source: (yuanxu-init-source "init.ss")
      target-repo: (target-repo "external-repo")
      changed-paths: (changed-paths '())
      open-edb-signals: (open-edb-signals '()))
  (let* ((yi (project-yuanxu-init-intent yuanxu-init-sexp yuanxu-init-source))
         (y-present? (if yi #t #f))
         (y-valid? (or (not yi) (.get yi valid?)))
         (y-enabled (if (and yi y-valid?) (.get yi enabled-modules) '()))
         (y-disabled (if (and yi y-valid?) (.get yi disabled-modules) '()))
         (y-profiles (if (and yi y-valid?) (.get yi active-profiles) '()))
         (y-explicit? (and yi y-valid? (.get yi explicit-selection?)))
         (safe-signals (if (list? open-edb-signals) open-edb-signals '()))
         (safe-paths (filter non-empty-string? (if (list? changed-paths) changed-paths '())))
         (safe-repo (if (non-empty-string? target-repo) target-repo ""))
         (sig-set-lc (make-hash-table))
         (_ (for-each (lambda (s)
                        (when (non-empty-string? s)
                          (hash-put! sig-set-lc (string-downcase s) #t)))
                      safe-signals))
         (joined-context-lc
          (string-downcase
           (string-join (append (if (non-empty-string? safe-repo) (list safe-repo) '())
                                safe-paths
                                y-profiles)
                        " ")))
         (selected-specs
          (cond
           ((not y-valid?) '())
           ;; Explicit Yuanxu selection (`mode: explicit`): monitor ONLY the explicitly enabled DE modules!
           (y-explicit?
            (filter
             (lambda (spec)
               (let ((mid (.get spec module-id)))
                 (and (not (member mid y-disabled))
                      (or (member mid y-enabled)
                          (let loop ((ms (.get spec formal-models)))
                            (cond
                             ((null? ms) #f)
                             ((member (.get (car ms) model-id) y-enabled) #t)
                             (else (loop (cdr ms)))))))))
             DeModuleMonitoringCatalog))
           ;; Auto Yuanxu selection (`mode: auto`) or fallback: honor `disable: #t` exclusions,
           ;; activate explicitly enabled modules + profile/signal/path matches.
           (else
            (filter
             (lambda (spec)
               (let ((mid (.get spec module-id)))
                 (and (not (member mid y-disabled))
                      (or (member mid y-enabled)
                          (spec-matches-profile-or-context? spec joined-context-lc sig-set-lc)))))
             DeModuleMonitoringCatalog))))
         (effective-y-enabled
          (filter (lambda (m) (not (member m y-disabled))) y-enabled))
         (active-mods
          (delete-duplicates/hash
           (append effective-y-enabled (map (lambda (s) (.get s module-id)) selected-specs))))
         (active-tags
          (delete-duplicates/hash
           (map datum-token->string
                (append-map (lambda (s) (.get s tags)) selected-specs))))
         (lenses
          (delete-duplicates/hash
           (append-map (lambda (s) (.get s asp-lenses)) selected-specs)))
         (packs
          (append-map (lambda (s) (.get s rule-pack-descriptors)) selected-specs))
         (obligations
          (delete-duplicates/hash
           (append-map (lambda (s) (.get s adversarial-obligations)) selected-specs)))
         (models
          (let ((ms (dedup-formal-models
                     (append-map (lambda (s) (.get s formal-models)) selected-specs))))
            (if (and (null? ms) (not y-explicit?) y-valid?)
              (list (mk-de-formal-rec
                     "SubprocessEnvScrubAndAuthTiming" "lean4"
                     "@deterministic-engineering/lean-models"
                     "SM24 default baseline subprocess & constant-time auth floor"
                     "default-baseline")
                    (mk-de-formal-rec
                     "capability-attenuation" "quint"
                     "@deterministic-engineering/quint-models"
                     "Default AI Agent capability confinement model"
                     "default-baseline"))
              ms))))
    (.o (:: @ DeMonitoringProjection.)
        (activation-mode := (cond
                             ((and y-present? (not y-valid?)) "yuanxu-invalid")
                             ((and y-present? y-explicit?) "yuanxu-explicit")
                             (y-present? "yuanxu-auto")
                             (else "signal-inferred-fallback")))
        (yuanxu-present? := y-present?)
        (yuanxu-valid? := y-valid?)
        (yuanxu-source := yuanxu-init-source)
        (yuanxu-error := (and yi (.get yi error)))
        (explicit-selection? := y-explicit?)
        (windows := (if yi (.get yi windows) '()))
        (enabled-modules := active-mods)
        (disabled-modules := y-disabled)
        (active-profiles := y-profiles)
        (active-tags := active-tags)
        (required-asp-lenses := lenses)
        (recommended-formal-models := models)
        (formal-library-entries := (if y-valid?
                                     (project-formal-library-catalog-for-modules active-mods)
                                     '()))
        (formal-method-dispatch
         := (cond
             ((not y-valid?) #f)
             ((member "compiler-type-soundness" active-mods)
              (route-formal-method-for-obligation 'compiler-lowering-and-escape-soundness))
             ((member "aeneas-llbc-tcb-integrity" active-mods)
              (route-formal-method-for-obligation 'aeneas-llbc-functional-verification))
             (else
              (route-formal-method-for-obligation 'dual-protocol-and-conservation))))
        (feature-rule-packs := packs)
        (adversarial-obligations := obligations)
        (action-authorized? := #f))))

(def (project-nine-pillar-monitoring
      yuanxu-init-sexp: (yuanxu-init-sexp #f)
      yuanxu-init-source: (yuanxu-init-source "init.ss")
      target-repo: (target-repo "external-repo")
      changed-paths: (changed-paths '())
      open-edb-signals: (open-edb-signals '())
      extra-factors: (extra-factors '()))
  (enrich-monitoring-with-nine-pillars
    (project-de-monitoring-from-yuanxu-intent
      yuanxu-init-sexp: yuanxu-init-sexp
      yuanxu-init-source: yuanxu-init-source
      target-repo: target-repo
      changed-paths: changed-paths
      open-edb-signals: open-edb-signals)
    target-repo: target-repo
    extra-factors: extra-factors))

(def (project-adaptive-hunting-monitoring
      yuanxu-init-sexp: (yuanxu-init-sexp #f)
      yuanxu-init-source: (yuanxu-init-source "init.ss")
      target-repo: (target-repo "external-repo")
      changed-paths: (changed-paths '())
      open-edb-signals: (open-edb-signals '())
      extra-factors: (extra-factors '())
      require-itf-value-alignment?: (require-p4-t2? #t)
      require-dual-functional-oracle?: (require-r4? #t)
      require-r3-confinement?: (require-r3? #t))
  (let* ((base (project-de-monitoring-from-yuanxu-intent
                 yuanxu-init-sexp: yuanxu-init-sexp
                 yuanxu-init-source: yuanxu-init-source
                 target-repo: target-repo
                 changed-paths: changed-paths
                 open-edb-signals: open-edb-signals))
         (np (enrich-monitoring-with-nine-pillars base target-repo: target-repo extra-factors: extra-factors))
         (tc (enrich-monitoring-with-trace-conformance
               base
               target-repo: target-repo
               require-itf-value-alignment?: require-p4-t2?
               require-dual-functional-oracle?: require-r4?
               require-r3-confinement?: require-r3?))
         (np-org (.get np nine-pillar-org-context))
         (tc-org (.get tc trace-conformance-org-context))
         (combined-org
          (if (and (non-empty-string? np-org) (non-empty-string? tc-org))
            (string-append np-org "\n\n" tc-org)
            (if (non-empty-string? np-org) np-org tc-org))))
    (.o bind-these: #f
        schema: "deterministic-engineering.adaptive-hunting-monitoring.v1"
        monitoring: base
        nine-pillar-factors: (.get np nine-pillar-factors)
        nine-pillar-rules: (.get np nine-pillar-rules)
        nine-pillar-obligations: (.get np nine-pillar-obligations)
        nine-pillar-org-context: np-org
        trace-conformance-rules: (.get tc trace-conformance-rules)
        trace-conformance-obligations: (.get tc trace-conformance-obligations)
        trace-conformance-org-context: tc-org
        combined-zone1-org-context: combined-org
        action-authorized?: #f)))
