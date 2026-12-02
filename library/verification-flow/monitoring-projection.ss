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
  (only-in "dynamic-dag.ss" project-formal-library-catalog-for-modules))

(export
  DeModuleMonitoringSpec.
  DeMonitoringProjection.
  DeModuleMonitoringCatalog
  project-yuanxu-init-intent
  project-de-monitoring-from-yuanxu-intent
  lookup-de-monitoring-spec)

(def (opt-slot obj key default)
  (if (and (object? obj) (.slot? obj key))
    (.ref obj key)
    default))

(def (non-empty-string? value)
  (and (string? value) (> (string-length value) 0)))

(def (str-has? hay needle)
  (and (string? hay) (string? needle) (> (string-length needle) 0)
       (if (string-contains hay needle) #t #f)))

(def (datum-token->string v)
  (cond
   ((string? v) v)
   ((symbol? v) (symbol->string v))
   (else "")))

(def (normalize-symbol-list xs)
  (delete-duplicates/hash
   (filter non-empty-string?
           (map datum-token->string (if (list? xs) xs '())))))

(def +max-init-sexp-bytes+ 262144)
(def +max-init-sexp-forms+ 4096)

(def (read-all-sexps-bounded raw)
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
            (set! out (cons form out))
            (loop)))))))

(def (mk-de-formal-rec model-id kind pkg why module-id)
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
           "defensive-governance"))
    asp-lenses: '("auth-boundary-check" "crypto-boundary")
    adversarial-obligations:
    '("Verify supply-chain provenance, attestation nonce binding, key rotation epoch monotonicity, and anti-downgrade invariants.")
    inferred-signals: '("crypto-boundary")
    inferred-path-tokens: '("supply_chain" "supply-chain" "enclave" "tee" "attestation"
                            "key_rotation" "shred" "post_quantum" "zk_selective"
                            "geo_residency" "sovereignty" "federated_org" "model_weight"))))

(def (lookup-de-monitoring-spec module-id)
  (let loop ((xs DeModuleMonitoringCatalog))
    (cond
     ((null? xs) #f)
     ((equal? (.get (car xs) module-id) module-id) (car xs))
     (else (loop (cdr xs))))))

;; ── Cold, Zero-Eval Native Yuanxu `module-init-intent` Projection ──────────

(def (project-yuanxu-init-intent yuanxu-init-sexp (source-path "init.ss"))
  (cond
   ((not (non-empty-string? yuanxu-init-sexp)) #f)
   ((> (string-length yuanxu-init-sexp) 131072)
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

(def (dedup-formal-models models)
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

(def (spec-matches-profile-or-context? spec joined-context sig-set joined-signals)
  (let ((sig-hit?
         (let loop ((ss (.get spec inferred-signals)))
           (cond
            ((null? ss) #f)
            ((or (hash-get sig-set (car ss))
                 (str-has? joined-signals (car ss)))
             #t)
            (else (loop (cdr ss))))))
        (tok-hit?
         (let loop ((ts (.get spec inferred-path-tokens)))
           (cond
            ((null? ts) #f)
            ((or (str-has? joined-context (car ts))
                 (str-has? joined-signals (car ts)))
             #t)
            (else (loop (cdr ts)))))))
    (or sig-hit? tok-hit?)))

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
         (sig-set (make-hash-table))
         (_ (for-each (lambda (s) (when (non-empty-string? s) (hash-put! sig-set s #t)))
                      open-edb-signals))
         (joined-context (string-join (append (cons target-repo changed-paths) y-profiles) " "))
         (joined-signals (string-join (filter non-empty-string? open-edb-signals) " "))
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
                          (spec-matches-profile-or-context? spec joined-context sig-set joined-signals)))))
             DeModuleMonitoringCatalog))))
         (active-mods
          (delete-duplicates/hash
           (append y-enabled (map (lambda (s) (.get s module-id)) selected-specs))))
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
                     "agent-ifc-capability" "quint"
                     "@deterministic-engineering/quint-models"
                     "Default AI Agent capability confinement model"
                     "default-baseline"))
              ms))))
    (.o (:: @ DeMonitoringProjection.)
        (activation-mode := (cond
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
        (feature-rule-packs := packs)
        (adversarial-obligations := obligations)
        (action-authorized? := #f))))
