;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Nine-Pillar Engineering Verification Library (`PR01`-`PR09`) for Fun-Flow,
;;; Context-System Org Projection, and Downstream Consumers (`lambda-aitia`,
;;; `marlin-agent-core`, SMP runtimes).
;;;
;;; Ownership Boundary:
;;;   - Upstream (`agentic-ai-lab`): `graph-engine` + `context-system` -> `funflow`.
;;;   - Middle Library (`deterministic-engineering`): formal models (Quint/LeanPoo),
;;;     pure zero-I/O Scheme contracts + stratified ASCENT rules (`PR01`-`PR09`),
;;;     and Org structured natural-language SSOT (`nine-pillars.org`).
;;;   - Downstream (`lambda-aitia` / external repos): imports `VerificationFlow`
;;;     directly with zero I/O, zero `eval`, and zero heavy transitive deps.
(import
  :clan/poo/object
  (only-in :gerbil/core string-contains string-join string-prefix? string-split)
  (only-in :std/list/list append-map delete-duplicates/hash filter filter-map)
  :gerbil-ascent/rules/func
  (only-in :gerbil-ascent/rules/declaration rule-module-program)
  :gerbil-ascent/program/session
  (only-in :deterministic-engineering/library/defensive-governance/func
           audit-agent-defensive-submission))

(export
  NinePillarSpec.
  NinePillarCatalog
  DefaultNinePillarConfig
  lookup-nine-pillar
  NinePillarClosureDeclaration
  NinePillarClosureProgram
  make-nine-pillar-closure-program
  evaluate-nine-pillar-closure
  project-nine-pillar-context-org
  enrich-monitoring-with-nine-pillars
  dossier->org-report
  parse-nine-pillars-org-bindings)

;; ── Pure Value Normalization Helpers (Zero I/O, Zero Eval) ───────────────────

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (tok->str v) => :string
  (cond
   ((string? v) v)
   ((symbol? v) (symbol->string v))
   ((number? v) (number->string v))
   (else "")))

(def (str-trim-ws s) => :string
  (if (not (string? s))
    ""
    (let* ((n (string-length s))
           (start
            (let loop ((i 0))
              (if (and (< i n) (char-whitespace? (string-ref s i)))
                (loop (+ i 1))
                i)))
           (end
            (let loop ((j n))
              (if (and (> j start) (char-whitespace? (string-ref s (- j 1))))
                (loop (- j 1))
                j))))
      (substring s start end))))

(def (normalize-str-list v)
  (delete-duplicates/hash
   (filter non-empty-str?
           (map (lambda (x) (str-trim-ws (tok->str x)))
                (if (list? v) v '())))))

(def (slot-or-ref datum key (default #f))
  (cond
   ((object? datum)
    (let ((symkey (if (string? key) (string->symbol key) key)))
      (if (.slot? datum symkey) (.ref datum symkey) default)))
   ((hash-table? datum)
    (let ((skey (if (symbol? key) (symbol->string key) key))
          (symkey (if (string? key) (string->symbol key) key)))
      (cond
       ((hash-key? datum skey) (hash-get datum skey))
       ((hash-key? datum symkey) (hash-get datum symkey))
       (else default))))
   ((and (list? datum) (pair? datum))
    (let* ((skey (if (symbol? key) (symbol->string key) key))
           (symkey (if (string? key) (string->symbol key) key))
           (hit (or (assoc key datum) (assoc skey datum) (assoc symkey datum))))
      (if hit (cdr hit) default)))
   (else default)))

(def (slot-either datum key-a key-b (default #f))
  (let ((a (slot-or-ref datum key-a '.__missing__)))
    (if (not (eq? a '.__missing__))
      a
      (slot-or-ref datum key-b default))))

(def (as-bool v (default #f))
  (cond
   ((boolean? v) v)
   ((equal? v "true") #t)
   ((equal? v "false") #f)
   ((eq? v 'true) #t)
   ((eq? v 'false) #f)
   (else default)))

(def (as-nonneg-int v (default 0))
  (if (and (exact-integer? v) (>= v 0)) v default))

(def (strict-nonneg-int-or-default datum key-a key-b (default 0)) => :pair
  (let ((raw (slot-either datum key-a key-b '.__missing__)))
    (cond
     ((eq? raw '.__missing__) (cons default #t))
     ((and (exact-integer? raw) (>= raw 0)) (cons raw #t))
     (else (cons default #f)))))

(def (intersect-str-list xs (floor-xs : :list)) => :list
  (filter (lambda (x) (and (member x floor-xs) #t)) (normalize-str-list xs)))

;; Band-5 monotonic floor combiner for Nine-Pillar config: callers may tighten
;; thresholds or restrict admissible sets, NEVER weaken below `DefaultNinePillarConfig`.
(def (resolve-monotonic-nine-pillar-config config)
  (def base DefaultNinePillarConfig)
  (def req-rounds (as-nonneg-int (slot-or-ref config 'min-sample-rounds 0) 0))
  (def req-surfaces (as-nonneg-int (slot-or-ref config 'min-leverage-surfaces 0) 0))
  (def raw-adv (slot-or-ref config 'admissible-adv-tiers '.__missing__))
  (def raw-lev (slot-or-ref config 'admissible-leverage-kinds '.__missing__))
  (def raw-stat (slot-or-ref config 'admissible-stat-kinds '.__missing__))
  (def raw-model (str-trim-ws (tok->str (slot-or-ref config 'formal-model-id ""))))
  (.o bind-these: #f
      min-sample-rounds: (max (.get base min-sample-rounds) req-rounds)
      min-leverage-surfaces: (max (.get base min-leverage-surfaces) req-surfaces)
      admissible-adv-tiers:
      (if (eq? raw-adv '.__missing__)
        (.get base admissible-adv-tiers)
        (intersect-str-list raw-adv (.get base admissible-adv-tiers)))
      admissible-leverage-kinds:
      (if (eq? raw-lev '.__missing__)
        (.get base admissible-leverage-kinds)
        (intersect-str-list raw-lev (.get base admissible-leverage-kinds)))
      admissible-stat-kinds:
      (if (eq? raw-stat '.__missing__)
        (.get base admissible-stat-kinds)
        (intersect-str-list raw-stat (.get base admissible-stat-kinds)))
      formal-model-id:
      (if (non-empty-str? raw-model) raw-model (.get base formal-model-id))))

;; ── Parameterized Defaults (Zero Hardcoding: PR04 Self-Compliance) ───────────

(def DefaultNinePillarConfig
  (.o schema: "deterministic-engineering.nine-pillar-config.v1"
      min-sample-rounds: 3
      min-leverage-surfaces: 2
      admissible-adv-tiers: '("ADV-L3" "ADV-L4")
      admissible-leverage-kinds: '("data-structure" "hot-path" "protocol-invariant" "shared-abstraction")
      admissible-stat-kinds: '("median" "p95" "p99" "trimmed-mean")
      formal-model-id: "engineering.defense.nine-pillar-engineering-closure"))

;; ── First-Class POO Prototype Catalog (1:1 Bound to nine-pillars.org) ────────

(.def NinePillarSpec.
  kind: 'deterministic-engineering.nine-pillar-spec.v1
  rule-id: ""
  pillar-id: ""
  title: ""
  zh-title: ""
  org-anchor: ""
  applies-to-factors: '()
  required-witness: ""
  refusal-condition: ""
  context-directive: ""
  formal-model-ref: "engineering.defense.nine-pillar-engineering-closure")

(def (make-pillar-spec
      rule-id: rule-id
      pillar-id: pillar-id
      title: title
      zh-title: zh-title
      applies-to-factors: applies-to-factors
      required-witness: required-witness
      refusal-condition: refusal-condition
      context-directive: context-directive)
  (.o (:: @ NinePillarSpec.)
      (rule-id := rule-id)
      (pillar-id := pillar-id)
      (title := title)
      (zh-title := zh-title)
      (org-anchor := (string-append "library/verification-flow/nine-pillars.org#" rule-id))
      (applies-to-factors := applies-to-factors)
      (required-witness := required-witness)
      (refusal-condition := refusal-condition)
      (context-directive := context-directive)))

(def NinePillarCatalog
  (list
    (make-pillar-spec
      rule-id: "PR01"
      pillar-id: "adversarial-reflection"
      title: "Adversarial Reflection & Black-Box Boundary Stress"
      zh-title: "对抗性反思"
      applies-to-factors: '("concurrency-or-protocol" "security-boundary" "adversarial-surface" "all-pillars")
      required-witness: "adv-tier>=ADV-L3 live-red-captured? live-green-verified? whitebox-coupling?=#f"
      refusal-condition: "gentle-only-tests(<ADV-L3) OR missing-live-red-green OR whitebox-private-field-coupling"
      context-directive: "Construct hostile black-box boundary stress tests (e.g. same-second overwrite storms, 1/2/3/5/7B framing splits, traversal/race exploits) at >= ADV-L3 proving live RED->GREEN without coupling tests to private lock/struct internals.")
    (make-pillar-spec
      rule-id: "PR02"
      pillar-id: "architectural-leverage"
      title: "Architectural Leverage Over Local Patching"
      zh-title: "架构杠杆"
      applies-to-factors: '("perf-critical" "architecture-refactor" "all-pillars")
      required-witness: "leverage-kind(data-structure|hot-path|protocol-invariant|shared-abstraction) affected-surfaces>=2"
      refusal-condition: "local-patch-without-root-cause-justification OR zero-affected-surfaces"
      context-directive: "Fix defects and hot paths at the shared data-structure, protocol-invariant, or runtime-abstraction layer so one structural change lifts all dependent callers rather than adding local 1:1 patches.")
    (make-pillar-spec
      rule-id: "PR03"
      pillar-id: "scientific-measurement"
      title: "Scientific Grounding & Reproducible Measurement"
      zh-title: "科学落地与可复现测量"
      applies-to-factors: '("perf-critical" "benchmark-claim" "all-pillars")
      required-witness: "baseline-untouched?=#t build-flags-matched?=#t sample-rounds>=3 stat-kind(median|p95|p99|trimmed-mean) reported-points>=measured-points"
      refusal-condition: "modified-baseline OR build-flag-mismatch(-O-vs-debug) OR rounds<3 OR cherry-picked-subset"
      context-directive: "Lock an untouched baseline before edits, verify identical build/optimization flags (e.g. -O parity), measure >= 3 rounds via median/tail percentiles, and report 100% of measured data points with zero cherry-picking.")
    (make-pillar-spec
      rule-id: "PR04"
      pillar-id: "zero-hardcoding"
      title: "Zero-Hardcoding Design & Parameterized Relative Resolution"
      zh-title: "零硬编码设计"
      applies-to-factors: '("always")
      required-witness: "parameterized-model-consts?=#t relative-path-resolution?=#t hardcoded-host-paths?=#f"
      refusal-condition: "hardcoded-model-bounds OR hardcoded-host-absolute-paths"
      context-directive: "Parameterize formal model bounds via const scaling and locate all verifier/checker paths relatively (this-source-file / Path(__file__).resolve()) with zero host-specific absolute paths.")
    (make-pillar-spec
      rule-id: "PR05"
      pillar-id: "repo-wide-root-cause-audit"
      title: "Repo-Wide Root-Cause & Sibling Defect Sweep"
      zh-title: "全仓根因审计"
      applies-to-factors: '("always")
      required-witness: "sweep-scope=repo-wide defects-remediated>=defects-found"
      refusal-condition: "single-file-sweep-when-defects-found OR unremediated-sibling-sites"
      context-directive: "After diagnosing any root-cause defect class (UB, lock bypass, wrong annotations, private-field coupling), sweep the entire repository and remediate every sibling occurrence.")
    (make-pillar-spec
      rule-id: "PR06"
      pillar-id: "native-semantics-extension"
      title: "Native-Semantics Extension Without Alien Wrappers"
      zh-title: "沿原生语义扩展"
      applies-to-factors: '("concurrency-or-protocol" "perf-critical" "runtime-extension" "all-pillars")
      required-witness: "native-primitives(non-empty) alien-wrapper-introduced?=#f rfc-semantics-broken?=#f"
      refusal-condition: "missing-native-primitive-grounding OR alien-wrapper-layer OR rfc-semantic-drift"
      context-directive: "Extend along native OS/language/runtime primitives (POSIX stat(2) st_mtimespec, native FFI/HashTable/atomic memory-order primitives, Rust RAII) without inventing leaky alien wrapper layers.")
    (make-pillar-spec
      rule-id: "PR07"
      pillar-id: "formal-model-code-binding"
      title: "Mathematical Formalization & Bidirectional Code-to-Model Static Binding"
      zh-title: "数学完备形式化 + 代码到模型静态绑定"
      applies-to-factors: '("concurrency-or-protocol" "security-boundary" "formal-state-machine" "all-pillars")
      required-witness: "formal-safety-proved?=#t formal-liveness-proved?=#t binding-direction=bidirectional model-binding-gate(non-empty)"
      refusal-condition: "missing-safety-proof OR missing-liveness-or-termination-proof OR missing-or-unidirectional-code-model-gate"
      context-directive: "Prove safety and weak-fairness liveness (or bounded termination) in formal models and enforce a bidirectional static gate binding production code directly to the formal model directory.")
    (make-pillar-spec
      rule-id: "PR08"
      pillar-id: "zero-reinvention"
      title: "Zero Reinvention & Canonical Primitive Reuse"
      zh-title: "零重复造轮子"
      applies-to-factors: '("always")
      required-witness: "reused-primitives(non-empty-or-justified-waiver) duplicate-primitive-introduced?=#f"
      refusal-condition: "duplicate-wheel-without-justification OR missing-reuse-accounting"
      context-directive: "Reuse maintained canonical runtime/library primitives and upstream contracts instead of duplicating parallel helpers; account for every reused primitive or justify any unavoidable waiver.")
    (make-pillar-spec
      rule-id: "PR09"
      pillar-id: "anti-ai-defensive-audit"
      title: "Anti-AI Defensive Programming & Semantic Fidelity Audit"
      zh-title: "反 AI 防御性编程审计"
      applies-to-factors: '("always")
      required-witness: "g2-audit-clean?=#t silent-swallow?=#f fake-retry?=#f redundant-lock-wrapper?=#f dead-code-left?=#f prose-only-claim?=#f"
      refusal-condition: "g2-defensive-hallucination OR dead-code-retained OR rfc-exception-drift OR prose-only-self-certification"
      context-directive: "Pass DE G2 anti-AI defensive-programming audit with zero silent exception swallowing, zero fake retries, zero redundant lock wrappers, zero retained dead code, and exact RFC/protocol exception semantics.")))

(def (lookup-nine-pillar key)
  (def target (tok->str key))
  (let loop ((xs NinePillarCatalog))
    (cond
     ((null? xs) #f)
     ((or (equal? (.get (car xs) rule-id) target)
          (equal? (.get (car xs) pillar-id) target))
      (car xs))
     (else (loop (cdr xs))))))

;; ── Phase 5: Pure Stratified ASCENT Datalog Adjudicator (PR01-PR09) ──────────

(define-program
  (make-nine-pillar-closure-program)
  (sources
   subject_factor
   pillar_trigger
   adv_pressure_ok
   adv_live_red_green
   adv_whitebox_coupling
   leverage_structural_root
   meas_baseline_untouched
   meas_build_flags_matched
   meas_rounds_sufficient
   meas_robust_stat
   meas_all_points_reported
   hardcode_violation
   sibling_defect_found
   sibling_repo_wide_swept
   sibling_unremediated_gap
   native_primitive_bound
   native_semantic_violation
   formal_safety_proved
   formal_liveness_proved
   formal_bidirectional_binding
   canonical_primitive_reused
   reuse_waiver_justified
   duplicate_wheel_violation
   defensive_audit_clean
   defensive_violation)
  (outputs
   pillar_required
   pr01_finding
   pr02_finding
   pr03_finding
   pr04_finding
   pr05_finding
   pr06_finding
   pr07_finding
   pr08_finding
   pr09_finding
   pr_finding
   nine_pillar_admitted)
  (relation subject_factor ((subject string?) (factor string?)))
  (relation pillar_trigger ((factor string?) (rule string?)))
  (relation adv_pressure_ok ((subject string?)))
  (relation adv_live_red_green ((subject string?)))
  (relation adv_whitebox_coupling ((subject string?) (detail string?)))
  (relation leverage_structural_root ((subject string?) (kind string?)))
  (relation meas_baseline_untouched ((subject string?)))
  (relation meas_build_flags_matched ((subject string?)))
  (relation meas_rounds_sufficient ((subject string?)))
  (relation meas_robust_stat ((subject string?)))
  (relation meas_all_points_reported ((subject string?)))
  (relation hardcode_violation ((subject string?) (detail string?)))
  (relation sibling_defect_found ((subject string?) (defect_class string?)))
  (relation sibling_repo_wide_swept ((subject string?)))
  (relation sibling_unremediated_gap ((subject string?) (detail string?)))
  (relation native_primitive_bound ((subject string?) (primitive string?)))
  (relation native_semantic_violation ((subject string?) (detail string?)))
  (relation formal_safety_proved ((subject string?)))
  (relation formal_liveness_proved ((subject string?)))
  (relation formal_bidirectional_binding ((subject string?) (gate string?)))
  (relation canonical_primitive_reused ((subject string?) (primitive string?)))
  (relation reuse_waiver_justified ((subject string?) (reason string?)))
  (relation duplicate_wheel_violation ((subject string?) (detail string?)))
  (relation defensive_audit_clean ((subject string?)))
  (relation defensive_violation ((subject string?) (detail string?)))

  (relation pillar_required ((subject string?) (rule string?)))
  (relation pr01_finding ((subject string?) (reason string?)))
  (relation pr02_finding ((subject string?) (reason string?)))
  (relation pr03_finding ((subject string?) (reason string?)))
  (relation pr04_finding ((subject string?) (reason string?)))
  (relation pr05_finding ((subject string?) (reason string?)))
  (relation pr06_finding ((subject string?) (reason string?)))
  (relation pr07_finding ((subject string?) (reason string?)))
  (relation pr08_finding ((subject string?) (reason string?)))
  (relation pr09_finding ((subject string?) (reason string?)))
  (relation pr_finding ((rule string?) (subject string?) (reason string?)))
  (relation nine_pillar_admitted ((subject string?)))

  ;; Derive active pillars from declared subject factors (zero hardcoded subject IDs).
  ((pillar_required S Rule)
   <--
   (subject_factor S Factor)
   (pillar_trigger Factor Rule))

  ;; PR01: Adversarial Reflection (>= ADV-L3, live RED->GREEN, zero whitebox coupling).
  ((pr01_finding S (lit "adversarial-pressure-below-adv-l3"))
   <--
   (pillar_required S (lit "PR01"))
   (not (adv_pressure_ok S)))
  ((pr01_finding S (lit "missing-live-red-to-green-evidence"))
   <--
   (pillar_required S (lit "PR01"))
   (not (adv_live_red_green S)))
  ((pr01_finding S Detail)
   <--
   (pillar_required S (lit "PR01"))
   (adv_whitebox_coupling S Detail))

  ;; PR02: Architectural Leverage (shared data-structure/hot-path/protocol root, not local patch).
  ((pr02_finding S (lit "missing-structural-architectural-leverage"))
   <--
   (pillar_required S (lit "PR02"))
   (not (leverage_structural_root S _)))

  ;; PR03: Scientific Grounding & Reproducible Measurement.
  ((pr03_finding S (lit "baseline-not-locked-untouched"))
   <--
   (pillar_required S (lit "PR03"))
   (not (meas_baseline_untouched S)))
  ((pr03_finding S (lit "build-or-optimization-flags-mismatched"))
   <--
   (pillar_required S (lit "PR03"))
   (not (meas_build_flags_matched S)))
  ((pr03_finding S (lit "insufficient-sample-rounds"))
   <--
   (pillar_required S (lit "PR03"))
   (not (meas_rounds_sufficient S)))
  ((pr03_finding S (lit "non-robust-measurement-statistic"))
   <--
   (pillar_required S (lit "PR03"))
   (not (meas_robust_stat S)))
  ((pr03_finding S (lit "cherry-picked-or-missing-data-points"))
   <--
   (pillar_required S (lit "PR03"))
   (not (meas_all_points_reported S)))

  ;; PR04: Zero-Hardcoding Design.
  ((pr04_finding S Detail)
   <--
   (pillar_required S (lit "PR04"))
   (hardcode_violation S Detail))

  ;; PR05: Repo-Wide Root-Cause & Sibling Defect Sweep.
  ((pr05_finding S (lit "missing-repo-wide-sibling-sweep"))
   <--
   (pillar_required S (lit "PR05"))
   (sibling_defect_found S _)
   (not (sibling_repo_wide_swept S)))
  ((pr05_finding S Detail)
   <--
   (pillar_required S (lit "PR05"))
   (sibling_unremediated_gap S Detail))

  ;; PR06: Native-Semantics Extension.
  ((pr06_finding S (lit "missing-native-semantic-primitive"))
   <--
   (pillar_required S (lit "PR06"))
   (not (native_primitive_bound S _)))
  ((pr06_finding S Detail)
   <--
   (pillar_required S (lit "PR06"))
   (native_semantic_violation S Detail))

  ;; PR07: Mathematical Formalization + Bidirectional Code-to-Model Static Binding.
  ((pr07_finding S (lit "missing-formal-safety-proof"))
   <--
   (pillar_required S (lit "PR07"))
   (not (formal_safety_proved S)))
  ((pr07_finding S (lit "missing-formal-liveness-or-termination-proof"))
   <--
   (pillar_required S (lit "PR07"))
   (not (formal_liveness_proved S)))
  ((pr07_finding S (lit "missing-bidirectional-code-model-static-gate"))
   <--
   (pillar_required S (lit "PR07"))
   (not (formal_bidirectional_binding S _)))

  ;; PR08: Zero Reinvention & Canonical Reuse.
  ((pr08_finding S (lit "missing-canonical-reuse-or-justified-waiver"))
   <--
   (pillar_required S (lit "PR08"))
   (not (canonical_primitive_reused S _))
   (not (reuse_waiver_justified S _)))
  ((pr08_finding S Detail)
   <--
   (pillar_required S (lit "PR08"))
   (duplicate_wheel_violation S Detail))

  ;; PR09: Anti-AI Defensive Programming & Semantic Fidelity Audit.
  ((pr09_finding S (lit "missing-independent-g2-defensive-audit"))
   <--
   (pillar_required S (lit "PR09"))
   (not (defensive_audit_clean S)))
  ((pr09_finding S Detail)
   <--
   (pillar_required S (lit "PR09"))
   (defensive_violation S Detail))

  ;; Unified finding projection + stratified negation admission.
  ((pr_finding (lit "PR01") S R) <-- (pr01_finding S R))
  ((pr_finding (lit "PR02") S R) <-- (pr02_finding S R))
  ((pr_finding (lit "PR03") S R) <-- (pr03_finding S R))
  ((pr_finding (lit "PR04") S R) <-- (pr04_finding S R))
  ((pr_finding (lit "PR05") S R) <-- (pr05_finding S R))
  ((pr_finding (lit "PR06") S R) <-- (pr06_finding S R))
  ((pr_finding (lit "PR07") S R) <-- (pr07_finding S R))
  ((pr_finding (lit "PR08") S R) <-- (pr08_finding S R))
  ((pr_finding (lit "PR09") S R) <-- (pr09_finding S R))

  ((nine_pillar_admitted S)
   <--
   (subject_factor S _)
   (not (pr_finding _ S _)))
  (bounds 4096 4096 4096))

(def NinePillarClosureDeclaration (make-nine-pillar-closure-program))
(def NinePillarClosureProgram (rule-module-program NinePillarClosureDeclaration))

;; Build `pillar_trigger` EDB rows directly from `NinePillarCatalog` (SSOT!).
(def +default-pillar-trigger-rows+
  (append-map
    (lambda (spec)
      (let ((rid (.get spec rule-id)))
        (map (lambda (factor) (list factor rid))
             (.get spec applies-to-factors))))
    NinePillarCatalog))

(def (copy-pillar-fact value)
  (cond
   ((string? value) (string-copy value))
   ((pair? value) (cons (copy-pillar-fact (car value)) (copy-pillar-fact (cdr value))))
   ((null? value) '())
   (else (error "unsupported nine-pillar fact cell" value))))

(def (run-nine-pillar-ascent replacements)
  (def expected (.ref NinePillarClosureProgram 'source-handles))
  (unless (and (list? replacements)
               (andmap (lambda (entry) (and (pair? entry) (symbol? (car entry)))) replacements)
               (= (length replacements) (length (delete-duplicates/hash (map car replacements))))
               (andmap (lambda (entry) (and (memq (car entry) expected) #t)) replacements)
               (andmap (lambda (handle) (and (assq handle replacements) #t)) expected))
    (error "nine-pillar ASCENT replacements must be a complete, duplicate-free symbol alist"))
  (def prepared (map (lambda (entry) (cons (car entry) (copy-pillar-fact (cdr entry)))) replacements))
  (def session (gerbil-ascent-open-session NinePillarClosureProgram))
  (def result
    (gerbil-ascent-session-replace-sources!
      session
      prepared
      (lambda (prospective)
        (and (.ref prospective 'finished)
             (andmap
               (lambda (entry)
                 (let ((actual ((.ref prospective 'rows-of) (car entry)))
                       (wanted (cdr entry)))
                   (and (andmap (cut member <> wanted) actual)
                        (andmap (cut member <> actual) wanted))))
               prepared)))))
  (unless (.ref result 'finished)
    (error "nine-pillar ASCENT evaluation incomplete"))
  (def native-rows (.ref result 'rows-of))
  (.o bind-these: #f
      rows-of: (lambda (name) (copy-pillar-fact (native-rows name)))))

;; ── Pure Evaluation Entrypoint (`evaluate-nine-pillar-closure`) ──────────────

(def (evaluate-nine-pillar-closure dossier (config DefaultNinePillarConfig))
  (def eff-config (resolve-monotonic-nine-pillar-config config))
  (def subject-raw (str-trim-ws (tok->str (slot-or-ref dossier 'subject ""))))
  (def subject (if (non-empty-str? subject-raw) subject-raw "invalid-subject"))
  (def declared-factors
    (normalize-str-list (slot-either dossier 'factors 'subjectFactors '())))
  ;; Band-5 monotonic floor: `always` is unconditionally present for every valid subject.
  (def effective-factors
    (if (non-empty-str? subject-raw)
      (delete-duplicates/hash (cons "always" declared-factors))
      '()))
  (def factor-rows (map (lambda (f) (list subject f)) effective-factors))

  ;; P1: Adversarial Reflection
  (def p1 (slot-either dossier 'adversarial 'p1 (.o)))
  (def adv-tier (str-trim-ws (tok->str (slot-either p1 'adv-tier 'advTier ""))))
  (def adv-pressure-ok-rows
    (if (member adv-tier (.get eff-config admissible-adv-tiers))
      (list (list subject))
      '()))
  (def adv-live-red-green-rows
    (if (and (as-bool (slot-either p1 'live-red-captured? 'liveRedCaptured #f))
             (as-bool (slot-either p1 'live-green-verified? 'liveGreenVerified #f)))
      (list (list subject))
      '()))
  (def adv-whitebox-rows
    (if (as-bool (slot-either p1 'whitebox-coupling? 'whiteboxCoupling #f))
      (list (list subject "whitebox-internal-field-coupling"))
      '()))

  ;; P2: Architectural Leverage (`single-surface-justification` requires >= 1 affected surface; 0 always refused)
  (def p2 (slot-either dossier 'leverage 'p2 (.o)))
  (def lev-kind (str-trim-ws (tok->str (slot-either p2 'leverage-kind 'leverageKind ""))))
  (def lev-surfaces (as-nonneg-int (slot-either p2 'affected-surfaces 'affectedSurfaces 0)))
  (def lev-justification (str-trim-ws (tok->str (slot-either p2 'single-surface-justification 'singleSurfaceJustification ""))))
  (def leverage-ok-rows
    (if (and (member lev-kind (.get eff-config admissible-leverage-kinds))
             (> lev-surfaces 0)
             (or (>= lev-surfaces (.get eff-config min-leverage-surfaces))
                 (non-empty-str? lev-justification)))
      (list (list subject lev-kind))
      '()))

  ;; P3: Scientific Grounding & Reproducible Measurement
  (def p3 (slot-either dossier 'measurement 'p3 (.o)))
  (def meas-untouched-rows
    (if (as-bool (slot-either p3 'baseline-untouched? 'baselineUntouched #f))
      (list (list subject))
      '()))
  (def meas-flags-rows
    (if (as-bool (slot-either p3 'build-flags-matched? 'buildFlagsMatched #f))
      (list (list subject))
      '()))
  (def sample-rounds (as-nonneg-int (slot-either p3 'sample-rounds 'sampleRounds 0)))
  (def meas-rounds-rows
    (if (>= sample-rounds (.get eff-config min-sample-rounds))
      (list (list subject))
      '()))
  (def stat-kind (str-trim-ws (tok->str (slot-either p3 'stat-kind 'statKind ""))))
  (def meas-stat-rows
    (if (member stat-kind (.get eff-config admissible-stat-kinds))
      (list (list subject))
      '()))
  (def measured-pts (as-nonneg-int (slot-either p3 'measured-points 'measuredPoints 0)))
  (def reported-pts (as-nonneg-int (slot-either p3 'reported-points 'reportedPoints 0)))
  (def meas-points-rows
    (if (and (> measured-pts 0) (>= reported-pts measured-pts))
      (list (list subject))
      '()))

  ;; P4: Zero-Hardcoding Design
  (def p4 (slot-either dossier 'zero-hardcoding 'p4 (.o)))
  (def hardcode-rows
    (append
      (if (or (as-bool (slot-either p4 'hardcoded-model-bounds? 'hardcodedModelBounds #f))
              (not (as-bool (slot-either p4 'parameterized-model-consts? 'parameterizedModelConsts #t) #t)))
        (list (list subject "hardcoded-formal-model-bounds"))
        '())
      (if (or (as-bool (slot-either p4 'hardcoded-host-paths? 'hardcodedHostPaths #f))
              (not (as-bool (slot-either p4 'relative-path-resolution? 'relativePathResolution #t) #t)))
        (list (list subject "hardcoded-host-absolute-path"))
        '())))

  ;; P5: Repo-Wide Root-Cause & Sibling Sweep (reject negative/non-integer/inconsistent counts)
  (def p5 (slot-either dossier 'root-cause-sweep 'p5 (.o)))
  (def defects-found-pair (strict-nonneg-int-or-default p5 'defects-found 'defectsFound 0))
  (def defects-found (car defects-found-pair))
  (def defects-found-ok? (cdr defects-found-pair))
  (def defects-fixed-pair (strict-nonneg-int-or-default p5 'defects-remediated 'defectsRemediated 0))
  (def defects-fixed (car defects-fixed-pair))
  (def defects-fixed-ok? (cdr defects-fixed-pair))
  (def sweep-scope (str-trim-ws (tok->str (slot-either p5 'sweep-scope 'sweepScope ""))))
  (def defect-classes (normalize-str-list (slot-either p5 'defect-classes 'defectClasses '())))
  (def sibling-found-rows
    (cond
     ((pair? defect-classes) (map (lambda (c) (list subject c)) defect-classes))
     ((> defects-found 0) (list (list subject "declared-root-cause-defect")))
     (else '())))
  (def sibling-swept-rows
    (if (equal? sweep-scope "repo-wide")
      (list (list subject))
      '()))
  (def sibling-gap-rows
    (append
      (if (or (not defects-found-ok?)
              (not defects-fixed-ok?)
              (and (= defects-found 0) (> defects-fixed 0)))
        (list (list subject "invalid-defect-count-accounting"))
        '())
      (if (< defects-fixed defects-found)
        (list (list subject
                    (string-append "unremediated-sibling-sites:"
                                   (number->string defects-fixed) "/" (number->string defects-found))))
        '())))

  ;; P6: Native-Semantics Extension
  (def p6 (slot-either dossier 'native-semantics 'p6 (.o)))
  (def native-prims (normalize-str-list (slot-either p6 'native-primitives 'nativePrimitives '())))
  (def native-prim-rows (map (lambda (p) (list subject p)) native-prims))
  (def native-viol-rows
    (append
      (if (as-bool (slot-either p6 'alien-wrapper-introduced? 'alienWrapperIntroduced #f))
        (list (list subject "alien-wrapper-layer-introduced"))
        '())
      (if (as-bool (slot-either p6 'rfc-semantics-broken? 'rfcSemanticsBroken #f))
        (list (list subject "rfc-or-native-semantics-broken"))
        '())))

  ;; P7: Mathematical Formalization + Bidirectional Code-to-Model Static Binding
  (def p7 (slot-either dossier 'formal-binding 'p7 (.o)))
  (def formal-safety-rows
    (if (as-bool (slot-either p7 'formal-safety-proved? 'formalSafetyProved #f))
      (list (list subject))
      '()))
  (def formal-liveness-rows
    (if (as-bool (slot-either p7 'formal-liveness-proved? 'formalLivenessProved #f))
      (list (list subject))
      '()))
  (def bind-dir (str-trim-ws (tok->str (slot-either p7 'binding-direction 'bindingDirection ""))))
  (def bind-gate (str-trim-ws (tok->str (slot-either p7 'model-binding-gate 'modelBindingGate ""))))
  (def formal-bind-rows
    (if (and (equal? bind-dir "bidirectional") (non-empty-str? bind-gate))
      (list (list subject bind-gate))
      '()))

  ;; P8: Zero Reinvention & Canonical Reuse
  (def p8 (slot-either dossier 'reuse 'p8 (.o)))
  (def reused-prims (normalize-str-list (slot-either p8 'reused-primitives 'reusedPrimitives '())))
  (def reuse-prim-rows (map (lambda (p) (list subject p)) reused-prims))
  (def reuse-waiver (str-trim-ws (tok->str (slot-either p8 'reuse-waiver 'reuseWaiver ""))))
  (def reuse-waiver-rows
    (if (non-empty-str? reuse-waiver)
      (list (list subject reuse-waiver))
      '()))
  (def dup-wheel-rows
    (if (and (as-bool (slot-either p8 'duplicate-primitive-introduced? 'duplicatePrimitiveIntroduced #f))
             (not (non-empty-str? reuse-waiver)))
      (list (list subject "duplicate-canonical-primitive-without-waiver"))
      '()))

  ;; P9: Anti-AI Defensive Programming Audit (Reuses DE `defensive-governance` G2!)
  (def p9 (slot-either dossier 'anti-ai-defense 'p9 (.o)))
  (def g2-sub (slot-either p9 'g2-submission 'g2Submission #f))
  (def g2-sub-malformed? (and g2-sub (not (object? g2-sub))))
  (def g2-eval
    (if (object? g2-sub)
      (audit-agent-defensive-submission g2-sub)
      #f))
  (def g2-sub-violations
    (if (and g2-eval (not (.get g2-eval passed?)))
      (map (lambda (f)
             (list subject
                   (string-append "g2:" (tok->str (car f)) ":" (tok->str (cadr f)))))
           (.get g2-eval findings))
      '()))
  (def g2-finding-cnt-pair (strict-nonneg-int-or-default p9 'g2-finding-count 'g2FindingCount 0))
  (def g2-finding-cnt (car g2-finding-cnt-pair))
  (def g2-finding-cnt-ok? (cdr g2-finding-cnt-pair))
  (def explicit-p9-violations
    (append
      (if g2-sub-malformed?
        (list (list subject "malformed-g2-submission"))
        '())
      (if (not g2-finding-cnt-ok?)
        (list (list subject "invalid-g2-finding-count"))
        '())
      (if (as-bool (slot-either p9 'silent-swallow? 'silentSwallow #f))
        (list (list subject "silent-exception-swallow"))
        '())
      (if (as-bool (slot-either p9 'fake-retry? 'fakeRetry #f))
        (list (list subject "fake-or-blind-retry"))
        '())
      (if (as-bool (slot-either p9 'redundant-lock-wrapper? 'redundantLockWrapper #f))
        (list (list subject "redundant-lock-wrapper"))
        '())
      (if (as-bool (slot-either p9 'dead-code-left? 'deadCodeLeft #f))
        (list (list subject "dead-code-retained"))
        '())
      (if (as-bool (slot-either p9 'rfc-exception-drift? 'rfcExceptionDrift #f))
        (list (list subject "rfc-exception-semantics-drift"))
        '())
      (if (as-bool (slot-either p9 'prose-only-claim? 'proseOnlyClaim #f))
        (list (list subject "prose-only-self-certification"))
        '())
      (if (> g2-finding-cnt 0)
        (list (list subject "nonzero-g2-audit-findings"))
        '())))
  (def defensive-viol-rows (append g2-sub-violations explicit-p9-violations))
  (def defensive-clean-rows
    (let* ((raw-clean (slot-either p9 'g2-audit-clean? 'g2AuditClean '.__missing__))
           (explicit-false? (and (not (eq? raw-clean '.__missing__))
                                 (not (as-bool raw-clean #f))))
           (declared-clean? (and (not (eq? raw-clean '.__missing__))
                                 (as-bool raw-clean #f)))
           (sub-clean? (and g2-eval (.get g2-eval passed?))))
      (if (and (not explicit-false?)
               (or declared-clean? sub-clean?)
               (null? defensive-viol-rows))
        (list (list subject))
        '())))

  (def res
    (run-nine-pillar-ascent
      (list
        (cons 'subject_factor factor-rows)
        (cons 'pillar_trigger +default-pillar-trigger-rows+)
        (cons 'adv_pressure_ok adv-pressure-ok-rows)
        (cons 'adv_live_red_green adv-live-red-green-rows)
        (cons 'adv_whitebox_coupling adv-whitebox-rows)
        (cons 'leverage_structural_root leverage-ok-rows)
        (cons 'meas_baseline_untouched meas-untouched-rows)
        (cons 'meas_build_flags_matched meas-flags-rows)
        (cons 'meas_rounds_sufficient meas-rounds-rows)
        (cons 'meas_robust_stat meas-stat-rows)
        (cons 'meas_all_points_reported meas-points-rows)
        (cons 'hardcode_violation hardcode-rows)
        (cons 'sibling_defect_found sibling-found-rows)
        (cons 'sibling_repo_wide_swept sibling-swept-rows)
        (cons 'sibling_unremediated_gap sibling-gap-rows)
        (cons 'native_primitive_bound native-prim-rows)
        (cons 'native_semantic_violation native-viol-rows)
        (cons 'formal_safety_proved formal-safety-rows)
        (cons 'formal_liveness_proved formal-liveness-rows)
        (cons 'formal_bidirectional_binding formal-bind-rows)
        (cons 'canonical_primitive_reused reuse-prim-rows)
        (cons 'reuse_waiver_justified reuse-waiver-rows)
        (cons 'duplicate_wheel_violation dup-wheel-rows)
        (cons 'defensive_audit_clean defensive-clean-rows)
        (cons 'defensive_violation defensive-viol-rows))))
  (def rows-of (.get res rows-of))
  (def pr-findings (rows-of 'pr_finding))
  (def active-pillars
    (delete-duplicates/hash
      (map cadr (rows-of 'pillar_required))))
  (def schema-errors
    (if (non-empty-str? subject-raw) '() '("nine-pillar dossier missing non-empty `subject`")))
  (def admitted?
    (and (null? schema-errors)
         (null? pr-findings)
         (pair? (rows-of 'nine_pillar_admitted))))
  (.o bind-these: #f
      schema: "deterministic-engineering.nine-pillar-closure.v1"
      subject: subject
      admitted?: admitted?
      action-authorized?: #f
      schema-errors: schema-errors
      active-factors: effective-factors
      active-pillars: active-pillars
      pr-findings: pr-findings
      formal-model-id: (.get eff-config formal-model-id)))

;; ── Context-System Structured Org Projection (Zero I/O) ──────────────────────

(def (active-pillar-specs-for-factors factors) => :list
  (def eff (delete-duplicates/hash (cons "always" (normalize-str-list factors))))
  (filter
    (lambda (spec)
      (let loop ((fs (.get spec applies-to-factors)))
        (cond
         ((null? fs) #f)
         ((member (car fs) eff) #t)
         (else (loop (cdr fs))))))
    NinePillarCatalog))

;; Projects a trimmed, Zone-1 KV-Prefix-friendly Org subtree for `context-system`
;; containing ONLY the pillars activated by `factors`.
(def (project-nine-pillar-context-org
      factors
      subject: (subject "workspace-change"))
  (def specs (active-pillar-specs-for-factors factors))
  (def eff (delete-duplicates/hash (cons "always" (normalize-str-list factors))))
  (def header
    (list
      (string-append "* Nine-Pillar Verification Contract (" (tok->str subject) ")")
      ":PROPERTIES:"
      ":SCHEMA: deterministic-engineering.nine-pillar-context-org.v1"
      (string-append ":ACTIVE_FACTORS: " (string-join eff " "))
      (string-append ":ACTIVE_RULES: " (string-join (map (lambda (s) (.get s rule-id)) specs) " "))
      ":END:"
      ""))
  (def sections
    (append-map
      (lambda (spec)
        (list
          (string-append "** " (.get spec rule-id) " " (.get spec zh-title) " (" (.get spec title) ")")
          ":PROPERTIES:"
          (string-append ":CUSTOM_ID: " (.get spec rule-id))
          (string-append ":PILLAR_ID: " (.get spec pillar-id))
          (string-append ":ORG_ANCHOR: " (.get spec org-anchor))
          (string-append ":REQUIRED_WITNESS: " (.get spec required-witness))
          (string-append ":REFUSAL_CONDITION: " (.get spec refusal-condition))
          ":END:"
          (.get spec context-directive)
          ""))
      specs))
  (string-join (append header sections) "\n"))

;; Renders an adjudicated dossier + ASCENT closure result into a verifiable Org report.
(def (dossier->org-report dossier (eval-result #f)) => :string
  (def res (or eval-result (evaluate-nine-pillar-closure dossier)))
  (def active (.get res active-pillars))
  (def findings (.get res pr-findings))
  (def summary-map (slot-either dossier 'pillar-summaries 'pillarSummaries '()))
  (def (rule-findings (rid : :string)) => :list
    (filter (lambda (row) (equal? (car row) rid)) findings))
  (def header
    (list
      (string-append "* Engineering Nine-Pillar Closure Report: " (.get res subject))
      ":PROPERTIES:"
      (string-append ":SCHEMA: " (.get res schema))
      (string-append ":VERDICT: " (if (.get res admitted?) "ADMITTED" "REFUSED"))
      (string-append ":ACTIVE_PILLARS: " (string-join active " "))
      (string-append ":FINDING_COUNT: " (number->string (length findings)))
      (string-append ":FORMAL_MODEL: " (.get res formal-model-id))
      ":END:"
      ""))
  (def rows
    (filter-map
      (lambda (spec)
        (let ((rid (.get spec rule-id)))
          (and (member rid active)
               (let* ((rfs (rule-findings rid))
                      (status (if (null? rfs) "PASS" "REFUSED"))
                      (note (str-trim-ws (tok->str (slot-or-ref summary-map rid ""))))
                      (detail
                       (cond
                        ((pair? rfs)
                         (string-append "Refused: " (string-join (map caddr rfs) ", ")))
                        ((non-empty-str? note) note)
                        (else (.get spec required-witness)))))
                 (string-append "- *" (.get spec zh-title) "* (=" rid "= / " status "): " detail)))))
      NinePillarCatalog))
  (string-join (append header rows) "\n"))

;; Composable wrapper over `project-de-monitoring-from-yuanxu-intent` adding
;; nine-pillar factors, obligations, and trimmed Org context for `lambda-aitia`.
(def (derive-nine-pillar-factors-from-monitoring proj extra-factors)
  (def tags (normalize-str-list (.get proj active-tags)))
  (def mods (normalize-str-list (.get proj enabled-modules)))
  (def joined (string-downcase (string-join (append tags mods) " ")))
  (def inferred
    (append
      '("always")
      (if (or (string-contains joined "concurrency")
              (string-contains joined "security")
              (string-contains joined "threat")
              (string-contains joined "protocol")
              (string-contains joined "defense"))
        '("concurrency-or-protocol" "security-boundary")
        '())
      (if (or (string-contains joined "perf")
              (string-contains joined "backpressure")
              (string-contains joined "search")
              (string-contains joined "budget"))
        '("perf-critical")
        '())
      (normalize-str-list extra-factors)))
  (delete-duplicates/hash inferred))

(def (enrich-monitoring-with-nine-pillars
      base-monitoring
      target-repo: (target-repo "external-repo")
      extra-factors: (extra-factors '()))
  (if (and (object? base-monitoring)
           (.slot? base-monitoring 'yuanxu-valid?)
           (not (.get base-monitoring yuanxu-valid?)))
    (.o bind-these: #f
        monitoring: base-monitoring
        nine-pillar-factors: '()
        nine-pillar-rules: '()
        nine-pillar-obligations: '()
        nine-pillar-org-context: ""
        action-authorized?: #f)
    (let* ((factors (derive-nine-pillar-factors-from-monitoring base-monitoring extra-factors))
           (active-specs (active-pillar-specs-for-factors factors))
           (context-org (project-nine-pillar-context-org factors subject: target-repo)))
      (.o bind-these: #f
          monitoring: base-monitoring
          nine-pillar-factors: factors
          nine-pillar-rules: (map (lambda (s) (.get s rule-id)) active-specs)
          nine-pillar-obligations: (map (lambda (s) (.get s context-directive)) active-specs)
          nine-pillar-org-context: context-org
          action-authorized?: #f))))

;; ── Pure Zero-I/O Org Parser for Bidirectional Org <-> Scheme Static Gate ────

(def (parse-nine-pillars-org-bindings org-text)
  (def lines (if (string? org-text) (string-split org-text #\newline) '()))
  (let loop ((ls lines) (cur-id #f) (acc '()))
    (if (null? ls)
      (reverse acc)
      (let ((trimmed (str-trim-ws (car ls))))
        (cond
         ((or (equal? trimmed ":END:")
              (string-prefix? "*" trimmed))
          (loop (cdr ls) #f acc))
         ((string-prefix? ":CUSTOM_ID:" trimmed)
          (let ((val (str-trim-ws (substring trimmed 11 (string-length trimmed)))))
            (loop (cdr ls)
                  (if (string-prefix? "PR" val) val #f)
                  acc)))
         ((and cur-id (string-prefix? ":PILLAR_ID:" trimmed))
          (let ((pid (str-trim-ws (substring trimmed 11 (string-length trimmed)))))
            (loop (cdr ls) #f (if (non-empty-str? pid) (cons (cons cur-id pid) acc) acc))))
         (else
          (loop (cdr ls) cur-id acc)))))))
