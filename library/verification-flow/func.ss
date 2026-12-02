;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Deep, small, reusable pure abstractions for `library/verification-flow` (10.154).
;;; Centralizes Fun-Flow external-step composition, receipt-tree projection,
;;; generic ASCENT program execution, and immutable fact/alist combinators so
;;; `methods.ss`, `syntax.ss`, `rules.ss`, and downstream runners stay concise.
;;; Zero I/O, zero subprocess execution.
(import
  :clan/poo/object
  (only-in :clan/poo/type validate element?)
  (only-in :std/list/list delete-duplicates/hash)
  :gerbil-ascent/program/session
  (only-in :gerbil-ascent/rules/declaration rule-module-bindings)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           Fun
           AdapterResult
           adapter-result?
           adapter-result-status
           adapter-result-value
           adapter-result-error
           receipt?
           receipt-task
           receipt-kind
           receipt-output
           receipt-children
           external-flow
           flow-arr
           flow-then)
  "attestation.ss"
  "types.ss")
(export
  sym->str
  copy-fact
  alist-ref
  alist-replace
  canonicalize-repo-relative-path
  filter-governance-sources-for-subject
  filter-ai-governance-sources-for-subject
  canonical-witness-signing-payload
  canonical-report-signing-payload
  canonical-fleet-signing-payload
  compute-expired-steps
  trust-store-key-admitted?
  safe-relative-child-path?
  partition-parallel-frontier-waves
  changed-files->affected-frontier
  flow-of
  run-ascent-program
  adapter-result->raw-receipt
  receipt-tree->evidence-records
  make-step-admitter
  make-external-admit-flow)

;; ── Canonical fact & immutable alist combinators ──

(def (copy-fact value)
  (cond
   ((string? value) (string-copy value))
   ((pair? value) (cons (copy-fact (car value)) (copy-fact (cdr value))))
   ((null? value) '())
   (else (error "unsupported governance fact cell" value))))

(def (alist-ref alist key (default #f))
  (let ((hit (and (list? alist) (assoc key alist))))
    (if hit (cdr hit) default)))

(def (alist-replace (alist : :list) key new-val) => :list
  (map (lambda (entry) (if (equal? (car entry) key) (cons key new-val) entry))
       alist))

;; `canonicalize-repo-relative-path` is defined once in `attestation.ss` and re-exported here (zero duplication).

;; Pure multi-subject slicer: restricts a repository-wide SysML v2 governance
;; source alist to a single subject's obligations, steps, DAG edges, and premises.
(def (filter-governance-sources-for-subject (gov-sources : :list) subject-id) => :list
  (def sid (sym->str subject-id))
  (def steps (filter (lambda (r) (equal? (cadr r) sid)) (alist-ref gov-sources 'flow_step '())))
  (def step-names (map car steps))
  (def (in-steps? (s : :string)) => :boolean (if (member s step-names) #t #f))
  (list
    (cons 'subject_obligation
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref gov-sources 'subject_obligation '())))
    (cons 'subject_factor
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref gov-sources 'subject_factor '())))
    (cons 'method_allows_claim (alist-ref gov-sources 'method_allows_claim '()))
    (cons 'flow_step steps)
    (cons 'flow_dag_edge
          (filter (lambda (r) (and (in-steps? (car r)) (in-steps? (cadr r))))
                  (alist-ref gov-sources 'flow_dag_edge '())))
    (cons 'step_produces
          (filter (lambda (r) (in-steps? (car r))) (alist-ref gov-sources 'step_produces '())))
    (cons 'step_consumes
          (filter (lambda (r) (in-steps? (car r))) (alist-ref gov-sources 'step_consumes '())))
    (cons 'step_requires_premise
          (filter (lambda (r) (in-steps? (car r))) (alist-ref gov-sources 'step_requires_premise '())))
    (cons 'step_supports_premise
          (filter (lambda (r) (in-steps? (car r))) (alist-ref gov-sources 'step_supports_premise '())))
    (cons 'correspondence_bridge (alist-ref gov-sources 'correspondence_bridge '()))
    (cons 'stateful_quint_step
          (filter (lambda (r) (in-steps? (car r))) (alist-ref gov-sources 'stateful_quint_step '())))
    (cons 'step_countermodel
          (filter (lambda (r) (in-steps? (car r))) (alist-ref gov-sources 'step_countermodel '())))
    (cons 'declared_os_containment
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref gov-sources 'declared_os_containment '())))))

;; Pure multi-subject slicer for Phase 4 AI Security Governance sources (AR01-AR05).
(def (filter-ai-governance-sources-for-subject (ai-sources : :list) subject-id) => :list
  (def sid (sym->str subject-id))
  (def steps (filter (lambda (r) (equal? (cadr r) sid)) (alist-ref ai-sources 'flow_step '())))
  (def step-names (map car steps))
  (def (in-steps? (s : :string)) => :boolean (if (member s step-names) #t #f))
  (list
    (cons 'subject_factor
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref ai-sources 'subject_factor '())))
    (cons 'method_allows_claim (alist-ref ai-sources 'method_allows_claim '()))
    (cons 'authorized_role_binding (alist-ref ai-sources 'authorized_role_binding '()))
    (cons 'flow_step steps)
    (cons 'step_countermodel
          (filter (lambda (r) (in-steps? (car r))) (alist-ref ai-sources 'step_countermodel '())))
    (cons 'declared_ai_control
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref ai-sources 'declared_ai_control '())))
    (cons 'declared_role_binding
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref ai-sources 'declared_role_binding '())))
    (cons 'ai_patch_touches_dep
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref ai-sources 'ai_patch_touches_dep '())))
    (cons 'step_security_dep
          (filter (lambda (r) (in-steps? (car r))) (alist-ref ai-sources 'step_security_dep '())))
    (cons 'ai_claimed_proof_reuse
          (filter (lambda (r) (equal? (car r) sid)) (alist-ref ai-sources 'ai_claimed_proof_reuse '())))))

;; ── Injection-proof canonical payload framing for Ed25519 cache & report attestation ──

;; Pure TTL evaluator for IR08: given `((step . issued-epoch) ...)` alist, `now-epoch`,
;; and `ttl-seconds` (or #f when TTL disabled), returns list of expired step-name strings
;; (also rejects future-dated timestamps where issued-epoch > now-epoch).
(def (compute-expired-steps (issued-alist : :list) now-epoch ttl-seconds)
  (cond
   ((not ttl-seconds) '())
   ((not (and (exact-integer? ttl-seconds) (>= ttl-seconds 0)))
    (error "compute-expired-steps: ttl-seconds must be #f or a non-negative exact integer" ttl-seconds))
   ((not (exact-integer? now-epoch))
    (error "compute-expired-steps: now-epoch must be an exact integer when TTL is enabled" now-epoch))
   (else
    (filter-map
      (lambda (entry)
        (def st (sym->str (car entry)))
        (def issued (cdr entry))
        (and (or (not (exact-integer? issued))
                 (> issued now-epoch)
                 (> (- now-epoch issued) ttl-seconds))
             st))
      issued-alist))))

;; Pure Multi-Key Trust Store admission predicate (delegates to zero-dependency `attestation.ss`).
(def (trust-store-key-admitted? trust-store key-id)
  (and (object? trust-store)
       (trust-store-alist-key-admitted?
         (.get trust-store trusted-keys)
         (.get trust-store revoked-key-ids)
         key-id)))

;; Pure topological wave partitioner for conflict-free parallel Fun-Flow frontier execution.
;; Respects explicit `dag-edges` AND implicit Cargo/target-dir exclusivity between
;; `de-source-contract` and `de-native-oracle` steps within the same subject.
;; Returns a list of waves, where each wave is a list of step-name strings safe to run concurrently.
(def (partition-parallel-frontier-waves (steps : :list) (dag-edges : :list) (pending-names #f))
  (def all-names (map (lambda (st) (symbol->string (.get st identity))) steps))
  (unless (= (length all-names) (length (delete-duplicates/hash all-names)))
    (error "partition-parallel-frontier-waves: duplicate step identities" all-names))
  (def norm-pending (and pending-names (map sym->str pending-names)))
  (when norm-pending
    (for-each
      (lambda (p)
        (unless (member p all-names)
          (error "partition-parallel-frontier-waves: unknown pending step name" p)))
      norm-pending))
  (def active-names
    (if norm-pending
      (filter (lambda (n) (and (member n norm-pending) #t)) all-names)
      all-names))
  (def (in-active? (n : :string)) => :boolean (if (member n active-names) #t #f))
  (def family-by-name
    (map (lambda (st)
           (cons (symbol->string (.get st identity))
                 (.get (.get st family) identity)))
         steps))
  ;; Explicit DAG edges restricted to active pending steps.
  (def explicit-edges
    (filter (lambda (e) (and (in-active? (car e)) (in-active? (cadr e))))
            (map (lambda (e) (list (sym->str (car e)) (sym->str (cadr e)))) dag-edges)))
  ;; Implicit exclusivity edges: de-source-contract -> de-native-oracle (prevents Cargo lock contention).
  (def source-steps
    (filter (lambda (n) (eq? (alist-ref family-by-name n #f) 'de-source-contract)) active-names))
  (def oracle-steps
    (filter (lambda (n) (eq? (alist-ref family-by-name n #f) 'de-native-oracle)) active-names))
  (def implicit-edges
    (apply append
      (map (lambda (s) (map (lambda (o) (list s o)) oracle-steps)) source-steps)))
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
        (unless (pair? ready)
          (error "cycle detected in verification DAG frontier" remaining edges))
        (loop (filter (lambda (n) (not (member n ready))) remaining)
              (append ready done)
              (cons ready waves))))))

;; Pure static change-impact analyzer directly from SysML v2 `projected` specs + `changed-paths`.
;; Computes both direct dirty steps (whose `input-files` intersect `changed-paths`) AND
;; transitive downstream steps along `dag-edges` (matching IR03 closure) with ZERO I/O.
(def (changed-files->affected-frontier projected (changed-paths : :list)) => :list
  (def norm-changed (filter-map canonicalize-repo-relative-path changed-paths))
  (def (touches-any? (files : :list)) => :boolean
    (if (ormap (lambda (f)
                 (let ((nf (canonicalize-repo-relative-path f)))
                   (and nf (member nf norm-changed) #t)))
               files)
        #t
        #f))
  (map
    (lambda (spec)
      (def skey (string->symbol (.get spec subject-key)))
      (def sid (string->symbol (.get spec identity)))
      (def targets (.get spec targets))
      (def edges (.get spec dag-edges))
      (def direct
        (filter-map
          (lambda (ts) (and (touches-any? (.get ts input-files)) (.get ts name)))
          targets))
      ;; Fixed-point transitive closure along `dag-edges` (producer -> consumer).
      (def affected
        (let loop ((cur direct))
          (def added
            (filter-map
              (lambda (e)
                (and (member (car e) cur)
                     (not (member (cadr e) cur))
                     (cadr e)))
              edges))
          (if (null? added)
            cur
            (loop (append cur added)))))
      (def all-names (map (lambda (ts) (.get ts name)) targets))
      (def unaffected (filter (lambda (n) (not (member n affected))) all-names))
      (.o bind-these: #f
          subject-key: skey
          identity: sid
          direct-steps: direct
          affected-steps: affected
          unaffected-steps: unaffected))
    (.get projected subject-specs)))

;; Polymorphic unwrapper: extracts `.flow` from a VerificationStep or passes a Flow through.
(def (flow-of step-or-flow)
  (if (and (object? step-or-flow) (.slot? step-or-flow 'flow))
    (.get step-or-flow flow)
    step-or-flow))

;; ── Generic stratified ASCENT program runner ──

(def (run-ascent-program prog decl (label : :string) replacements)
  (def expected (.ref prog 'source-handles))
  (unless (and (list? replacements)
               (andmap (lambda (entry) (and (pair? entry) (symbol? (car entry)))) replacements)
               (= (length replacements) (length (delete-duplicates/hash (map car replacements)))))
    (error (string-append label " replacements must be a duplicate-free symbol alist")))
  (for-each
    (lambda (entry)
      (unless (memq (car entry) expected)
        (error (string-append "unknown " label " input source") (car entry))))
    replacements)
  (for-each
    (lambda (handle)
      (unless (assq handle replacements)
        (error (string-append "missing " label " input source") handle)))
    expected)
  (def prepared (map (lambda (entry) (cons (car entry) (copy-fact (cdr entry)))) replacements))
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
  (def out-bindings
    (filter (lambda (binding) (not (memq (cdr binding) expected)))
            (rule-module-bindings decl)))
  (.o bind-these: #f
      program: prog
      output-bindings: (lambda () (map (lambda (b) (cons (car b) (cdr b))) out-bindings))
      rows-of: (lambda (name) (copy-fact (native-rows name)))))

;; ── Fun-Flow runtime-boundary unwrapper, receipt collector & step combinators ──

(def (adapter-result->raw-receipt res)
  (cond
   ((element? VerificationRawReceiptType res) res)
   ((adapter-result? res)
    (def val (adapter-result-value res))
    (if (and (eq? (adapter-result-status res) 'ok)
             (element? VerificationRawReceiptType val))
      val
      ;; BUG-R35 / BUG-R54: fail closed (exit-code: 1) whenever adapter-result-status
      ;; is non-'ok (even if a stale exit-code:0 receipt is attached) OR value is malformed.
      (validate VerificationRawReceiptType
        (.o step: 'adapter-error
            exit-code: 1
            artifacts: '()
            summary: (let ((err (adapter-result-error res)))
                       (if (and (string? err) (> (string-length err) 0))
                         err
                         (string-append "missing, invalid, or non-ok VerificationRawReceiptType from adapter (status="
                                        (symbol->string (adapter-result-status res)) ")")))))))
   (else
    (error "expected AdapterResult or VerificationRawReceiptType" res))))

(def (admit-task-symbol? sym) => :boolean
  (if (and (symbol? sym)
           (let* ((s (symbol->string sym))
                  (n (string-length s)))
             (and (>= n 6) (equal? (substring s (- n 6) n) "-admit"))))
      #t
      #f))

(def (receipt-tree->evidence-records root-receipt) => :list
  (unless (receipt? root-receipt)
    (error "receipt-tree->evidence-records expects a Fun-Flow receipt" root-receipt))
  (def acc '())
  (let walk ((node root-receipt))
    (when (and (eq? (receipt-kind node) 'pure)
               (admit-task-symbol? (receipt-task node))
               (element? VerificationEvidenceRecordType (receipt-output node)))
      (set! acc (cons (receipt-output node) acc)))
    (for-each walk (receipt-children node)))
  (reverse acc))

(def (make-step-admitter (obl-id : :symbol) (method-id : :symbol) (ck-id : :symbol))
  (lambda (receipt-or-adapter)
    (def raw (adapter-result->raw-receipt receipt-or-adapter))
    (validate VerificationEvidenceRecordType
      (.o step: (.get raw step)
          obligation: obl-id
          method: method-id
          claim-kind: ck-id
          outcome: (if (= (.get raw exit-code) 0) 'pass 'fail)
          detail: (.get raw summary)))))

(def (make-external-admit-flow (step-id : :symbol) (op : :symbol) (payload : :list) in-contract out-contract (admit-proc : :procedure))
  (flow-then step-id
    (external-flow step-id op payload (Fun AdapterResult <- in-contract))
    (flow-arr (string->symbol (string-append (symbol->string step-id) "-admit"))
              (Fun out-contract <- AdapterResult)
              (lambda (res) (admit-proc (adapter-result->raw-receipt res))))))
