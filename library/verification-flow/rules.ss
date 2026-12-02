;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure ASCENT session evaluators and fact adapters for Multi-Method Verification (10.154).
;;; Delegates pure Datalog rules to `ascent-rules.ss`, SysML v2 projection to
;;; `sysml-projection.ss`, and generic session/fact combinators to `func.ss`. Zero I/O.
(import
  :clan/poo/object
  :std/list/list
  (only-in :std/string/misc string-trim)
  "attestation.ss"
  "func.ss"
  "ascent-rules.ss"
  "sysml-projection.ss")
(export
  MultiMethodGovernanceDeclaration
  MultiMethodGovernanceProgram
  make-multi-method-governance-program
  reason-multi-method-governance
  VerificationEvidenceAdmissionDeclaration
  VerificationEvidenceAdmissionProgram
  make-verification-evidence-admission-program
  reason-verification-evidence-admission
  IncrementalReuseDeclaration
  IncrementalReuseProgram
  make-incremental-reuse-program
  reason-incremental-reuse
  AiSecurityGovernanceDeclaration
  AiSecurityGovernanceProgram
  make-ai-security-governance-program
  reason-ai-security-governance
  evaluate-ai-patch-admission
  governance-core-path?
  evaluate-ai-changeset-admission
  project-ai-security-posture
  build-incremental-reuse-sources
  reuse-result->plan
  governance+evidence->admission-sources
  default-method-allows-claim-rows
  default-authorized-role-binding-rows
  subject->governance-sources
  sysml-api-json->governance-facts)

(def (reason-multi-method-governance replacements)
  (run-ascent-program MultiMethodGovernanceProgram
                      MultiMethodGovernanceDeclaration
                      "multi-method governance"
                      replacements))

(def (reason-verification-evidence-admission replacements)
  (run-ascent-program VerificationEvidenceAdmissionProgram
                      VerificationEvidenceAdmissionDeclaration
                      "evidence admission"
                      replacements))

(def (reason-incremental-reuse replacements)
  (run-ascent-program IncrementalReuseProgram
                      IncrementalReuseDeclaration
                      "incremental cache reuse"
                      replacements))

(def (reason-ai-security-governance replacements)
  (run-ascent-program AiSecurityGovernanceProgram
                      AiSecurityGovernanceDeclaration
                      "ai security governance"
                      replacements))

;; Pure AI-SE Deterministic Change-Admission & Proof-Transport Gate (10.154).
;; Given a live SysML v2 projection, target subject identity, files modified by
;; an AI patch, optional touched semantic dependency keys, step security deps,
;; claimed proof-reuse steps, and optional runtime role bindings, evaluates:
;;  1. Static change-impact frontier (`changed-files->affected-frontier`),
;;  2. Phase 4 ASCENT AI Security & AI-SE Governance (`AR01`-`AR05`) with
;;     `ai-authored-change` factor injected for the target subject,
;;  3. Whether human Step-Up approval is required (`ai-mutates-host-or-governance`
;;     or any affected step / security-dependency touch).
;; Zero I/O, fail-closed: `reusable-steps` is empty whenever `admitted?` is #f.
(def (evaluate-ai-patch-admission
       projected
       subject-id
       changed-files
       touched-dep-rows: (touched-dep-rows '())
       step-security-dep-rows: (step-security-dep-rows '())
       claimed-reuse-steps: (claimed-reuse-steps '())
       extra-role-bindings: (extra-role-bindings '())
       extra-flow-steps: (extra-flow-steps '()))
  (def sid (sym->str subject-id))
  (def safe-changed-files (if (list? changed-files) changed-files '()))
  (def hostile-paths
    (if (list? changed-files)
      (filter (lambda (p) (not (canonicalize-repo-relative-path p))) changed-files)
      (list changed-files)))
  (def impacts (changed-files->affected-frontier projected safe-changed-files))
  (def matching-impacts
    (filter (lambda (imp) (equal? (sym->str (.get imp identity)) sid)) impacts))
  (def affected-steps
    (if (pair? matching-impacts) (.get (car matching-impacts) affected-steps) '()))
  (def unaffected-steps
    (if (pair? matching-impacts) (.get (car matching-impacts) unaffected-steps) '()))
  (def base-ai (filter-ai-governance-sources-for-subject (.get projected ai-governance-sources) sid))
  (def base-factors (alist-ref base-ai 'subject_factor '()))
  (def factors-with-ai
    (if (member (list sid "ai-authored-change") base-factors)
      base-factors
      (cons (list sid "ai-authored-change") base-factors)))
  (def norm-extra-steps (map (lambda (r) (map sym->str r)) extra-flow-steps))
  (def norm-extra-roles (map (lambda (r) (map sym->str r)) extra-role-bindings))
  (def norm-touched-deps (map (lambda (r) (map sym->str r)) touched-dep-rows))
  (def norm-step-sec-deps (map (lambda (r) (map sym->str r)) step-security-dep-rows))
  (def merged-steps (append norm-extra-steps (alist-ref base-ai 'flow_step '())))
  (def merged-roles (append norm-extra-roles (alist-ref base-ai 'declared_role_binding '())))
  (def reuse-rows (map (lambda (st) (list sid (sym->str st))) claimed-reuse-steps))
  (def eval-sources
    (alist-replace
      (alist-replace
        (alist-replace
          (alist-replace
            (alist-replace
              (alist-replace base-ai 'subject_factor factors-with-ai)
              'flow_step merged-steps)
            'declared_role_binding merged-roles)
          'ai_patch_touches_dep norm-touched-deps)
        'step_security_dep norm-step-sec-deps)
      'ai_claimed_proof_reuse reuse-rows))
  (def ar-res (reason-ai-security-governance eval-sources))
  (def findings ((.ref ar-res 'rows-of) 'ar_finding))
  (def admitted-rows ((.ref ar-res 'rows-of) 'ai_governance_admitted))
  (def admitted? (and (null? hostile-paths) (null? findings) (and (member (list sid) admitted-rows) #t)))
  (def mutates-host?
    (and (member (list sid "ai-mutates-host-or-governance") factors-with-ai) #t))
  (def touches-sec-dep?
    (and (ormap (lambda (td)
                  (and (list? td)
                       (= (length td) 3)
                       (equal? (car td) sid)
                       (member (list (cadr td) (caddr td)) norm-step-sec-deps)
                       #t))
                norm-touched-deps)
         #t))
  (def requires-human-stepup?
    (or (pair? hostile-paths) mutates-host? touches-sec-dep? (not admitted?)))
  (.o bind-these: #f
      subject-id: sid
      admitted?: admitted?
      hostile-paths: hostile-paths
      ar-findings: findings
      ar-result: ar-res
      affected-steps: affected-steps
      reusable-steps: (if admitted? unaffected-steps '())
      requires-human-stepup?: requires-human-stepup?))

;; Pure AI Self-Modification Guard predicate:
;; Delegates canonicalization & matching directly to shared leaf `attestation.ss`
;; (`governance-core-path-match?`), taking the Band-5 monotonic union of SysML v2
;; `governance-core-guard` with the built-in governance floor so a tampered guard
;; can extend protected surfaces but can NEVER remove built-in core paths.
(def (governance-core-path? raw-path (guard #f)) => :boolean
  (let* ((extra-exact
           (if (and (object? guard) (.slot? guard 'exact-paths)
                    (list? (.get guard exact-paths)))
             (.get guard exact-paths)
             '()))
         (extra-prefixes
           (if (and (object? guard) (.slot? guard 'path-prefixes)
                    (list? (.get guard path-prefixes)))
             (.get guard path-prefixes)
             '()))
         (exact-paths (append extra-exact +fallback-governance-core-exact-paths+))
         (path-prefixes (append extra-prefixes +fallback-governance-core-path-prefixes+)))
    (if (governance-core-path-match? raw-path exact-paths path-prefixes) #t #f)))

;; Pure Multi-Subject AI-SE Change-Set Admission Gate (10.154):
;; Automatically slices a changed-file set across ALL SysML v2 subjects, fails closed on
;; any hostile/escaping/absolute/NUL path, runs `evaluate-ai-patch-admission` on every
;; affected subject (AND any subject targeted by `extra-role-bindings` or `extra-flow-steps`),
;; enforces the SysML-projected AI Self-Modification Guard (`touched-governance-core?` ->
;; mandatory human Step-Up), and returns an aggregated fail-closed verdict. Zero I/O.
(def (evaluate-ai-changeset-admission
       projected
       changed-files
       extra-role-bindings: (extra-role-bindings '())
       extra-flow-steps: (extra-flow-steps '()))
  (def guard (and (object? projected) (.slot? projected 'governance-core-guard)
                  (.get projected governance-core-guard)))
  (def safe-changed-files (if (list? changed-files) changed-files '()))
  (def hostile-paths
    (if (list? changed-files)
      (filter (lambda (p) (not (canonicalize-repo-relative-path p))) changed-files)
      (list changed-files)))
  (def touched-gov-core?
    (and (ormap (lambda (p) (governance-core-path? p guard)) safe-changed-files) #t))
  (def impacts (changed-files->affected-frontier projected safe-changed-files))
  (def extra-sids
    (append (map (lambda (r) (sym->str (car r))) extra-role-bindings)
            (map (lambda (r) (sym->str (cadr r))) extra-flow-steps)))
  (def known-sids (map (lambda (imp) (sym->str (.get imp identity))) impacts))
  (def unknown-extra-sids
    (let loop ((xs extra-sids) (acc '()))
      (cond
       ((null? xs) (reverse acc))
       ((or (member (car xs) known-sids) (member (car xs) acc))
        (loop (cdr xs) acc))
       (else (loop (cdr xs) (cons (car xs) acc))))))
  (def affected-impacts
    (filter (lambda (imp)
              (or (pair? (.get imp affected-steps))
                  (and (member (sym->str (.get imp identity)) extra-sids) #t)))
            impacts))
  (def eval-subject-verdict
    (lambda (skey sid)
      (def sub-roles (filter (lambda (r) (equal? (sym->str (car r)) sid)) extra-role-bindings))
      (def sub-steps (filter (lambda (r) (equal? (sym->str (cadr r)) sid)) extra-flow-steps))
      (def v
        (evaluate-ai-patch-admission
          projected sid changed-files
          extra-role-bindings: sub-roles
          extra-flow-steps: sub-steps))
      (.o bind-these: #f
          subject-key: skey
          subject-id: sid
          admitted?: (.get v admitted?)
          ar-findings: (.get v ar-findings)
          affected-steps: (.get v affected-steps)
          reusable-steps: (.get v reusable-steps)
          requires-human-stepup?: (.get v requires-human-stepup?))))
  (def subject-verdicts
    (append
      (map (lambda (imp)
             (eval-subject-verdict
               (sym->str (.get imp subject-key))
               (sym->str (.get imp identity))))
           affected-impacts)
      (map (lambda (sid) (eval-subject-verdict sid sid))
           unknown-extra-sids)))
  (def all-admitted?
    (and (null? hostile-paths)
         (andmap (lambda (sv) (.get sv admitted?)) subject-verdicts)))
  (def any-stepup?
    (or (pair? hostile-paths)
        touched-gov-core?
        (not all-admitted?)
        (and (ormap (lambda (sv) (.get sv requires-human-stepup?)) subject-verdicts) #t)))
  (def total-affected
    (apply + (map (lambda (sv) (length (.get sv affected-steps))) subject-verdicts)))
  (def total-reusable
    (if all-admitted?
      (apply + (map (lambda (sv) (length (.get sv reusable-steps))) subject-verdicts))
      0))
  (.o bind-these: #f
      admitted?: all-admitted?
      hostile-paths: hostile-paths
      touched-governance-core?: touched-gov-core?
      requires-human-stepup?: any-stepup?
      changed-files: changed-files
      subject-verdicts: subject-verdicts
      total-affected-steps: total-affected
      total-reusable-steps: total-reusable))

;; Pure AI Security Posture & Threat-Domain Coverage Matrix Aggregator (10.154):
;; Projects ALL SysML v2 subjects through ASCENT AR01-AR05 and computes live
;; domain coverage, engine/countermodel/LeanPoo theorem counts, and human Step-Up
;; escalation surfaces. Zero I/O.
(def (identity->threat-domain sid) => :string
  (def parts (string-split (sym->str sid) #\.))
  (cond
   ((and (pair? parts) (equal? (car parts) "threat") (pair? (cdr parts)))
    (string-append "threat." (cadr parts)))
   ((and (pair? parts) (equal? (car parts) "engineering"))
    "engineering")
   (else "other")))

(def (csv-item-count raw) => :fixnum
  (if (and (string? raw) (> (string-length raw) 0))
    (length (filter (lambda (x) (> (string-length x) 0))
                    (map string-trim
                         (string-split raw #\,))))
    0))

(def (project-ai-security-posture projected)
  (def specs (.get projected subject-specs))
  (def ai-res (reason-ai-security-governance (.get projected ai-governance-sources)))
  (def ar-findings ((.ref ai-res 'rows-of) 'ar_finding))
  (def admitted-rows ((.ref ai-res 'rows-of) 'ai_governance_admitted))
  (def domain-counts '())
  (def (bump-domain! (d : :string))
    (let ((cell (assoc d domain-counts)))
      (if cell
        (set-cdr! cell (+ (cdr cell) 1))
        (set! domain-counts (cons (cons d 1) domain-counts)))))
  (def total-engines 0)
  (def total-countermodels 0)
  (def total-lean-theorems 0)
  (def ai-subject-count 0)
  (def eng-subject-count 0)
  (def stepup-keys '())
  (def subject-summaries
    (map (lambda (spec)
           (def skey (sym->str (.get spec subject-key)))
           (def sid (sym->str (.get spec identity)))
           (def dom (identity->threat-domain sid))
           (def targets (.get spec targets))
           (def facs (.get spec factors))
           (def ctrls (.get spec ai-controls))
           (def eng-n (length targets))
           (def cm-n
             (apply + (map (lambda (t) (length (.get t countermodels))) targets)))
           (def lean-n
             (apply +
                    (map (lambda (t)
                           (let ((p (assoc "theorems" (.get t attrs))))
                             (if (pair? p) (csv-item-count (cdr p)) 0)))
                         targets)))
           (def stepup?
             (and (member "ai-mutates-host-or-governance" facs) #t))
           (def admitted?
             (and (member (list sid) admitted-rows) #t))
           (bump-domain! dom)
           (set! total-engines (+ total-engines eng-n))
           (set! total-countermodels (+ total-countermodels cm-n))
           (set! total-lean-theorems (+ total-lean-theorems lean-n))
           (if (equal? dom "engineering")
             (set! eng-subject-count (+ eng-subject-count 1))
             (set! ai-subject-count (+ ai-subject-count 1)))
           (when stepup?
             (set! stepup-keys (cons skey stepup-keys)))
           (.o bind-these: #f
               subject-key: skey
               subject-id: sid
               domain: dom
               engine-count: eng-n
               countermodel-count: cm-n
               lean-theorem-count: lean-n
               ai-controls: ctrls
               requires-human-stepup?: stepup?
               admitted?: admitted?))
         specs))
  (def all-admitted?
    (and (null? ar-findings)
         (= (length admitted-rows) (length specs))
         (andmap (lambda (s) (.get s admitted?)) subject-summaries)))
  (.o bind-these: #f
      all-admitted?: all-admitted?
      total-subjects: (length specs)
      engineering-subjects: eng-subject-count
      ai-security-subjects: ai-subject-count
      total-engines: total-engines
      total-countermodels: total-countermodels
      total-lean-theorems: total-lean-theorems
      ar-findings-count: (length ar-findings)
      admitted-count: (length admitted-rows)
      domains: (reverse domain-counts)
      stepup-required-subjects: (reverse stepup-keys)
      subjects: subject-summaries))

;; Pure projector assembling IR01-IR06 ASCENT sources from governance sources,
;; mutability annotations, policy flags, current input digests, cached witnesses,
;; optional live/cached toolchain fingerprints (IR05), and verified attested steps (IR06).
(def (build-incremental-reuse-sources
       (gov-sources : :list)
       (mutability-rows : :list)
       (policy-flags : :list)
       (current-input-rows : :list)
       (cached-witness-rows : :list)
       (cached-input-rows : :list)
       (current-toolchain-rows '())
       (cached-toolchain-rows '())
       (attested-steps '())
       (expired-steps '())) => :list
  (list
    (cons 'flow_step (alist-ref gov-sources 'flow_step '()))
    (cons 'flow_dag_edge (alist-ref gov-sources 'flow_dag_edge '()))
    (cons 'step_requires_premise (alist-ref gov-sources 'step_requires_premise '()))
    (cons 'step_supports_premise (alist-ref gov-sources 'step_supports_premise '()))
    (cons 'step_mutability
          (map (lambda (r) (list (sym->str (car r)) (sym->str (cadr r)))) mutability-rows))
    (cons 'reuse_policy
          (map (lambda (f) (list (sym->str f))) policy-flags))
    (cons 'step_input_digest
          (map (lambda (r) (list (sym->str (car r)) (sym->str (cadr r)) (caddr r)))
               current-input-rows))
    (cons 'cached_witness
          (map (lambda (r) (map sym->str r)) cached-witness-rows))
    (cons 'cached_witness_input
          (map (lambda (r) (list (sym->str (car r)) (sym->str (cadr r)) (caddr r)))
               cached-input-rows))
    (cons 'step_toolchain_fingerprint
          (map (lambda (r) (list (sym->str (car r)) (sym->str (cadr r))))
               current-toolchain-rows))
    (cons 'cached_witness_toolchain
          (map (lambda (r) (list (sym->str (car r)) (sym->str (cadr r))))
               cached-toolchain-rows))
    (cons 'cached_witness_attested
          (map (lambda (s) (list (sym->str s))) attested-steps))
    (cons 'cached_witness_expired
          (map (lambda (s) (list (sym->str s))) expired-steps))))

;; Pure projection of an IR01-IR04 ASCENT result into a concise planning object.
(def (reuse-result->plan reuse-res)
  (def pending-steps (map car ((.ref reuse-res 'rows-of) 'step_pending)))
  (def reusable-steps (map car ((.ref reuse-res 'rows-of) 'step_reusable)))
  (def inv-rows ((.ref reuse-res 'rows-of) 'step_invalidated))
  (.o bind-these: #f
      pending: pending-steps
      reusable: reusable-steps
      invalidations: inv-rows))

(def (flatmap-step-slot (steps : :list) (slot-fn : :procedure)) => :list
  (apply append
    (map (lambda (st)
           (def stid (symbol->string (.get st identity)))
           (map (lambda (v) (list stid (sym->str v))) (slot-fn st)))
         steps)))

;; Pure conversion from a VerificationSubject POO object to ASCENT MR01-MR06 sources.
(def (subject->governance-sources subject) => :list
  (def sid (symbol->string (.get subject identity)))
  (def steps (.get subject steps))
  (list
    (cons 'subject_obligation
          (map (lambda (row) (list sid (sym->str (car row)) (sym->str (cadr row))))
               (.get subject obligations)))
    (cons 'subject_factor
          (map (lambda (f) (list sid (sym->str f))) (.get subject factors)))
    (cons 'method_allows_claim (default-method-allows-claim-rows))
    (cons 'flow_step
          (map (lambda (st)
                 (list (symbol->string (.get st identity))
                       sid
                       (symbol->string (.get st obligation))
                       (symbol->string (.get (.get st family) identity))
                       (symbol->string (.get st claim-kind))))
               steps))
    (cons 'flow_dag_edge
          (map (lambda (e) (list (sym->str (car e)) (sym->str (cadr e))))
               (.get subject dag-edges)))
    (cons 'step_produces (flatmap-step-slot steps (lambda (st) (.get st produces))))
    (cons 'step_consumes (flatmap-step-slot steps (lambda (st) (.get st consumes))))
    (cons 'step_requires_premise (flatmap-step-slot steps (lambda (st) (.get st requires-premises))))
    (cons 'step_supports_premise (flatmap-step-slot steps (lambda (st) (.get st supports-premises))))
    (cons 'correspondence_bridge
          (map (lambda (b) (list (sym->str (car b)) (sym->str (cadr b)) (sym->str (caddr b))))
               (.get subject correspondence-bridges)))
    (cons 'stateful_quint_step
          (filter-map (lambda (st)
                        (and (.get st stateful-quint?)
                             (list (symbol->string (.get st identity)))))
                      steps))
    (cons 'step_countermodel (flatmap-step-slot steps (lambda (st) (.get st countermodels))))
    (cons 'declared_os_containment
          (map (lambda (c) (list sid (sym->str (car c)) (sym->str (cadr c))))
               (.get subject os-containment)))))

;; Pure projector combining governance sources (from SysML v2 or VerificationSubject)
;; with live VerificationEvidenceRecordType observations from Fun-Flow execution.
(def (governance+evidence->admission-sources (gov-sources : :list) (evidence-records : :list)) => :list
  (def ev-rows
    (map (lambda (ev)
           (list (sym->str (.get ev step))
                 (sym->str (.get ev obligation))
                 (sym->str (.get ev method))
                 (sym->str (.get ev claim-kind))
                 (sym->str (.get ev outcome))
                 (.get ev detail)))
         evidence-records))
  (list
    (cons 'subject_obligation (alist-ref gov-sources 'subject_obligation '()))
    (cons 'method_allows_claim (alist-ref gov-sources 'method_allows_claim '()))
    (cons 'flow_step (alist-ref gov-sources 'flow_step '()))
    (cons 'step_requires_premise (alist-ref gov-sources 'step_requires_premise '()))
    (cons 'step_supports_premise (alist-ref gov-sources 'step_supports_premise '()))
    (cons 'step_evidence ev-rows)))
