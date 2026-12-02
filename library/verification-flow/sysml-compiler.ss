;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure SysML v2 -> Fun-Flow DAG Compiler (10.154).
;;; Compiles `subject-specs` projected from OpenSysML `api-json` directly into
;;; validated `VerificationSubjectType` objects, typed depth-1 Fun-Flow DAGs,
;;; M1/M3 mutability maps, and SHA-256 input-closure tables — eliminating all
;;; hand-written per-subject Scheme step/DAG glue. Zero I/O.
(import
  :clan/poo/object
  (only-in :clan/poo/type validate)
  (only-in :std/string/misc string-trim)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           Fun
           flow-arr
           flow-then
           flow-fanout
           flow-output-contract)
  "attestation.ss"
  "types.ss"
  "objects.ss"
  "func.ss")
(export
  target-spec->payload
  subject-spec->mutability
  subject-spec->input-files
  find-sysml-subject-spec
  compile-sysml-subject-spec
  compile-sysml-subject-by-key
  sysml-projected->compiled-subjects)

(def (split-csv-s s) => :list
  (if (or (not (string? s)) (= (string-length s) 0))
    '()
    (filter (lambda (p) (> (string-length p) 0))
            (map string-trim (string-split s #\,)))))

(def (family-obj-for-id (fam-id : :symbol))
  (cond
   ((eq? fam-id 'de-quint) DeQuintTaskFamily)
   ((eq? fam-id 'de-lean-poo) DeLeanPooTaskFamily)
   ((eq? fam-id 'de-source-contract) DeSourceContractTaskFamily)
   ((eq? fam-id 'de-native-oracle) DeNativeOracleTaskFamily)
   (else (error "unknown verification method family in SysML spec" fam-id))))

(def (parse-nat-attr (attrs : :list) (key : :string) default)
  (let ((raw (alist-ref attrs key #f)))
    (if (not raw)
      default
      (let ((n (and (string? raw) (string->number (string-trim raw)))))
        (if (and (exact-integer? n) (> n 0))
          n
          (error "SysML verification attribute must be a positive exact integer" key raw))))))

(def (require-safe-sysml-path! (key : :string) raw)
  (if (or (not (string? raw)) (= (string-length (string-trim raw)) 0))
    ""
    (let ((trimmed (string-trim raw)))
      (when (char=? (string-ref trimmed 0) #\-)
        (error "SysML verification path attribute must not begin with '-'" key raw))
      (let ((canon (canonicalize-repo-relative-path trimmed)))
        (unless canon
          (error "SysML verification path attribute must be a contained repo-relative path" key raw))
        canon))))

(def (require-safe-sysml-ident! (key : :string) raw) => :string
  (if (or (not (string? raw)) (= (string-length (string-trim raw)) 0))
    ""
    (let ((trimmed (string-trim raw)))
      (unless (safe-identifier-token? trimmed)
        (error "SysML verification identifier attribute failed safe-identifier-token?" key raw))
      trimmed)))

(def (target-spec->payload tspec) => :list
  (def fam (.get tspec family))
  (def attrs (.get tspec attrs))
  (cond
   ((eq? fam 'de-quint)
    (list
      (cons 'quint-file (require-safe-sysml-path! "quintFile" (alist-ref attrs "quintFile" "")))
      (cons 'quint-main (require-safe-sysml-ident! "quintMain" (alist-ref attrs "quintMain" "")))
      (cons 'itf-subdir (require-safe-sysml-path! "itfSubdir" (alist-ref attrs "itfSubdir" "")))
      (cons 'verify? (not (equal? (alist-ref attrs "verifyMode" "apalache") "plan")))
      (cons 'n-traces (parse-nat-attr attrs "nTraces" 10))
      (cons 'max-samples (parse-nat-attr attrs "maxSamples" 30))
      (cons 'max-steps (parse-nat-attr attrs "maxSteps" 12))
      (cons 'model (require-safe-sysml-ident! "modelId" (alist-ref attrs "modelId" "")))))
   ((eq? fam 'de-lean-poo)
    (let ((thms (split-csv-s (alist-ref attrs "theorems" ""))))
      (for-each (lambda (t) (require-safe-sysml-ident! "theorems" t)) thms)
      (list
        (cons 'lake-root (require-safe-sysml-path! "lakeRoot" (alist-ref attrs "lakeRoot" "packages/lean-models")))
        (cons 'lean-module (require-safe-sysml-ident! "module" (alist-ref attrs "module" "")))
        (cons 'theorems thms))))
   ((eq? fam 'de-source-contract)
    (let ((cfiles (split-csv-s (alist-ref attrs "cbmcFiles" "")))
          (tool-str (require-safe-sysml-ident! "staticTool" (alist-ref attrs "staticTool" "clippy"))))
      (list
        (cons 'subject-dir (require-safe-sysml-path! "subjectDir" (alist-ref attrs "subjectDir" "")))
        (cons 'offline? (equal? (alist-ref attrs "offlineMode" "false") "true"))
        (cons 'cbmc-files (map (lambda (f) (require-safe-sysml-path! "cbmcFiles" f)) cfiles))
        (cons 'tool (string->symbol tool-str)))))
   ((eq? fam 'de-native-oracle)
    (let ((supps (.get tspec supports-premises))
          (mode-str (require-safe-sysml-ident! "oracleMode" (alist-ref attrs "oracleMode" "cargo-test-itf"))))
      (list
        (cons 'crate-dir (require-safe-sysml-path! "cratePath" (alist-ref attrs "cratePath" "")))
        (cons 'itf-subdir (require-safe-sysml-path! "itfSubdir" (alist-ref attrs "itfSubdir" "")))
        (cons 'oracle-mode (string->symbol mode-str))
        (cons 'premise (if (pair? supps) (string->symbol (car supps)) 'none)))))
   (else '())))

(def (compile-target-spec tspec in-contract)
  (def st-sym (string->symbol (.get tspec name)))
  (def fam-id (.get tspec family))
  (def obl-sym (.get tspec obligation))
  (def ck-sym (.get tspec claim-kind))
  (def op-sym (.get tspec operation))
  (def payload (target-spec->payload tspec))
  (validate VerificationStepType
    (.o bind-these: #f
        identity: st-sym
        family: (family-obj-for-id fam-id)
        obligation: obl-sym
        claim-kind: ck-sym
        produces: (map string->symbol (.get tspec produces))
        consumes: (map string->symbol (.get tspec consumes))
        requires-premises: (map string->symbol (.get tspec requires-premises))
        supports-premises: (map string->symbol (.get tspec supports-premises))
        stateful-quint?: (.get tspec stateful-quint?)
        countermodels: (map string->symbol (.get tspec countermodels))
        flow: (make-external-admit-flow
                st-sym op-sym payload in-contract VerificationEvidenceRecordType
                (make-step-admitter obl-sym fam-id ck-sym)))))

;; Compile an ordered list of target specs into (values compiled-steps sequential-flow),
;; starting from VerificationInputEnvelopeType and chaining via flow-then.
(def (compile-arm (arm-name : :string) (tspecs : :list))
  (unless (pair? tspecs)
    (error "cannot compile empty Fun-Flow DAG arm" arm-name))
  (def head-step (compile-target-spec (car tspecs) VerificationInputEnvelopeType))
  (def tail-steps
    (map (lambda (ts) (compile-target-spec ts VerificationEvidenceRecordType))
         (cdr tspecs)))
  (def all-steps (cons head-step tail-steps))
  (def combined-flow
    (let loop ((acc (flow-of head-step)) (rest tail-steps) (idx 1))
      (if (null? rest)
        acc
        (loop (flow-then
                (string->symbol (string-append arm-name "-seq-" (number->string idx)))
                acc
                (flow-of (car rest)))
              (cdr rest)
              (+ idx 1)))))
  (values all-steps combined-flow))

(def (find-target-spec (tspecs : :list) (name : :string))
  (let loop ((xs tspecs))
    (cond
     ((null? xs) #f)
     ((equal? (.get (car xs) name) name) (car xs))
     (else (loop (cdr xs))))))

;; Partition subject targets into 1 or 2 arms respecting ALL declared SysML v2
;; dag-edges (producer -> consumer) via topological sort, failing closed on unknown
;; endpoints or cycles while guaranteeing depth <= 1 BranchContract.
(def (partition-target-arms (tspecs : :list) (dag-edges : :list))
  ;; Fail closed on duplicate target step names before arm compilation.
  (let ((seen (make-hash-table)))
    (for-each
      (lambda (ts)
        (let ((nm (.get ts name)))
          (when (hash-get seen nm)
            (error "duplicate target step name in SysML spec" nm))
          (hash-put! seen nm #t)))
      tspecs))
  (if (pair? dag-edges)
    (let* ((edge-names
             (let loop ((es dag-edges) (acc '()))
               (if (null? es)
                 (reverse acc)
                 (let* ((e (car es))
                        (u (car e))
                        (v (cadr e)))
                   (unless (and (find-target-spec tspecs u) (find-target-spec tspecs v))
                     (error "dag-edge references unknown target step in SysML spec" e))
                   (let* ((acc1 (if (member u acc) acc (cons u acc)))
                          (acc2 (if (member v acc1) acc1 (cons v acc1))))
                     (loop (cdr es) acc2))))))
           ;; Kahn topological sort over all edge-connected targets (preserves every edge).
           (ordered-edge-names
             (let loop ((rem edge-names) (done '()))
               (if (null? rem)
                 (reverse done)
                 (let ((ready
                         (filter
                           (lambda (n)
                             (andmap (lambda (e)
                                       (or (not (equal? (cadr e) n))
                                           (and (member (car e) done) #t)))
                                     dag-edges))
                           rem)))
                   (unless (pair? ready)
                     (error "cycle detected in SysML dag-edges during Fun-Flow arm compilation" rem dag-edges))
                   (loop (filter (lambda (n) (not (member n ready))) rem)
                         (append (reverse ready) done))))))
           (left-arm (map (lambda (n) (find-target-spec tspecs n)) ordered-edge-names))
           (right-arm (filter (lambda (ts) (not (member (.get ts name) ordered-edge-names))) tspecs)))
      (values left-arm right-arm))
    (if (> (length tspecs) 1)
      (values (list (car tspecs)) (cdr tspecs))
      (values tspecs '()))))

(def (subject-spec->mutability spec) => :list
  (map (lambda (ts) (list (.get ts name) (.get ts mutability)))
       (.get spec targets)))

(def (subject-spec->input-files spec) => :list
  (map (lambda (ts) (cons (.get ts name) (.get ts input-files)))
       (.get spec targets)))

(def (find-sysml-subject-spec projected subject-key)
  (def target-str (sym->str subject-key))
  (let loop ((specs (.get projected subject-specs)))
    (cond
     ((null? specs)
      (error "unknown verification subject key in SysML v2 model"
             subject-key
             (map (lambda (sp) (.get sp subject-key)) (.get projected subject-specs))))
     ((equal? (.get (car specs) subject-key) target-str)
      (car specs))
     (else (loop (cdr specs))))))

(def (compile-sysml-subject-spec spec)
  (def skey-str (.get spec subject-key))
  (def sid-sym (string->symbol (.get spec identity)))
  (def tspecs (.get spec targets))
  (def dag-edges (.get spec dag-edges))
  (let-values (((left-specs right-specs) (partition-target-arms tspecs dag-edges)))
    (let-values (((left-steps left-flow) (compile-arm (string-append skey-str "-left") left-specs)))
      (let-values (((all-steps dag-flow)
                    (if (null? right-specs)
                      (values left-steps left-flow)
                      (let-values (((right-steps right-flow)
                                    (compile-arm (string-append skey-str "-right") right-specs)))
                        (let ((fan (flow-fanout
                                     (string->symbol (string-append skey-str "-dag-fanout"))
                                     left-flow right-flow)))
                          (values
                            (append left-steps right-steps)
                            (flow-then
                              (string->symbol (string-append skey-str "-dag"))
                              fan
                              (flow-arr
                                (string->symbol (string-append skey-str "-dag-join"))
                                (Fun VerificationEvidenceRecordType <- (flow-output-contract fan))
                                (lambda (pair-out) (car pair-out))))))))))
        (def subject-obj
          (validate VerificationSubjectType
            (.o bind-these: #f
                identity: sid-sym
                factors: (map string->symbol (.get spec factors))
                obligations: (map (lambda (ts) (list (.get ts obligation) (.get ts claim-kind))) tspecs)
                os-containment: (map (lambda (row) (list (string->symbol (car row)) (string->symbol (cadr row))))
                                     (.get spec os-containment))
                steps: all-steps
                dag-edges: (map (lambda (e) (list (string->symbol (car e)) (string->symbol (cadr e))))
                                dag-edges)
                correspondence-bridges: (map (lambda (b) (map string->symbol b))
                                             (if (.slot? spec 'correspondence-bridges)
                                               (.get spec correspondence-bridges)
                                               '()))
                dag-flow: dag-flow)))
        (.o bind-these: #f
            subject-key: (string->symbol skey-str)
            identity: sid-sym
            subject: subject-obj
            spec: spec
            mutability: (subject-spec->mutability spec)
            input-files: (subject-spec->input-files spec))))))

(def (compile-sysml-subject-by-key projected subject-key)
  (compile-sysml-subject-spec (find-sysml-subject-spec projected subject-key)))

(def (sysml-projected->compiled-subjects projected) => :list
  (def seen-keys (make-hash-table))
  (def seen-ids (make-hash-table))
  (map (lambda (spec)
         (def compiled (compile-sysml-subject-spec spec))
         (def skey (.get compiled subject-key))
         (def sid (.get compiled identity))
         (when (hash-get seen-keys skey)
           (error "duplicate subject-key in SysML projected specs" skey))
         (when (hash-get seen-ids sid)
           (error "duplicate subject identity in SysML projected specs" sid))
         (hash-put! seen-keys skey #t)
         (hash-put! seen-ids sid #t)
         (cons skey compiled))
       (.get projected subject-specs)))
