;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure SysML v2 (OpenSysML api-json) -> ASCENT fact projector (10.154).
;;; Zero filesystem I/O: consumes parsed JSON element list emitted by
;;; `sysml -convert api-json` so SysML v2 remains the single source of truth.
(import
  :clan/poo/object
  :std/list/list
  (only-in :std/string/misc string-trim)
  (only-in "attestation.ss" forbidden-sod-role-collision?)
  "objects.ss")
(export
  default-method-allows-claim-rows
  default-authorized-role-binding-rows
  sysml-api-json->governance-facts)

(def (default-method-allows-claim-rows) => :list
  (apply append
    (map (lambda (fam)
           (def m (symbol->string (.get fam identity)))
           (map (lambda (ck) (list m (symbol->string ck)))
                (.get fam claim-kinds)))
         (list DeQuintTaskFamily
               DeLeanPooTaskFamily
               DeSourceContractTaskFamily
               DeNativeOracleTaskFamily))))

(def (default-authorized-role-binding-rows) => :list
  '(("ai-agent" "ai-proposer")
    ("human-approver" "human-approver")
    ("policy-admin" "policy-admin")))

(def (split-csv s) => :list
  (if (or (not (string? s)) (= (string-length s) 0))
    '()
    (filter (lambda (part) (> (string-length part) 0))
            (map string-trim (string-split s #\,)))))

(def (ref-id obj)
  (and (hash-table? obj) (hash-get obj "@id")))

(def (first-ref-id lst)
  (and (pair? lst) (ref-id (car lst))))

(def (sysml-api-json->governance-facts elements)
  (unless (list? elements)
    (error "sysml-api-json->governance-facts expects parsed JSON element list"))
  ;; Index elements by @id, plus reverse maps for Redefinition, LiteralString values, and child PartUsages.
  (def by-id (make-hash-table))
  (def redef-target (make-hash-table))
  (def lit-by-owner (make-hash-table))
  (def children-by-owner (make-hash-table))
  (for-each
    (lambda (el)
      (when (hash-table? el)
        (let ((id (hash-get el "@id"))
              (ty (hash-get el "@type")))
          (when (string? id) (hash-put! by-id id el))
          (when (equal? ty "PartUsage")
            (let ((own (ref-id (hash-get el "owner"))))
              (when own
                (hash-put! children-by-owner own
                           (cons el (or (hash-get children-by-owner own) '()))))))
          (when (equal? ty "Redefinition")
            (let ((own (ref-id (hash-get el "owner")))
                  (gen (ref-id (hash-get el "general"))))
              (when (and own gen) (hash-put! redef-target own gen))))
          (when (equal? ty "LiteralString")
            (let ((own (ref-id (hash-get el "owner")))
                  (val (hash-get el "value")))
              (when (and own (string? val)) (hash-put! lit-by-owner own val)))))))
    elements)

  ;; Resolve AttributeUsage name (direct declaredName or redefined attribute's declaredName).
  (def (attr-name (attr-el :~ hash-table?))
    (or (hash-get attr-el "declaredName")
        (let* ((aid (hash-get attr-el "@id"))
               (gen-id (and aid (hash-get redef-target aid)))
               (gen-el (and gen-id (hash-get by-id gen-id))))
          (and gen-el (hash-get gen-el "declaredName")))))

  ;; Build owner-id -> alist of (attr-name . string-value).
  (def attrs-by-owner (make-hash-table))
  (for-each
    (lambda (el)
      (when (and (hash-table? el) (equal? (hash-get el "@type") "AttributeUsage"))
        (let ((own (ref-id (hash-get el "owner")))
              (aid (hash-get el "@id"))
              (nm (attr-name el)))
          (when (and own aid nm (hash-key? lit-by-owner aid))
            (hash-put! attrs-by-owner own
                       (cons (cons nm (hash-get lit-by-owner aid))
                             (or (hash-get attrs-by-owner own) '())))))))
    elements)

  (def (part-attr part-id (key : :string))
    (def pairs (or (hash-get attrs-by-owner part-id) '()))
    (def hit (assoc key pairs))
    (and hit (cdr hit)))

  (def (part-type-name (part-el :~ hash-table?))
    (def tid (first-ref-id (hash-get part-el "type")))
    (def tel (and tid (hash-get by-id tid)))
    (and tel (hash-get tel "declaredName")))

  ;; 1. Extract Distribution Packages (QuintModelPackage / LeanPooModelPackage).
  (def pkg-rows
    (filter-map
      (lambda (el)
        (and (hash-table? el)
             (equal? (hash-get el "@type") "PartUsage")
             (let ((tname (part-type-name el))
                   (pid (hash-get el "@id")))
               (and (member tname '("QuintModelPackage" "LeanPooModelPackage"))
                    (list (or (hash-get el "declaredName") pid)
                          (or (part-attr pid "family") "")
                          (or (part-attr pid "pathPattern") "")
                          (or (part-attr pid "ecosystem") "")
                          (or (part-attr pid "mirror") ""))))))
      elements))

  ;; 2. Extract MethodTaskFamilies and GovernanceCoreGuard directly from SysML v2 (zero hardcoding).
  (def method-allows-rows '())
  (def gov-core-exact-paths '())
  (def gov-core-path-prefixes '())
  (def auth-role-binding-rows '())
  (for-each
    (lambda (el)
      (when (and (hash-table? el) (equal? (hash-get el "@type") "PartUsage"))
        (let ((tname (part-type-name el))
              (pid (hash-get el "@id")))
          (cond
           ((member tname '("QuintTaskFamily" "LeanPooTaskFamily"
                            "SourceContractTaskFamily" "NativeFaultOracleTaskFamily"))
            (let ((fname (part-attr pid "familyName"))
                  (claims (split-csv (part-attr pid "authorizedClaimKinds"))))
              (when fname
                (for-each
                  (lambda (ck)
                    (set! method-allows-rows (cons (list fname ck) method-allows-rows)))
                  claims))))
           ((equal? tname "GovernanceCoreGuard")
            (set! gov-core-exact-paths
              (append gov-core-exact-paths (split-csv (part-attr pid "exactPaths"))))
            (set! gov-core-path-prefixes
              (append gov-core-path-prefixes (split-csv (part-attr pid "pathPrefixes"))))
            (for-each
              (lambda (item)
                (let ((parts (map string-trim (string-split item #\:))))
                  (when (and (= (length parts) 2)
                             (andmap (lambda (s) (> (string-length s) 0)) parts))
                    (when (forbidden-sod-role-collision? parts)
                      (error "SysML projection refusal: GovernanceCoreGuard cannot authorize forbidden Role-SoD collision"
                             parts))
                    (set! auth-role-binding-rows (cons parts auth-role-binding-rows)))))
              (split-csv (part-attr pid "authorizedRoleBindings"))))))))
    elements)

  ;; 3. Extract SuccessionAsUsage edges (SysML v2 action workflow DAG).
  (def wf-edges
    (filter-map
      (lambda (el)
        (and (hash-table? el)
             (equal? (hash-get el "@type") "SuccessionAsUsage")
             (let* ((src-id (ref-id (hash-get el "sourceFeature")))
                    (dst-id (first-ref-id (hash-get el "targetFeature")))
                    (src-el (and src-id (hash-get by-id src-id)))
                    (dst-el (and dst-id (hash-get by-id dst-id))))
               (and src-el dst-el
                    (list (or (hash-get src-el "declaredName") src-id)
                          (or (hash-get dst-el "declaredName") dst-id))))))
      elements))

  ;; 4. Extract Dependency edges.
  (def dep-rows
    (filter-map
      (lambda (el)
        (and (hash-table? el)
             (equal? (hash-get el "@type") "Dependency")
             (let ((nm (or (hash-get el "declaredName") ""))
                   (cli (first-ref-id (hash-get el "client")))
                   (sup (first-ref-id (hash-get el "supplier"))))
               (and cli sup (list nm cli sup)))))
      elements))

  ;; 5. Extract Requirements & VerificationCaseUsages.
  (def req-rows
    (filter-map
      (lambda (el)
        (and (hash-table? el)
             (equal? (hash-get el "@type") "RequirementUsage")
             (hash-get el "declaredName")
             (list (hash-get el "declaredName") (or (hash-get el "qualifiedName") ""))))
      elements))

  (def ver-rows
    (filter-map
      (lambda (el)
        (and (hash-table? el)
             (equal? (hash-get el "@type") "VerificationCaseUsage")
             (hash-get el "declaredName")
             (list (hash-get el "declaredName") (or (hash-get el "qualifiedName") ""))))
      elements))

  ;; 6. Project any Engineering Subject part (carries `identity` + `factors` attributes)
  ;;    and its child target parts directly into ASCENT MR01-MR06 source relations
  ;;    AND structured subject-specs for zero-glue SysML v2 -> Fun-Flow DAG compilation.
  (def subj-obls '())
  (def subj-factors '())
  (def fsteps '())
  (def fedges '())
  (def sproduces '())
  (def sconsumes '())
  (def sreq-prem '())
  (def ssup-prem '())
  (def sq-steps '())
  (def scm-rows '())
  (def os-rows '())
  (def bridge-rows '())
  (def ai-ctrl-rows '())
  (def ai-role-rows '())
  (def subject-specs '())

  (def (parse-bridge-entries raw) => :list
    (filter-map
      (lambda (item)
        (let ((parts (map string-trim (string-split item #\:))))
          (and (= (length parts) 3)
               (andmap (lambda (s) (> (string-length s) 0)) parts)
               parts)))
      (split-csv raw)))

  (def (parse-role-binding-entries raw) => :list
    (filter-map
      (lambda (item)
        (let ((parts (map string-trim (string-split item #\:))))
          (and (= (length parts) 2)
               (andmap (lambda (s) (> (string-length s) 0)) parts)
               parts)))
      (split-csv raw)))

  (def +valid-sysml-mutability-tiers+
    '("M1-immutable" "M1-immutable-proof" "M2-negative-domain" "M3-mutable-root"))
  (def (resolve-sysml-mutability cname raw-mut (default-mut : :string)) => :string
    (if (and (string? raw-mut) (> (string-length (string-trim raw-mut)) 0))
      (let ((trimmed (string-trim raw-mut)))
        (unless (member trimmed +valid-sysml-mutability-tiers+)
          (error "SysML projection refusal: unrecognized mutability tier" cname raw-mut))
        trimmed)
      default-mut))
  (def seen-subject-ids (make-hash-table))
  (def seen-subject-keys (make-hash-table))

  (for-each
    (lambda (el)
      (when (and (hash-table? el) (equal? (hash-get el "@type") "PartUsage"))
        (let* ((pid (hash-get el "@id"))
               (pname (or (hash-get el "declaredName") pid))
               (sid-raw (part-attr pid "identity"))
               (sid (and (string? sid-raw) (string-trim sid-raw)))
               (facs (part-attr pid "factors")))
          (when (and (string? sid) (> (string-length sid) 0) (string? facs))
            (let ((skey (or (part-attr pid "subjectKey") pname))
                  (fac-list (split-csv facs))
                  (subj-bridges (parse-bridge-entries (part-attr pid "correspondenceBridges")))
                  (subj-ai-ctrls (split-csv (part-attr pid "aiControls")))
                  (subj-ai-roles (parse-role-binding-entries (part-attr pid "aiRoleBindings")))
                  (child-ids '())
                  (target-specs '())
                  (subj-edges '())
                  (subj-os '()))
              (when (hash-get seen-subject-ids sid)
                (error "SysML projection refusal: duplicate subject identity" sid))
              (when (hash-get seen-subject-keys skey)
                (error "SysML projection refusal: duplicate subjectKey" skey))
              (hash-put! seen-subject-ids sid #t)
              (hash-put! seen-subject-keys skey #t)
              (for-each (lambda (b) (set! bridge-rows (cons b bridge-rows))) subj-bridges)
              (for-each (lambda (f) (set! subj-factors (cons (list sid f) subj-factors)))
                        fac-list)
              (for-each (lambda (c) (set! ai-ctrl-rows (cons (list sid c) ai-ctrl-rows)))
                        subj-ai-ctrls)
              (for-each (lambda (rb)
                          (set! ai-role-rows (cons (list sid (car rb) (cadr rb)) ai-role-rows)))
                        subj-ai-roles)
              (for-each
                (lambda (child)
                  (let* ((cid (hash-get child "@id"))
                           (cname (or (hash-get child "declaredName") cid))
                           (cattrs (or (hash-get attrs-by-owner cid) '()))
                           (model-id (part-attr cid "modelId"))
                           (lean-mod (part-attr cid "module"))
                           (subj-dir (part-attr cid "subjectDir"))
                           (crate-p (part-attr cid "cratePath"))
                           (cms (split-csv (part-attr cid "countermodels")))
                           (prods (split-csv (part-attr cid "producesArtifact")))
                           (conss (split-csv (part-attr cid "consumesArtifact")))
                           (reqp (split-csv (part-attr cid "requiresPremise")))
                           (supp (split-csv (part-attr cid "supportsPremise")))
                           (plats (split-csv (part-attr cid "platformSpecializations")))
                           (in-files (split-csv (part-attr cid "inputFiles")))
                           (mut-override (part-attr cid "mutability")))
                      (set! child-ids (cons (cons cid cname) child-ids))
                      (cond
                       (model-id
                        (set! subj-obls (cons (list sid "quint-bounded-safety" "bounded-interleaving") subj-obls))
                        (set! fsteps (cons (list cname sid "quint-bounded-safety" "de-quint" "bounded-interleaving") fsteps))
                        (set! sq-steps (cons (list cname) sq-steps))
                        (for-each (lambda (cm) (set! scm-rows (cons (list cname cm) scm-rows))) cms)
                        (set! target-specs
                          (cons (.o bind-these: #f
                                    name: cname
                                    family: 'de-quint
                                    obligation: 'quint-bounded-safety
                                    claim-kind: 'bounded-interleaving
                                    operation: 'run-quint-plan
                                    stateful-quint?: #t
                                    mutability: (resolve-sysml-mutability cname mut-override "M1-immutable-proof")
                                    produces: prods
                                    consumes: conss
                                    requires-premises: reqp
                                    supports-premises: supp
                                    countermodels: cms
                                    input-files: in-files
                                    attrs: cattrs)
                                target-specs)))
                       (lean-mod
                        (set! subj-obls (cons (list sid "lean-unbounded-closure" "unbounded-invariant") subj-obls))
                        (set! fsteps (cons (list cname sid "lean-unbounded-closure" "de-lean-poo" "unbounded-invariant") fsteps))
                        (for-each (lambda (pl)
                                    (set! os-rows (cons (list sid pl pl) os-rows))
                                    (set! subj-os (cons (list pl pl) subj-os)))
                                  plats)
                        (set! target-specs
                          (cons (.o bind-these: #f
                                    name: cname
                                    family: 'de-lean-poo
                                    obligation: 'lean-unbounded-closure
                                    claim-kind: 'unbounded-invariant
                                    operation: 'run-lean-lake-check
                                    stateful-quint?: #f
                                    mutability: (resolve-sysml-mutability cname mut-override "M1-immutable-proof")
                                    produces: prods
                                    consumes: conss
                                    requires-premises: reqp
                                    supports-premises: supp
                                    countermodels: '()
                                    input-files: in-files
                                    attrs: cattrs)
                                target-specs)))
                       (subj-dir
                        (let ((scl (or (part-attr cid "sourceClaimKind") "api-ban-lint"))
                              (sobl (or (part-attr cid "sourceObligation") "source-api-ban-lint")))
                          (set! subj-obls (cons (list sid sobl scl) subj-obls))
                          (set! fsteps (cons (list cname sid sobl "de-source-contract" scl) fsteps))
                          (set! target-specs
                            (cons (.o bind-these: #f
                                      name: cname
                                      family: 'de-source-contract
                                      obligation: (string->symbol sobl)
                                      claim-kind: (string->symbol scl)
                                      operation: 'run-source-contract
                                      stateful-quint?: #f
                                      mutability: (resolve-sysml-mutability cname mut-override "M1-immutable-proof")
                                      produces: prods
                                      consumes: conss
                                      requires-premises: reqp
                                      supports-premises: supp
                                      countermodels: '()
                                      input-files: in-files
                                      attrs: cattrs)
                                  target-specs))))
                       (crate-p
                        ;; Monotonic M3 boundary: empirical OS/native oracles can NEVER be downgraded to M1-immutable via SysML mutability override!
                        (when (and (string? mut-override)
                                   (> (string-length (string-trim mut-override)) 0)
                                   (not (equal? (string-trim mut-override) "M3-mutable-root")))
                          (error "SysML projection refusal: de-native-oracle cannot downgrade mutability from M3-mutable-root"
                                 cname mut-override))
                        (let ((ocl (or (part-attr cid "oracleClaimKind") "os-sigkill-oracle"))
                              (oobl (or (part-attr cid "oracleObligation") "os-sigkill-leak-oracle")))
                          (set! subj-obls (cons (list sid oobl ocl) subj-obls))
                          (set! fsteps (cons (list cname sid oobl "de-native-oracle" ocl) fsteps))
                          (set! target-specs
                            (cons (.o bind-these: #f
                                      name: cname
                                      family: 'de-native-oracle
                                      obligation: (string->symbol oobl)
                                      claim-kind: (string->symbol ocl)
                                      operation: 'run-contained-oracle
                                      stateful-quint?: #f
                                      mutability: "M3-mutable-root"
                                      produces: prods
                                      consumes: conss
                                      requires-premises: reqp
                                      supports-premises: supp
                                      countermodels: '()
                                      input-files: in-files
                                      attrs: cattrs)
                                  target-specs)))))
                      (for-each (lambda (a) (set! sproduces (cons (list cname a) sproduces))) prods)
                      (for-each (lambda (a) (set! sconsumes (cons (list cname a) sconsumes))) conss)
                      (for-each (lambda (p) (set! sreq-prem (cons (list cname p) sreq-prem))) reqp)
                      (for-each (lambda (p) (set! ssup-prem (cons (list cname p) ssup-prem))) supp)))
                (reverse (or (hash-get children-by-owner pid) '())))
              ;; Map SysML v2 *mbt-itf-edge Dependency (consumer -> producer) to Fun-Flow DAG edge (producer -> consumer).
              (for-each
                (lambda (dep)
                  (def dep-name (car dep))
                  (def cli-id (cadr dep))
                  (def sup-id (caddr dep))
                  (when (and (string? dep-name)
                             (or (equal? dep-name "mbt-itf-edge")
                                 (and (string-contains dep-name "mbt-itf-edge") #t)))
                    (let* ((cli-el (hash-get by-id cli-id))
                           (sup-el (hash-get by-id sup-id))
                           (cli-own (and cli-el (ref-id (hash-get cli-el "owner"))))
                           (sup-own (and sup-el (ref-id (hash-get sup-el "owner"))))
                           (to-pair (or (assoc cli-id child-ids) (and cli-own (assoc cli-own child-ids))))
                           (from-pair (or (assoc sup-id child-ids) (and sup-own (assoc sup-own child-ids)))))
                      (when (and from-pair to-pair)
                        (let ((edge (list (cdr from-pair) (cdr to-pair))))
                          (set! fedges (cons edge fedges))
                          (set! subj-edges (cons edge subj-edges)))))))
                dep-rows)
              (set! subject-specs
                (cons (.o bind-these: #f
                          part-name: pname
                          subject-key: skey
                          identity: sid
                          factors: fac-list
                          ai-controls: subj-ai-ctrls
                          ai-role-bindings: subj-ai-roles
                          os-containment: (reverse subj-os)
                          dag-edges: (reverse subj-edges)
                          correspondence-bridges: subj-bridges
                          targets: (reverse target-specs))
                      subject-specs)))))))
    elements)

  (def resolved-method-allows
    (if (pair? method-allows-rows)
      (reverse method-allows-rows)
      (default-method-allows-claim-rows)))
  (def resolved-auth-roles
    (if (pair? auth-role-binding-rows)
      (reverse auth-role-binding-rows)
      (default-authorized-role-binding-rows)))

  (.o bind-these: #f
      packages: (reverse pkg-rows)
      workflow-edges: (reverse wf-edges)
      dependencies: (reverse dep-rows)
      requirements: (reverse req-rows)
      verifications: (reverse ver-rows)
      governance-core-guard:
      (.o bind-these: #f
          exact-paths: gov-core-exact-paths
          path-prefixes: gov-core-path-prefixes
          authorized-role-bindings: resolved-auth-roles)
      subject-specs: (reverse subject-specs)
      governance-sources:
      (list
        (cons 'subject_obligation (reverse subj-obls))
        (cons 'subject_factor (reverse subj-factors))
        (cons 'method_allows_claim resolved-method-allows)
        (cons 'flow_step (reverse fsteps))
        (cons 'flow_dag_edge (reverse fedges))
        (cons 'step_produces (reverse sproduces))
        (cons 'step_consumes (reverse sconsumes))
        (cons 'step_requires_premise (reverse sreq-prem))
        (cons 'step_supports_premise (reverse ssup-prem))
        (cons 'correspondence_bridge (reverse bridge-rows))
        (cons 'stateful_quint_step (reverse sq-steps))
        (cons 'step_countermodel (reverse scm-rows))
        (cons 'declared_os_containment (reverse os-rows)))
      ai-governance-sources:
      (list
        (cons 'subject_factor (reverse subj-factors))
        (cons 'method_allows_claim resolved-method-allows)
        (cons 'authorized_role_binding resolved-auth-roles)
        (cons 'flow_step (reverse fsteps))
        (cons 'step_countermodel (reverse scm-rows))
        (cons 'declared_ai_control (reverse ai-ctrl-rows))
        (cons 'declared_role_binding (reverse ai-role-rows))
        (cons 'ai_patch_touches_dep '())
        (cons 'step_security_dep '())
        (cons 'ai_claimed_proof_reuse '()))))
