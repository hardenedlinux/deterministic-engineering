;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Scheme Declarative DE Rule-ID & Org Dossier Contract Engine.
;;;
;;; ZERO hand-written Org parsers, ZERO wheel reinvention:
;;;   - Parses `.org` documents strictly via native Orgize AST
;;;     (`org-source-element-graph`, `org-element-graph-records`,
;;;     `org-element-graph-field-of`).
;;;   - Extracts and executes native `#+begin_src scheme :org-contract`
;;;     definitions strictly via Orgize (`org-source-contract-definitions`,
;;;     `org-contract-evaluate-definition`).
;;;   - Enforces typed DE IDs (`DeRuleIdType`, `DeDetectionIdType`,
;;;     `DeSubdomainIdType`, `DePathologyType`, `DeSeverityType`,
;;;     `DeDossierStatusType`, `DeSubdomainProfileContractType`,
;;;     `DeRuleIdSpecContractType`) via `:clan/poo/type` sealed contracts
;;;     in `library/org-contracts/types.ss`.
(import (only-in :clan/poo/object .def .o .ref .slot? object?)
        (only-in :clan/poo/type element?)
        (only-in :gerbil/core string-contains string-join)
        (only-in :std/list/list filter find)
        (only-in :std/string/misc string-trim)
        (only-in :std/string/utf8 string->utf8 utf8->string)
        (only-in :std/text/pregexp pregexp-match)
        (only-in :orgize/languages/org/modules/org-elements/source-interface
                 org-source-element-graph)
        (only-in :orgize/languages/org/modules/org-elements/values
                 org-element-graph-records
                 org-element-graph-field-of)
        (only-in :orgize/languages/org/modules/org-contract/source
                 org-source-contract-definitions)
        (only-in :orgize/languages/org/modules/org-contract/evaluation
                 org-contract-evaluate-definition)
        (only-in :orgize/languages/org/modules/org-contract/values
                 org-contract-definition-id
                 org-contract-definition-assertions
                 org-contract-assertion-id
                 org-contract-assertion-message
                 org-contract-assertion-fix
                 org-contract-result-assertion-id
                 org-contract-result-passed?)
        (only-in "static-detector-engine.ss" extract-static-detectors)
        "types.ss"
        "objects.ss")

(export DeRuleIdContract.
        DeOrgDossierContract.
        OrgDossierValidation.
        parse-de-rule-id-contract
        parse-de-org-dossier-contract
        validate-hotspots-against-rule-contract
        validate-org-dossier-draft
        project-llm-org-contract)

(def +max-de-contract-bytes+ 262144)

(def (opt-slot obj (key :- :symbol) default)
  (if (and (object? obj) (.slot? obj key))
    (.ref obj key)
    default))

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (str-has? hay needle) => :boolean
  (if (and (non-empty-str? hay)
           (non-empty-str? needle)
           (string-contains hay needle))
    #t
    #f))

(def (split-csv text)
  (if (not (string? text))
    '()
    (let ((len (string-length text)))
      (let loop ((i 0) (start 0) (acc '()))
        (cond
         ((>= i len)
          (let ((item (string-trim (substring text start len))))
            (reverse (if (non-empty-str? item) (cons item acc) acc))))
         ((char=? (string-ref text i) #\,)
          (let ((item (string-trim (substring text start i))))
            (loop (+ i 1) (+ i 1) (if (non-empty-str? item) (cons item acc) acc))))
         (else (loop (+ i 1) start acc)))))))

(def (org-prop (fof :- :procedure) rec (key :- :string) (default ""))
  (let ((v (and rec (fof rec (string-append "property:" key)))))
    (if (string? v) (string-trim v) default)))

(def (org-root-record view)
  (find (lambda (r) (equal? (.ref r 'kind) "org-data"))
        (org-element-graph-records view)))

(def (org-headline-records view)
  (filter (lambda (r) (equal? (.ref r 'kind) "headline"))
          (org-element-graph-records view)))

(def (org-contract-defs->summary (defs : :list))
  (map (lambda (d)
         (string-append (org-contract-definition-id d)
                        " (" (number->string (length (org-contract-definition-assertions d)))
                        " Orgize assertions: "
                        (string-join (map org-contract-assertion-id
                                          (org-contract-definition-assertions d))
                                     ", ")
                        ")"))
       defs))

(.def DeRuleIdContract.
  kind: 'deterministic-engineering.rule-id-contract.v1
  contract-id: "de.rule-id-contract.v1"
  contract-revision: "1"
  rule-id-regex: "^[A-Z]{3,5}-P[1-4]-[A-Z0-9]+(-[A-Z0-9]+)*$"
  detection-id-regex: "^DET-[0-9]{4}-[0-9]{3,}$"
  subdomain-profiles: '()
  rules: '()
  rules-table: #f
  subdomains-table: #f
  schema-rejections: '()
  static-detectors: '()
  static-lenses: '()
  static-detector-rejections: '()
  orgize-contract-defs: '())

(.def DeOrgDossierContract.
  kind: 'deterministic-engineering.org-dossier-contract.v1
  contract-id: "de.detection-dossier-contract.v1"
  target-contract-id: "de.detection-dossier.v1"
  target-contract-revision: "1"
  required-root-props: '()
  allowed-statuses: '()
  allowed-severities: '()
  required-sections: '()
  required-pillars: '()
  require-code-block?: #t
  orgize-contract-defs: '())

(.def OrgDossierValidation.
  kind: 'deterministic-engineering.org-dossier-validation.v1
  valid?: #f
  contract-id: "de.detection-dossier.v1"
  orgize-evaluator-used?: #t
  orgize-assertions-checked: 0
  detection-id: ""
  resolved-rule-id: ""
  resolved-subdomain: ""
  resolved-profile: ""
  resolved-de-module: ""
  missing-properties: '()
  missing-sections: '()
  missing-pillars: '()
  violations: '()
  self-healing-hint: ""
  action-authorized?: #f)

;;; Parses `catalog/rule-id-contract.org` via native Orgize AST and admits
;;; every entry through `:clan/poo/type` sealed contracts.
(def (parse-de-rule-id-contract raw-org)
  (if (or (not (non-empty-str? raw-org))
          (> (string-length raw-org) +max-de-contract-bytes+))
    (.o (:: @ DeRuleIdContract.)
        (subdomain-profiles := CanonicalSubdomainProfileRegistry)
        (rules-table := (make-hash-table))
        (subdomains-table := (make-hash-table)))
    (let* ((view (org-source-element-graph raw-org))
           (fof (org-element-graph-field-of view))
           (root (org-root-record view))
           (headlines (org-headline-records view))
           (defs (org-source-contract-definitions view))
           (subs '())
           (rules '())
           (rules-tbl (make-hash-table))
           (subs-tbl (make-hash-table))
           (rejections '())
           (rule-re "^[A-Z]{3,5}-P[1-4]-[A-Z0-9]+(-[A-Z0-9]+)*$")
           (det-re "^DET-[0-9]{4}-[0-9]{3,}$"))
      (for-each
       (lambda (h)
         (let ((rre (org-prop fof h "RULE_ID_REGEX" ""))
               (dre (org-prop fof h "DETECTION_ID_REGEX" ""))
               (ek (string-downcase (org-prop fof h "ENTRY_KIND" ""))))
           (when (non-empty-str? rre) (set! rule-re rre))
           (when (non-empty-str? dre) (set! det-re dre))
           (cond
            ((equal? ek "subdomain-profile")
             (let* ((sub (string-downcase (org-prop fof h "SUBDOMAIN" "")))
                    (sp (.o (subdomain := sub)
                            (profile := (org-prop fof h "PROFILE" ""))
                            (rule-prefix := (string-upcase (org-prop fof h "RULE_PREFIX" "")))
                            (allowed-pathologies := (split-csv (org-prop fof h "ALLOWED_PATHOLOGIES" "")))
                            (default-toggle := (string-downcase (org-prop fof h "DEFAULT_TOGGLE" "auto"))))))
               (if (element? DeSubdomainProfileContractType sp)
                 (begin
                   (set! subs (cons sp subs))
                   (hash-put! subs-tbl sub sp))
                 (set! rejections
                       (cons (string-append "INVALID_SUBDOMAIN_CONTRACT: `" sub "`") rejections)))))
            ((equal? ek "rule-id")
             (let* ((rid (org-prop fof h "RULE_ID" ""))
                    (aliases (split-csv (org-prop fof h "ALIASES" "")))
                    (sub (string-downcase (org-prop fof h "SUBDOMAIN" "")))
                    (canon-sp (or (hash-get subs-tbl sub) (lookup-canonical-subdomain-profile sub)))
                    (prof (let ((p (org-prop fof h "PROFILE" "")))
                            (if (non-empty-str? p) p (if canon-sp (.ref canon-sp 'profile) ""))))
                    (re (.o (rule-id := rid)
                            (aliases := aliases)
                            (subdomain := sub)
                            (profile := prof)
                            (pathology := (org-prop fof h "PATHOLOGY" ""))
                            (severity := (string-downcase (org-prop fof h "SEVERITY" "medium")))
                            (de-module := (org-prop fof h "DE_MODULE" ""))
                            (languages := (map string-downcase (split-csv (org-prop fof h "LANGUAGES" "")))))))
               (if (element? DeRuleIdSpecContractType re)
                 (begin
                   (set! rules (cons re rules))
                   (hash-put! rules-tbl rid re)
                   (for-each (lambda (al) (hash-put! rules-tbl al re)) aliases))
                 (set! rejections
                       (cons (string-append "INVALID_RULE_ID_CONTRACT: `" rid "`") rejections))))))))
       headlines)
      (let-values (((static-dets static-lenses static-rejections)
                    (extract-static-detectors view fof)))
      (.o (:: @ DeRuleIdContract.)
          (static-detectors := static-dets)
          (static-lenses := static-lenses)
          (static-detector-rejections := static-rejections)
          (contract-id := (org-prop fof root "CONTRACT_ID" "de.rule-id-contract.v1"))
          (contract-revision := (org-prop fof root "CONTRACT_REVISION" "1"))
          (rule-id-regex := rule-re)
          (detection-id-regex := det-re)
          (subdomain-profiles := (if (pair? subs) (reverse subs) CanonicalSubdomainProfileRegistry))
          (rules := (reverse rules))
          (rules-table := rules-tbl)
          (subdomains-table := subs-tbl)
          (schema-rejections := (reverse rejections))
          (orgize-contract-defs := defs))))))

;;; Parses `catalog/org-dossier-contract.org` via native Orgize AST and
;;; extracts executable Orgize `:org-contract` definitions directly!
(def (parse-de-org-dossier-contract raw-org)
  (if (or (not (non-empty-str? raw-org))
          (> (string-length raw-org) +max-de-contract-bytes+))
    (.o (:: @ DeOrgDossierContract.))
    (let* ((view (org-source-element-graph raw-org))
           (fof (org-element-graph-field-of view))
           (root (org-root-record view))
           (headlines (org-headline-records view))
           (defs (org-source-contract-definitions view))
           (req-props '())
           (allowed-statuses '())
           (allowed-sevs '())
           (req-sections '())
           (req-pillars '())
           (req-code? #t))
      (for-each
       (lambda (h)
         (let ((rp (org-prop fof h "REQUIRED_ROOT_PROPS" ""))
               (as (org-prop fof h "ALLOWED_STATUSES" ""))
               (sv (org-prop fof h "ALLOWED_SEVERITIES" ""))
               (rs (org-prop fof h "REQUIRED_SECTIONS" ""))
               (pl (org-prop fof h "REQUIRED_PILLARS" ""))
               (rc (org-prop fof h "REQUIRE_CODE_BLOCK" "")))
           (when (non-empty-str? rp) (set! req-props (map string-upcase (split-csv rp))))
           (when (non-empty-str? as) (set! allowed-statuses (split-csv as)))
           (when (non-empty-str? sv) (set! allowed-sevs (map string-downcase (split-csv sv))))
           (when (non-empty-str? rs) (set! req-sections (split-csv rs)))
           (when (non-empty-str? pl) (set! req-pillars (split-csv pl)))
           (when (non-empty-str? rc) (set! req-code? (not (string-ci=? rc "false"))))))
       headlines)
      (.o (:: @ DeOrgDossierContract.)
          (contract-id := (org-prop fof root "CONTRACT_ID" "de.detection-dossier-contract.v1"))
          (target-contract-id := (org-prop fof root "TARGET_CONTRACT_ID" "de.detection-dossier.v1"))
          (target-contract-revision := (org-prop fof root "TARGET_CONTRACT_REVISION" "1"))
          (required-root-props := req-props)
          (allowed-statuses := allowed-statuses)
          (allowed-severities := allowed-sevs)
          (required-sections := req-sections)
          (required-pillars := req-pillars)
          (require-code-block? := req-code?)
          (orgize-contract-defs := defs)))))

;;; Validates every scanner hotspot against `DeRuleIdType` and `rule-contract`.
(def (validate-hotspots-against-rule-contract (hotspots : :list) rule-contract)
  (if (or (not rule-contract) (not (hash-table? (.ref rule-contract 'rules-table))))
    (values hotspots '())
    (let ((tbl (.ref rule-contract 'rules-table))
          (enriched '())
          (violations '()))
      (for-each
       (lambda (h)
         (let* ((rid (opt-slot h 'rule-id ""))
                (pathol (opt-slot h 'pathology ""))
                (spec (hash-get tbl rid)))
           (cond
            ((not (element? DeRuleIdType rid))
             (set! violations
                   (cons (string-append "INVALID_RULE_ID_SYNTAX: `" rid "` violates DeRuleIdType")
                         violations))
             (set! enriched (cons h enriched)))
            ((not spec)
             (set! violations
                   (cons (string-append "UNREGISTERED_RULE_ID: `" rid "` at "
                                        (opt-slot h 'path "") ":"
                                        (number->string (opt-slot h 'line 0))
                                        " is not declared in de.rule-id-contract.v1")
                         violations))
             (set! enriched (cons h enriched)))
            (else
             (let ((exp-pathol (.ref spec 'pathology))
                   (canon-rid (.ref spec 'rule-id))
                   (sub (.ref spec 'subdomain))
                   (prof (.ref spec 'profile)))
               (when (and (non-empty-str? pathol) (not (equal? pathol exp-pathol)))
                 (set! violations
                       (cons (string-append "PATHOLOGY_MISMATCH: `" rid "` emitted `"
                                            pathol "` but contract requires `" exp-pathol "`")
                             violations)))
               (set! enriched
                     (cons (.o (:: @ h)
                               (rule-id := canon-rid)
                               (subdomain := sub)
                               (profile := prof))
                           enriched)))))))
       hotspots)
      (values (reverse enriched) (reverse violations)))))

;;; Native Orgize-AST Markdown-in-Org hygiene gate:
;;; Walks ONLY Orgize `paragraph` (sliced via native UTF-8 byte span `start..end`)
;;; and `headline` (`title`) AST nodes so `src-block`, `example-block`, and
;;; `property-drawer` contents are excluded structurally, rejecting Markdown
;;; syntax leaking into `.org` documents.
(def (org-record-utf8-slice (src-bytes : :u8vector) r)
  (let* ((s (opt-slot r 'start #f))
         (e (opt-slot r 'end #f))
         (n (u8vector-length src-bytes)))
    (if (and (fixnum? s) (fixnum? e) (<= 0 s) (<= s e) (<= e n))
      (utf8->string (subu8vector src-bytes s e))
      "")))

(def (detect-markdown-in-org-ast (org-text : :string) view (fof :- :procedure))
  (let ((recs (org-element-graph-records view))
        (src-bytes (string->utf8 org-text))
        (seen-fenced? #f)
        (seen-heading? #f)
        (seen-bold? #f)
        (seen-backtick? #f)
        (seen-link? #f)
        (issues '()))
    (for-each
     (lambda (r)
       (let ((k (.ref r 'kind)))
         (when (or (equal? k "paragraph") (equal? k "headline"))
           (let ((txt (cond
                       ((equal? k "headline") (or (fof r "title") ""))
                       (else (org-record-utf8-slice src-bytes r)))))
             (when (non-empty-str? txt)
               (when (and (not seen-fenced?)
                          (pregexp-match "(^|\n)[ \t]*```" txt))
                 (set! seen-fenced? #t)
                 (set! issues
                       (cons "MARKDOWN_IN_ORG[fenced-code]: found Markdown triple-backtick code fence in Org prose; use #+begin_src <lang> ... #+end_src"
                             issues)))
               (when (and (not seen-heading?)
                          (pregexp-match "(^|\n)[ \t]*#{2,6}[ \t]+[^#\n]" txt))
                 (set! seen-heading? #t)
                 (set! issues
                       (cons "MARKDOWN_IN_ORG[heading]: found Markdown ATX heading (##/###) in Org prose; use Org * / ** / *** headlines"
                             issues)))
               (when (and (not seen-bold?)
                          (pregexp-match "\\*\\*[^*\n]+\\*\\*" txt))
                 (set! seen-bold? #t)
                 (set! issues
                       (cons "MARKDOWN_IN_ORG[bold]: found Markdown **bold** in Org prose; use Org *bold*"
                             issues)))
               (when (and (not seen-backtick?)
                          (pregexp-match "`[^`\n]+`" txt))
                 (set! seen-backtick? #t)
                 (set! issues
                       (cons "MARKDOWN_IN_ORG[backtick-code]: found Markdown `backticks` in Org prose; use Org ~code~ or =verbatim="
                             issues)))
               (when (and (not seen-link?)
                          (pregexp-match "\\[[^\\]\n]+\\]\\(https?://[^)\n]+\\)" txt))
                 (set! seen-link? #t)
                 (set! issues
                       (cons "MARKDOWN_IN_ORG[link]: found Markdown [label](url) link in Org prose; use Org [[url][label]]"
                             issues))))))))
     recs)
    (reverse issues)))

;;; Mechanically validates an LLM-mined `.org` dossier draft by:
;;;   1. Parsing the draft via native Orgize AST (`org-source-element-graph`).
;;;   2. Executing all native Orgize `:org-contract` definitions from
;;;      `org-dossier-contract.org` via `org-contract-evaluate-definition`.
;;;   3. Enforcing DE `:clan/poo/type` sealed contracts (`DeDetectionIdType`,
;;;      `DeRuleIdType`, `DeSubdomainIdType`, `DeDossierStatusType`,
;;;      `DeSeverityType`) and Rule-ID -> Subdomain -> Profile -> Pathology
;;;      cross-bindings + required sections & PR01-PR09 pillar keys.
(def (validate-org-dossier-draft org-text rule-contract dossier-contract)
  (let* ((view (org-source-element-graph (or org-text "")))
         (fof (org-element-graph-field-of view))
         (root (org-root-record view))
         (headlines (org-headline-records view))
         (target-cid (if dossier-contract
                       (.ref dossier-contract 'target-contract-id)
                       "de.detection-dossier.v1"))
         (target-rev (if dossier-contract
                       (.ref dossier-contract 'target-contract-revision)
                       "1"))
         (req-props (if dossier-contract (.ref dossier-contract 'required-root-props) '()))
         (req-secs (if dossier-contract (.ref dossier-contract 'required-sections) '()))
         (req-pillars (if dossier-contract (.ref dossier-contract 'required-pillars) '()))
         (defs (if dossier-contract (.ref dossier-contract 'orgize-contract-defs) '()))
         (rules-tbl (and rule-contract (.ref rule-contract 'rules-table)))
         (violations '())
         (orgize-checked 0))
    ;; 1. Execute native Orgize `:org-contract` assertions directly on draft AST!
    (for-each
     (lambda (def-obj)
       (let* ((assertions (org-contract-definition-assertions def-obj))
              (results (org-contract-evaluate-definition def-obj view 0)))
         (for-each
          (lambda (res)
            (set! orgize-checked (+ orgize-checked 1))
            (unless (org-contract-result-passed? res)
              (let* ((aid (org-contract-result-assertion-id res))
                     (adecl (find (lambda (a) (equal? (org-contract-assertion-id a) aid)) assertions))
                     (msg (or (and adecl (org-contract-assertion-message adecl))
                              (string-append "Orgize contract assertion failed: " aid)))
                     (fix (and adecl (org-contract-assertion-fix adecl))))
                (set! violations
                      (cons (string-append "ORGIZE_CONTRACT[" aid "]: " msg
                                           (if (non-empty-str? fix) (string-append " (fix: " fix ")") ""))
                            violations)))))
          results)))
     defs)
    ;; 2. Check remaining required root props, typed DE contracts, sections, and PR01-PR09
    (let* ((missing-props
            (filter (lambda (k) (not (non-empty-str? (org-prop fof root k ""))))
                    req-props))
           (top-titles
            (map (lambda (h) (string-downcase (or (fof h "title") "")))
                 (filter (lambda (h) (equal? (fof h "level") 1)) headlines)))
           (missing-secs
            (filter (lambda (rs)
                      (not (let loop ((ts top-titles))
                             (cond
                              ((null? ts) #f)
                              ((str-has? (car ts) (string-downcase rs)) #t)
                              (else (loop (cdr ts)))))))
                    req-secs))
           (missing-pillars
            (filter (lambda (p) (not (str-has? (or org-text "") p)))
                    req-pillars))
           (det-id (org-prop fof root "DETECTION_ID" ""))
           (rid (org-prop fof root "RULE_ID" ""))
           (sub (string-downcase (org-prop fof root "SUBDOMAIN" "")))
           (prof (org-prop fof root "PROFILE" ""))
           (pathol (org-prop fof root "PATHOLOGY" ""))
           (dmod (org-prop fof root "DE_MODULE" ""))
           (sev (string-downcase (org-prop fof root "SEVERITY" "")))
           (status (org-prop fof root "STATUS" ""))
           (cid (org-prop fof root "CONTRACT_ID" ""))
           (crev (org-prop fof root "CONTRACT_REVISION" ""))
           (resolved-rid "")
           (resolved-sub "")
           (resolved-prof ""))
      (for-each (lambda (k)
                  (set! violations (cons (string-append "MISSING_ROOT_PROPERTY: :" k ":") violations)))
                missing-props)
      (when (and (non-empty-str? cid) (not (equal? cid target-cid)))
        (set! violations
              (cons (string-append "INVALID_CONTRACT_ID: expected `" target-cid "`, got `" cid "`")
                    violations)))
      (when (and (non-empty-str? crev) (not (equal? crev target-rev)))
        (set! violations
              (cons (string-append "INVALID_CONTRACT_REVISION: expected `" target-rev "`, got `" crev "`")
                    violations)))
      (when (and (non-empty-str? det-id) (not (element? DeDetectionIdType det-id)))
        (set! violations
              (cons (string-append "INVALID_DETECTION_ID: `" det-id "` violates DeDetectionIdType (DET-YYYY-NNN)")
                    violations)))
      (when (and (non-empty-str? status) (not (element? DeDossierStatusType status)))
        (set! violations
              (cons (string-append "INVALID_STATUS: `" status "` violates DeDossierStatusType")
                    violations)))
      (when (and (non-empty-str? sev) (not (element? DeSeverityType sev)))
        (set! violations
              (cons (string-append "INVALID_SEVERITY: `" sev "` violates DeSeverityType")
                    violations)))
      (when (and (non-empty-str? sub) (not (element? DeSubdomainIdType sub)))
        (set! violations
              (cons (string-append "INVALID_SUBDOMAIN: `" sub "` violates DeSubdomainIdType")
                    violations)))
      (when (non-empty-str? rid)
        (cond
         ((not (element? DeRuleIdType rid))
          (set! violations
                (cons (string-append "INVALID_RULE_ID_SYNTAX: `" rid "` violates DeRuleIdType")
                      violations)))
         ((hash-table? rules-tbl)
          (let ((spec (hash-get rules-tbl rid)))
            (if (not spec)
              (set! violations
                    (cons (string-append "UNREGISTERED_RULE_ID: `" rid "` is not in de.rule-id-contract.v1")
                          violations))
              (begin
                (set! resolved-rid (.ref spec 'rule-id))
                (set! resolved-sub (.ref spec 'subdomain))
                (set! resolved-prof (.ref spec 'profile))
                (when (and (non-empty-str? sub) (not (equal? sub resolved-sub)))
                  (set! violations
                        (cons (string-append "SUBDOMAIN_MISMATCH: :SUBDOMAIN: `" sub "` != rule `" resolved-rid "` subdomain `" resolved-sub "`")
                              violations)))
                (when (and (non-empty-str? prof) (not (equal? prof resolved-prof)))
                  (set! violations
                        (cons (string-append "PROFILE_MISMATCH: :PROFILE: `" prof "` != `" resolved-prof "`")
                              violations)))
                (when (and (non-empty-str? pathol) (not (equal? pathol (.ref spec 'pathology))))
                  (set! violations
                        (cons (string-append "PATHOLOGY_MISMATCH: :PATHOLOGY: `" pathol "` != `" (.ref spec 'pathology) "`")
                              violations)))))))))
      (for-each (lambda (s)
                  (set! violations (cons (string-append "MISSING_SECTION: `* " s "`") violations)))
                missing-secs)
      (for-each (lambda (p)
                  (set! violations (cons (string-append "MISSING_PILLAR: `" p "` required in Nine-Pillar checklist") violations)))
                missing-pillars)
      (let ((md-issues (detect-markdown-in-org-ast (or org-text "") view fof)))
        (for-each (lambda (mi) (set! violations (cons mi violations))) md-issues)
      (let* ((ordered-v (reverse violations))
             (ok? (null? ordered-v)))
        (.o (:: @ OrgDossierValidation.)
            (valid? := ok?)
            (contract-id := target-cid)
            (orgize-evaluator-used? := (> orgize-checked 0))
            (orgize-assertions-checked := orgize-checked)
            (detection-id := det-id)
            (resolved-rule-id := resolved-rid)
            (resolved-subdomain := resolved-sub)
            (resolved-profile := resolved-prof)
            (resolved-de-module := dmod)
            (missing-properties := missing-props)
            (missing-sections := missing-secs)
            (missing-pillars := missing-pillars)
            (violations := ordered-v)
            (self-healing-hint
             := (if ok?
                  "Org dossier passed native Orgize org-contract evaluation, pure Org-mode syntax hygiene, and DE typed contracts."
                  (string-append "Repair " (number->string (length ordered-v))
                                 " Org Contract violation(s); bind :RULE_ID:, :SUBDOMAIN:, :PROFILE:, :DE_MODULE: strictly from orgContract.registeredRuleIds"
                                 (if (pair? md-issues)
                                   "; AND rewrite all Markdown syntax to pure Emacs Org-mode (~code~ or =verbatim=, *bold*, * / ** headings, #+begin_src <lang> ... #+end_src, [[url][label]])."
                                   "."))))
            (action-authorized? := #f)))))))

(def (build-org-skeleton-template dossier-contract)
  (let ((cid (if dossier-contract (.ref dossier-contract 'target-contract-id) "de.detection-dossier.v1"))
        (rev (if dossier-contract (.ref dossier-contract 'target-contract-revision) "1")))
    (string-join
     (list ":PROPERTIES:"
           ":ID: det-YYYY-NNN"
           (string-append ":CONTRACT_ID: " cid)
           (string-append ":CONTRACT_REVISION: " rev)
           ":DETECTION_ID: DET-YYYY-NNN"
           ":RULE_ID: <select-from-orgContract.registeredRuleIds>"
           ":SUBDOMAIN: <bound-subdomain-for-RULE_ID>"
           ":PROFILE: <bound-profile-for-SUBDOMAIN>"
           ":PATHOLOGY: <bound-pathology-for-RULE_ID>"
           ":DE_MODULE: <bound-de-module>"
           ":TARGET_REPO: <git-remote-url>"
           ":TARGET_COMMIT: <40-char-sha>"
           ":TARGET_FILE: <repo-relative-path>"
           ":TARGET_LINES: <start-end>"
           ":SEVERITY: <critical|high|medium>"
           ":STATUS: CONFIRMED_AND_PROVEN"
           ":END:"
           "#+TITLE: DET-YYYY-NNN — <LLM_MINE: concise defect title>"
           "#+COMMENT: STRICT EMACS ORG-MODE SYNTAX ONLY — use * / ** headings, ~code~ or =verbatim=, *bold*, [[url][label]], and #+begin_src <lang> ... #+end_src. NEVER emit Markdown syntax (triple backticks, ## headings, **bold**, inline backticks, or [text](url)); DE Orgize rejects MARKDOWN_IN_ORG."
           ""
           "* Summary"
           "<LLM_MINE: root cause summary grounded in exact source lines>"
           ""
           "* Root Cause Code"
           "#+begin_src <lang>"
           "<LLM_MINE: exact verified source lines>"
           "#+end_src"
           ""
           "* Discovery & 9-Layer Execution Evidence"
           "<LLM_MINE: scanner hotspot, Quint ITF digest, Base-Fail -> Patch-Pass witness>"
           ""
           "* Candidate Fix Pattern"
           "<LLM_MINE: minimal isolated diff>"
           ""
           "* Nine-Pillar Verification Checklist (PR01-PR09)"
           "- [X] *PR01* <LLM_MINE>"
           "- [X] *PR02* <LLM_MINE>"
           "- [X] *PR03* <LLM_MINE>"
           "- [X] *PR04* <LLM_MINE>"
           "- [X] *PR05* <LLM_MINE>"
           "- [X] *PR06* <LLM_MINE>"
           "- [X] *PR07* <LLM_MINE>"
           "- [X] *PR08* <LLM_MINE>"
           "- [X] *PR09* <LLM_MINE>")
     "\n")))

(def (project-llm-org-contract rule-contract dossier-contract active-subdomains)
  (let* ((subs (if rule-contract (.ref rule-contract 'subdomain-profiles) CanonicalSubdomainProfileRegistry))
         (all-rules (if rule-contract (.ref rule-contract 'rules) '()))
         (filtered-rules
          (if (pair? active-subdomains)
            (filter (lambda (r) (member (.ref r 'subdomain) active-subdomains)) all-rules)
            all-rules))
         (eff-rules (if (pair? filtered-rules) filtered-rules all-rules))
         (defs (if dossier-contract (.ref dossier-contract 'orgize-contract-defs) '())))
    (.o (schema := "deterministic-engineering.org-contract-projection.v1")
        (rule-contract-id := (if rule-contract (.ref rule-contract 'contract-id) "de.rule-id-contract.v1"))
        (dossier-contract-id := (if dossier-contract (.ref dossier-contract 'target-contract-id) "de.detection-dossier.v1"))
        (dossier-contract-revision := (if dossier-contract (.ref dossier-contract 'target-contract-revision) "1"))
        (rule-id-grammar := (if rule-contract (.ref rule-contract 'rule-id-regex) "^[A-Z]{3,5}-P[1-4]-[A-Z0-9]+(-[A-Z0-9]+)*$"))
        (detection-id-grammar := (if rule-contract (.ref rule-contract 'detection-id-regex) "^DET-[0-9]{4}-[0-9]{3,}$"))
        (subdomain-profiles := subs)
        (registered-rules := eff-rules)
        (total-registered-rules := (length all-rules))
        (required-root-props := (if dossier-contract (.ref dossier-contract 'required-root-props) '()))
        (allowed-statuses := (if dossier-contract (.ref dossier-contract 'allowed-statuses) '()))
        (required-sections := (if dossier-contract (.ref dossier-contract 'required-sections) '()))
        (required-pillars := (if dossier-contract (.ref dossier-contract 'required-pillars) '()))
        (org-contract-assertions := (org-contract-defs->summary defs))
        (org-skeleton-template := (build-org-skeleton-template dossier-contract))
        (action-authorized? := #f))))
