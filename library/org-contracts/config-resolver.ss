;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Functional Unified DE Project Configuration Resolver.
;;;
;;; Unifies ALL THREE declarative configuration surfaces into ONE canonical
;;; NixOS-style DE `Config` POO value validated by ONE native Yuanxu JSON Schema
;;; contract (`:tao3k/yuanxu/modules/json-schema/json-schema-contract`):
;;;   1. `.org` embedded `#+begin_src scheme :de-config` or `#+begin_src json :de-config`
;;;      blocks extracted strictly via native Orgize AST (`org-source-element-graph`).
;;;   2. Pure S-expression `(de-config ...)` read cleanly via zero-`eval` datum `read`.
;;;   3. JSON inline object / JSON string / `.json` file via official `:std/encoding/json`
;;;      and `:tao3k/yuanxu/configuration/json` (`config-json-file`, `config-defaults`).
;;;
;;; Architectural Invariant:
;;;   - Core `agentic-ai-lab/modules/graph-engine` capabilities (Progressive Org,
;;;     ASCENT, Temporal Causality, Orgize `:org-contract`) are ALWAYS built-in
;;;     and NEVER configured here.
;;;   - This module governs ONLY optional domain modules (DE subdomains/modules),
;;;     optional formal verification libraries (Quint/Lean + bounds/families),
;;;     and target languages — all `enable: #f` by default until the project
;;;     or AI explicitly enables them.
(import (only-in :clan/poo/object .def .o .ref .slot? .all-slots object? object<-alist)
        (only-in :clan/poo/type validate)
        (only-in :gerbil/core string-contains string-join)
        (only-in :std/encoding/json JSONReadOptions current-json-read-options read-json)
        (only-in :std/error exception->string)
        (only-in :std/list/list delete-duplicates/hash filter filter-map)
        (only-in :std/list/walist PureAList? walist->list)
        (only-in :std/string/misc string-trim)
        (only-in :orgize/languages/org/modules/org-elements/source-interface
                 org-source-element-graph)
        (only-in :orgize/languages/org/modules/org-elements/values
                 org-element-graph-records
                 org-element-graph-field-of)
        (only-in :tao3k/yuanxu/configuration/json config-defaults config-json-file)
        (only-in :tao3k/yuanxu/modules/json-schema/json-schema-contract
                 yuanxu-json-schema->contract)
        (rename-in (only-in :deterministic-engineering/config Config)
                   (Config DeRootDefaultConfig)))

(export DeProjectConfigJsonSchema
        DeProjectConfigContract
        DeResolvedConfig.
        quint-bound->max-steps
        parse-de-config-sexp
        parse-de-config-json
        parse-de-config-org
        load-de-config-json-file
        resolve-de-config-overlay
        project-de-config-schema)

(def +max-de-config-bytes+ 65536)

(def (opt-slot obj (key :- :symbol) default)
  (if (and (object? obj) (.slot? obj key))
    (.ref obj key)
    default))

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (sym->str x) => :string
  (cond
   ((string? x) (using (x :- :string) x))
   ((symbol? x) (symbol->string x))
   (else "")))

(def (str->sym x)
  (cond
   ((symbol? x) x)
   ((non-empty-str? x) (string->symbol x))
   (else #f)))

(def (canonical-key-sym k)
  (let ((s (string-downcase (sym->str k))))
    (cond
     ((or (equal? s "formallibraries") (equal? s "formal_libraries") (equal? s "formal-libraries"))
      'formal-libraries)
     ((or (equal? s "requirezerosorry") (equal? s "require_zero_sorry")
          (equal? s "require-zero-sorry") (equal? s "require-zero-sorry?"))
      'require-zero-sorry?)
     ((or (equal? s "corebases") (equal? s "core_bases") (equal? s "core-bases"))
      'core-bases)
     ((or (equal? s "defaultactivation") (equal? s "default_activation") (equal? s "default-activation"))
      'default-activation)
     ((non-empty-str? s) (string->symbol s))
     (else #f))))

(def (normalize-string-list xs) => :list
  (cond
   ((list? xs)
    (let ((res (delete-duplicates/hash
                (filter non-empty-str?
                        (map (lambda (x) (string-trim (sym->str x))) xs)))))
      (using (res :- :list) res)))
   ((vector? xs)
    (normalize-string-list (vector->list xs)))
   ((non-empty-str? xs)
    (list (string-trim xs)))
   ((symbol? xs)
    (list (symbol->string xs)))
   (else '())))

(def (bool-like v (default :- :boolean)) => :boolean
  (cond
   ((boolean? v) (using (v :- :boolean) v))
   ((string? v)
    (let ((d (string-downcase (string-trim v))))
      (cond
       ((member d '("true" "on" "yes" "1" "#t")) #t)
       ((member d '("false" "off" "no" "0" "#f")) #f)
       (else default))))
   ((symbol? v)
    (bool-like (symbol->string v) default))
   (else default)))

;;; Single Canonical JSON Schema governing optional DE project configuration.
;;; Compiled ONCE into a sealed Yuanxu `:clan/poo/type` contract via
;;; `yuanxu-json-schema->contract`.
(def DeProjectConfigJsonSchema
  '((type . "object")
    (properties
     . ((subdomains
         . ((type . "object")
            (additionalProperties
             . ((type . "object")
                (properties
                 . ((enable . ((type . "boolean")))
                    (profile . ((type . "string")))
                    (modules . ((type . "array")
                                (items . ((type . "string")))))))))))
        (formal-libraries
         . ((type . "object")
            (properties
             . ((quint
                 . ((type . "object")
                    (properties
                     . ((enable . ((type . "boolean")))
                        (bound . ((type . "string")))
                        (timeout . ((type . "integer") (minimum . 1)))
                        (families . ((type . "array")
                                     (items . ((type . "string")))))))))
                (lean
                 . ((type . "object")
                    (properties
                     . ((enable . ((type . "boolean")))
                        (timeout . ((type . "integer") (minimum . 1)))
                        (require-zero-sorry? . ((type . "boolean")))
                        (core-bases . ((type . "array")
                                       (items . ((type . "string")))))))))))))
        (languages
         . ((type . "object")
            (additionalProperties
             . ((type . "object")
                (properties
                 . ((enable . ((type . "boolean")))))))))))))

(def DeProjectConfigContract
  (yuanxu-json-schema->contract 'de/project-config DeProjectConfigJsonSchema))

(def (quint-bound->max-steps bound) => :fixnum
  (let ((s (string-downcase (string-trim (sym->str bound)))))
    (cond
     ((or (equal? s "bound.quick") (equal? s "quick")) 6)
     ((or (equal? s "bound.deep") (equal? s "deep")) 16)
     ((or (equal? s "bound.exhaustive") (equal? s "exhaustive")) 24)
     (else 10))))

(.def DeResolvedConfig.
  kind: 'deterministic-engineering.resolved-config.v1
  valid?: #t
  schema-validated?: #t
  source-format: "none"
  activation-mode: "ai-on-demand-discovery"
  project-config-loaded?: #f
  project-config-source: ""
  effective-config: #f
  enabled-subdomains: '()
  enabled-modules: '()
  quint-enabled?: #f
  quint-bound: "bound.standard"
  quint-max-steps: 10
  quint-families: '()
  lean-enabled?: #f
  lean-require-zero-sorry?: #t
  lean-core-bases: '()
  enabled-languages: '()
  violations: '())

;;; Convert an arbitrary JSON / hash-table / alist / POO value into a canonical
;;; normalized POO overlay compatible with `DeProjectConfigContract`.
(def (normalize-subdomain-entry raw)
  (cond
   ((boolean? raw) (.o enable: raw))
   ((object? raw)
    (let* ((en (bool-like (opt-slot raw 'enable #t) #t))
           (prof (opt-slot raw 'profile #f))
           (mods (opt-slot raw 'modules #f))
           (pairs (list (cons 'enable en)))
           (pairs (if (non-empty-str? prof) (cons (cons 'profile prof) pairs) pairs))
           (pairs (if mods (cons (cons 'modules (normalize-string-list mods)) pairs) pairs)))
      (object<-alist (reverse pairs))))
   ((hash-table? raw)
    (normalize-subdomain-entry (json-value->poo raw)))
   ((and (list? raw) (pair? raw))
    (normalize-subdomain-entry (sexp-kv-list->poo raw)))
   (else (.o enable: #t))))

(def (normalize-quint-entry raw)
  (cond
   ((boolean? raw) (.o enable: raw))
   ((object? raw)
    (let* ((en (bool-like (opt-slot raw 'enable #t) #t))
           (b (opt-slot raw 'bound #f))
           (b-str (cond ((non-empty-str? b) b) ((symbol? b) (symbol->string b)) (else #f)))
           (has-to? (.slot? raw 'timeout))
           (to (and has-to? (.ref raw 'timeout)))
           (fams (opt-slot raw 'families #f))
           (pairs (list (cons 'enable en)))
           (pairs (if b-str (cons (cons 'bound b-str) pairs) pairs))
           (pairs (if has-to? (cons (cons 'timeout to) pairs) pairs))
           (pairs (if fams (cons (cons 'families (normalize-string-list fams)) pairs) pairs)))
      (object<-alist (reverse pairs))))
   ((hash-table? raw) (normalize-quint-entry (json-value->poo raw)))
   ((and (list? raw) (pair? raw)) (normalize-quint-entry (sexp-kv-list->poo raw)))
   (else (.o enable: #t))))

(def (normalize-lean-entry raw)
  (cond
   ((boolean? raw) (.o enable: raw))
   ((object? raw)
    (let* ((en (bool-like (opt-slot raw 'enable #t) #t))
           (has-to? (.slot? raw 'timeout))
           (to (and has-to? (.ref raw 'timeout)))
           (rzs (if (.slot? raw 'require-zero-sorry?)
                  (bool-like (.ref raw 'require-zero-sorry?) #t)
                  #f))
           (has-rzs? (.slot? raw 'require-zero-sorry?))
           (bases (opt-slot raw 'core-bases #f))
           (pairs (list (cons 'enable en)))
           (pairs (if has-to? (cons (cons 'timeout to) pairs) pairs))
           (pairs (if has-rzs? (cons (cons 'require-zero-sorry? rzs) pairs) pairs))
           (pairs (if bases (cons (cons 'core-bases (normalize-string-list bases)) pairs) pairs)))
      (object<-alist (reverse pairs))))
   ((hash-table? raw) (normalize-lean-entry (json-value->poo raw)))
   ((and (list? raw) (pair? raw)) (normalize-lean-entry (sexp-kv-list->poo raw)))
   (else (.o enable: #t))))

(def (normalize-language-entry raw)
  (cond
   ((boolean? raw) (.o enable: raw))
   ((object? raw)
    (.o enable: (bool-like (opt-slot raw 'enable #t) #t)))
   ((hash-table? raw) (normalize-language-entry (json-value->poo raw)))
   ((and (list? raw) (pair? raw)) (normalize-language-entry (sexp-kv-list->poo raw)))
   (else (.o enable: #t))))

(def (json-value->poo value)
  (cond
   ((PureAList? value)
    (object<-alist
     (filter-map
      (lambda (row)
        (let ((ks (canonical-key-sym (car row))))
          (and ks (cons ks (json-value->poo (cdr row))))))
      (walist->list value))))
   ((hash-table? value)
    (let ((acc '()))
      (hash-for-each
       (lambda (k v)
         (let ((ks (canonical-key-sym k)))
           (when ks
             (set! acc (cons (cons ks (json-value->poo v)) acc)))))
       value)
      (object<-alist (reverse acc))))
   ((object? value) value)
   ((vector? value) (map json-value->poo (vector->list value)))
   ((list? value)
    (if (and (pair? value) (pair? (car value))
             (or (symbol? (caar value)) (string? (caar value))))
      ;; alist
      (object<-alist
       (filter-map
        (lambda (row)
          (and (pair? row)
               (let ((ks (canonical-key-sym (car row))))
                 (and ks (cons ks (json-value->poo (cdr row)))))))
        value))
      (map json-value->poo value)))
   (else value)))

(def (sexp-kv-list->poo (forms :- :list))
  (let ((pairs
         (filter-map
          (lambda (item)
            (cond
             ((and (list? item) (>= (length item) 2)
                   (or (symbol? (car item)) (string? (car item))))
              (let ((k (canonical-key-sym (car item)))
                    (rest (cdr item)))
                (and k
                     (cons k
                           (cond
                            ((and (memq k '(modules families core-bases))
                                  (or (> (length rest) 1)
                                      (and (= (length rest) 1) (not (list? (car rest))))))
                             (normalize-string-list rest))
                            ((= (length rest) 1)
                             (sexp-datum->value (car rest)))
                            (else
                             (sexp-section->poo k rest)))))))
             ((or (symbol? item) (string? item))
              (let ((k (canonical-key-sym item)))
                (and k (cons k (.o enable: #t)))))
             (else #f)))
          forms)))
    (object<-alist pairs)))

(def (sexp-datum->value d)
  (cond
   ((or (boolean? d) (number? d) (string? d)) d)
   ((symbol? d)
    (let ((s (string-downcase (symbol->string d))))
      (cond
       ((member s '("true" "on")) #t)
       ((member s '("false" "off")) #f)
       (else (symbol->string d)))))
   ((list? d)
    (if (and (pair? d) (eq? (car d) 'quote) (= (length d) 2))
      (sexp-datum->value (cadr d))
      (if (and (pair? d) (list? (car d)))
        (sexp-kv-list->poo d)
        (map sexp-datum->value d))))
   (else d)))

(def (sexp-section->poo (section-key :- :symbol) (entries :- :list))
  (let ((pairs
         (filter-map
          (lambda (entry)
            (cond
             ;; Shorthand: (subdomains concurrency adp-core)
             ((or (symbol? entry) (string? entry))
              (let ((k (canonical-key-sym entry)))
                (and k (cons k (.o enable: #t)))))
             ;; Full NixOS-style: (concurrency (enable #t) (modules "de/concurrency/..."))
             ((and (list? entry) (pair? entry)
                   (or (symbol? (car entry)) (string? (car entry))))
              (let ((k (canonical-key-sym (car entry)))
                    (body (cdr entry)))
                (and k
                     (cons k
                           (cond
                            ((null? body) (.o enable: #t))
                            ((and (= (length body) 1) (boolean? (car body)))
                             (.o enable: (car body)))
                            (else (sexp-kv-list->poo body)))))))
             (else #f)))
          entries)))
    (object<-alist pairs)))

(def (normalize-de-overlay-poo raw-obj)
  (let* ((obj (cond
               ((object? raw-obj) raw-obj)
               ((hash-table? raw-obj) (json-value->poo raw-obj))
               ((PureAList? raw-obj) (json-value->poo raw-obj))
               (else (.o))))
         ;; Unwrap `programs.deterministic-engineering` if caller supplied full NixOS root
         (inner (if (and (.slot? obj 'programs)
                         (object? (.ref obj 'programs))
                         (.slot? (.ref obj 'programs) 'deterministic-engineering))
                  (.ref (.ref obj 'programs) 'deterministic-engineering)
                  obj))
         (pairs '()))
    ;; Subdomains
    (when (.slot? inner 'subdomains)
      (let ((raw-subs (.ref inner 'subdomains)))
        (cond
         ((object? raw-subs)
          (let ((sub-pairs
                 (map (lambda (k)
                        (cons (canonical-key-sym k)
                              (normalize-subdomain-entry (.ref raw-subs k))))
                      (.all-slots raw-subs))))
            (set! pairs (cons (cons 'subdomains (object<-alist sub-pairs)) pairs))))
         ((or (list? raw-subs) (vector? raw-subs))
          (let ((sub-pairs
                 (map (lambda (s) (cons (canonical-key-sym s) (.o enable: #t)))
                      (normalize-string-list raw-subs))))
            (set! pairs (cons (cons 'subdomains (object<-alist sub-pairs)) pairs)))))))
    ;; Formal Libraries
    (when (.slot? inner 'formal-libraries)
      (let ((raw-fl (.ref inner 'formal-libraries)))
        (cond
         ((object? raw-fl)
          (let ((fl-pairs '()))
            (when (.slot? raw-fl 'quint)
              (set! fl-pairs (cons (cons 'quint (normalize-quint-entry (.ref raw-fl 'quint))) fl-pairs)))
            (when (.slot? raw-fl 'lean)
              (set! fl-pairs (cons (cons 'lean (normalize-lean-entry (.ref raw-fl 'lean))) fl-pairs)))
            (when (pair? fl-pairs)
              (set! pairs (cons (cons 'formal-libraries (object<-alist (reverse fl-pairs))) pairs)))))
         ((or (list? raw-fl) (vector? raw-fl))
          (let ((fl-pairs
                 (filter-map
                  (lambda (s)
                    (let ((k (canonical-key-sym s)))
                      (and (memq k '(quint lean)) (cons k (.o enable: #t)))))
                  (normalize-string-list raw-fl))))
            (when (pair? fl-pairs)
              (set! pairs (cons (cons 'formal-libraries (object<-alist fl-pairs)) pairs))))))))
    ;; Languages
    (when (.slot? inner 'languages)
      (let ((raw-langs (.ref inner 'languages)))
        (cond
         ((object? raw-langs)
          (let ((l-pairs
                 (map (lambda (k)
                        (cons (canonical-key-sym k)
                              (normalize-language-entry (.ref raw-langs k))))
                      (.all-slots raw-langs))))
            (set! pairs (cons (cons 'languages (object<-alist l-pairs)) pairs))))
         ((or (list? raw-langs) (vector? raw-langs))
          (let ((l-pairs
                 (map (lambda (s) (cons (canonical-key-sym s) (.o enable: #t)))
                      (normalize-string-list raw-langs))))
            (set! pairs (cons (cons 'languages (object<-alist l-pairs)) pairs)))))))
    (object<-alist (reverse pairs))))

;;; Surface 2: Pure zero-`eval` S-expression config parser.
;;; Accepts `(de-config (subdomains ...) (formal-libraries ...) (languages ...))`
;;; or bare section clauses `((subdomains ...) ...)`.
(def (parse-de-config-sexp sexp-text)
  (if (or (not (non-empty-str? sexp-text))
          (> (string-length sexp-text) +max-de-config-bytes+))
    (values (.o) '())
    (with-catch
     (lambda (exn)
       (values (.o) (list (string-append "sexp-parse-error: " (exception->string exn)))))
     (lambda ()
       (let ((forms
              (call-with-input-string sexp-text
                (lambda (port)
                  (let loop ((acc '()))
                    (let ((d (read port)))
                      (if (eof-object? d)
                        (reverse acc)
                        (loop (cons d acc)))))))))
         (let loop ((rest forms) (acc (.o)))
           (if (null? rest)
             (values (normalize-de-overlay-poo acc) '())
             (let* ((form (car rest))
                    (clauses (cond
                              ((and (list? form) (pair? form)
                                    (memq (car form) '(de-config deterministic-engineering config)))
                               (cdr form))
                              ((and (list? form) (pair? form)
                                    (memq (canonical-key-sym (car form))
                                          '(subdomains formal-libraries languages)))
                               (list form))
                              (else '())))
                    (section-pairs
                     (filter-map
                      (lambda (clause)
                        (and (list? clause) (pair? clause)
                             (let ((sk (canonical-key-sym (car clause))))
                               (and (memq sk '(subdomains formal-libraries languages))
                                    (cons sk (sexp-section->poo sk (cdr clause)))))))
                      clauses))
                    (cur (object<-alist section-pairs)))
               (loop (cdr rest) (config-defaults acc cur))))))))))

;;; Surface 3: Pure JSON config parser (inline JSON string, hash-table, alist, or POO)
;;; using official `:std/encoding/json` `read-json` (`key-as-symbol: #t`).
(def (parse-de-config-json raw-json)
  (cond
   ((not raw-json) (values (.o) '()))
   ((string? raw-json)
    (let ((trimmed (string-trim raw-json)))
      (if (or (not (non-empty-str? trimmed))
              (> (string-length trimmed) +max-de-config-bytes+))
        (values (.o) '())
        (with-catch
         (lambda (exn)
           (values (.o) (list (string-append "json-parse-error: " (exception->string exn)))))
         (lambda ()
           (let ((parsed
                  (call-with-input-string trimmed
                    (lambda (port)
                      (parameterize ((current-json-read-options (JSONReadOptions key-as-symbol: #t)))
                        (read-json port))))))
             (values (normalize-de-overlay-poo (json-value->poo parsed)) '())))))))
   ((or (hash-table? raw-json) (object? raw-json) (PureAList? raw-json) (list? raw-json))
    (values (normalize-de-overlay-poo (json-value->poo raw-json)) '()))
   (else (values (.o) (list "json-parse-error: unsupported deConfig value")))))

;;; Direct `.json` file loader backed by Yuanxu's official `config-json-file`.
(def (load-de-config-json-file (path : :string))
  (let* ((doc (config-json-file path))
         (val (.ref doc 'value)))
    (normalize-de-overlay-poo val)))

;;; Surface 1: Pure `.org` config extractor via native Orgize AST (`src-block`).
;;; Supports BOTH `#+begin_src scheme :de-config` AND `#+begin_src json :de-config`.
(def (src-block-is-de-config? (fof :- :procedure) (rec :~ object?)) => :boolean
  (let ((hkeys (fof rec "header-key"))
        (hparams (fof rec "header-parameters")))
    (if (or (and (list? hkeys) (member "de-config" hkeys))
            (and (string? hparams) (string-contains (string-downcase hparams) ":de-config")))
      #t #f)))

(def (parse-de-config-org raw-org)
  (if (or (not (non-empty-str? raw-org))
          (> (string-length raw-org) +max-de-config-bytes+))
    (values (.o) '())
    (with-catch
     (lambda (exn)
       (values (.o) (list (string-append "org-config-parse-error: " (exception->string exn)))))
     (lambda ()
       (let* ((view (org-source-element-graph raw-org))
              (fof (org-element-graph-field-of view))
              (blocks (filter (lambda (r)
                                (and (equal? (.ref r 'kind) "src-block")
                                     (src-block-is-de-config? fof r)))
                              (org-element-graph-records view))))
         (let loop ((rest blocks) (acc (.o)) (errs '()))
           (if (null? rest)
             (values (normalize-de-overlay-poo acc) (reverse errs))
             (let* ((blk (car rest))
                    (lang (string-downcase (string-trim (or (fof blk "language") ""))))
                    (body (or (fof blk "body") "")))
               (let-values (((parsed perrs)
                             (cond
                              ((member lang '("scheme" "gerbil" "lisp" "sexp"))
                               (parse-de-config-sexp body))
                              ((equal? lang "json")
                               (parse-de-config-json body))
                              (else
                               (values (.o) (list (string-append "unsupported :de-config language: " lang)))))))
                 (loop (cdr rest)
                       (config-defaults acc parsed)
                       (append (reverse perrs) errs)))))))))))

;;; Canonical baseline `programs.deterministic-engineering` POO stripped to the
;;; JSON-Schema-validated shape (`subdomains`, `formal-libraries`, `languages`).
(def (default-de-config-surface (base-config DeRootDefaultConfig))
  (let* ((progs (opt-slot base-config 'programs (.o)))
         (de (opt-slot progs 'deterministic-engineering (.o)))
         (raw-subs (opt-slot de 'subdomains (.o)))
         (raw-fl (opt-slot de 'formal-libraries (.o)))
         (raw-langs (opt-slot de 'languages (.o))))
    (normalize-de-overlay-poo
     (.o subdomains: raw-subs
         formal-libraries: raw-fl
         languages: raw-langs))))

;;; Pure Functional Unified 3-Layer Config Resolver.
;;; Precedence (NixOS Modules style via Yuanxu `config-defaults`):
;;;   Layer 1: DE Library Defaults (all `enable: #f`)
;;;   Layer 2: Optional Target Project Config (`project-config-{org,sexp,json}`)
;;;   Layer 3: Optional AI Runtime Overlay (`config-{org,sexp,json}` + legacy lists)
;;; Validates the merged canonical POO object through `DeProjectConfigContract`
;;; (`yuanxu-json-schema->contract`) and returns a structured `DeResolvedConfig.`.
(def (resolve-de-config-overlay
      base-config: (base-config DeRootDefaultConfig)
      project-config-org: (project-config-org #f)
      project-config-sexp: (project-config-sexp #f)
      project-config-json: (project-config-json #f)
      project-config-source: (project-config-source "")
      config-org: (config-org #f)
      config-sexp: (config-sexp #f)
      config-json: (config-json #f)
      explicit-subdomains: (explicit-subdomains '())
      activate-modules: (activate-modules '()))
  (let*-values (((defaults) (default-de-config-surface base-config))
                ((proj-org-ov proj-org-errs) (parse-de-config-org project-config-org))
                ((proj-sexp-ov proj-sexp-errs) (parse-de-config-sexp project-config-sexp))
                ((proj-json-ov proj-json-errs) (parse-de-config-json project-config-json))
                ((org-ov org-errs) (parse-de-config-org config-org))
                ((sexp-ov sexp-errs) (parse-de-config-sexp config-sexp))
                ((json-ov json-errs) (parse-de-config-json config-json)))
    (let* ((has-proj? (or (pair? (.all-slots proj-org-ov))
                          (pair? (.all-slots proj-sexp-ov))
                          (pair? (.all-slots proj-json-ov))))
           (has-org? (pair? (.all-slots org-ov)))
           (has-sexp? (pair? (.all-slots sexp-ov)))
           (has-json? (pair? (.all-slots json-ov)))
           (explicit-subs-norm (normalize-string-list explicit-subdomains))
           (explicit-mods-norm (normalize-string-list activate-modules))
           (legacy-ov
            (if (pair? explicit-subs-norm)
              (.o subdomains:
                  (object<-alist
                   (map (lambda (s) (cons (canonical-key-sym s) (.o enable: #t)))
                        explicit-subs-norm)))
              (.o)))
           (p1 (config-defaults defaults proj-org-ov))
           (p2 (config-defaults p1 proj-sexp-ov))
           (p3 (config-defaults p2 proj-json-ov))
           (merged1 (config-defaults p3 org-ov))
           (merged2 (config-defaults merged1 sexp-ov))
           (merged3 (config-defaults merged2 json-ov))
           (effective (normalize-de-overlay-poo (config-defaults merged3 legacy-ov)))
           (parse-errs (append proj-org-errs proj-sexp-errs proj-json-errs
                               org-errs sexp-errs json-errs))
           (schema-err
            (with-catch
             (lambda (exn) (list (string-append "json-schema-validation-error: " (exception->string exn))))
             (lambda ()
               (validate DeProjectConfigContract effective)
               '())))
           (all-errs (append parse-errs schema-err))
           (valid? (null? all-errs))
           (subs-obj (opt-slot effective 'subdomains (.o)))
           (enabled-subs
            (delete-duplicates/hash
             (filter-map
              (lambda (k)
                (let ((entry (.ref subs-obj k)))
                  (and (object? entry)
                       (eq? (opt-slot entry 'enable #f) #t)
                       (symbol->string k))))
              (.all-slots subs-obj))))
           (sub-mods
            (apply append
                   (map (lambda (k)
                          (let ((entry (.ref subs-obj k)))
                            (if (and (object? entry) (eq? (opt-slot entry 'enable #f) #t))
                              (normalize-string-list (opt-slot entry 'modules '()))
                              '())))
                        (.all-slots subs-obj))))
           (all-mods (delete-duplicates/hash (append sub-mods explicit-mods-norm)))
           (fl-obj (opt-slot effective 'formal-libraries (.o)))
           (q-obj (opt-slot fl-obj 'quint (.o)))
           (l-obj (opt-slot fl-obj 'lean (.o)))
           (q-bound-str (let ((b (opt-slot q-obj 'bound "bound.standard")))
                          (if (symbol? b) (symbol->string b) b)))
           (langs-obj (opt-slot effective 'languages (.o)))
           (enabled-langs
            (delete-duplicates/hash
             (filter-map
              (lambda (k)
                (let ((entry (.ref langs-obj k)))
                  (and (object? entry)
                       (eq? (opt-slot entry 'enable #f) #t)
                       (symbol->string k))))
              (.all-slots langs-obj))))
           (fmt-count (+ (if has-org? 1 0) (if has-sexp? 1 0) (if has-json? 1 0)))
           (src-fmt
            (cond
             ((and has-proj? (> fmt-count 0)) "project+ai-merged")
             ((> fmt-count 1) "merged")
             (has-org? "org")
             (has-sexp? "sexp")
             (has-json? "json")
             (has-proj? "project-config")
             ((or (pair? explicit-subs-norm) (pair? explicit-mods-norm)) "explicit-list")
             (else "none")))
           (act-mode
            (cond
             ((not valid?) "de-config-rejected")
             ((or (pair? enabled-subs) (pair? all-mods)
                  (eq? (opt-slot q-obj 'enable #f) #t)
                  (eq? (opt-slot l-obj 'enable #f) #t))
              (cond
               ((and has-proj? (> fmt-count 0)) "project+ai-declarative-de-config")
               ((> fmt-count 0) "ai-declarative-de-config")
               (has-proj? "project-declarative-de-config")
               (else "ai-driven-explicit-subdomains")))
             (else "ai-on-demand-discovery"))))
      (.o (:: @ DeResolvedConfig.)
          (valid? := valid?)
          (schema-validated? := (null? schema-err))
          (source-format := src-fmt)
          (activation-mode := act-mode)
          (project-config-loaded? := has-proj?)
          (project-config-source := (if has-proj? (or project-config-source "") ""))
          (effective-config := effective)
          (enabled-subdomains := enabled-subs)
          (enabled-modules := all-mods)
          (quint-enabled? := (eq? (opt-slot q-obj 'enable #f) #t))
          (quint-bound := q-bound-str)
          (quint-max-steps := (quint-bound->max-steps q-bound-str))
          (quint-families := (normalize-string-list (opt-slot q-obj 'families '())))
          (lean-enabled? := (eq? (opt-slot l-obj 'enable #f) #t))
          (lean-require-zero-sorry? := (eq? (opt-slot l-obj 'require-zero-sorry? #t) #t))
          (lean-core-bases := (normalize-string-list (opt-slot l-obj 'core-bases '())))
          (enabled-languages := enabled-langs)
          (violations := all-errs)))))

;;; Converts a Scheme alist schema into a JSON-serializable hash-table for LLM wire projection.
(def (alist-schema->json-wire v)
  (cond
   ((and (list? v) (pair? v) (pair? (car v))
         (or (symbol? (caar v)) (string? (caar v))))
    (let ((ht (make-hash-table)))
      (for-each (lambda (kv)
                  (when (pair? kv)
                    (hash-put! ht (sym->str (car kv)) (alist-schema->json-wire (cdr kv)))))
                v)
      ht))
   ((list? v) (map alist-schema->json-wire v))
   ((symbol? v) (symbol->string v))
   (else v)))

;;; Projects the NixOS-style optional DE configuration schema + S-expr/Org/JSON
;;; authoring guidance onto the LLM's Turn-1 discovery payload.
(def (project-de-config-schema (base-config DeRootDefaultConfig))
  (let* ((defaults (default-de-config-surface base-config))
         (subs-obj (opt-slot defaults 'subdomains (.o)))
         (langs-obj (opt-slot defaults 'languages (.o)))
         (avail-subs (map symbol->string (.all-slots subs-obj)))
         (avail-langs (map symbol->string (.all-slots langs-obj))))
    (list->hash-table
     (list
      (cons "schemaVersion" "de.project-config.v1")
      (cons "architecture"
            "agentic-ai-lab graph-engine (Progressive Org, ASCENT, Temporal Causality, Orgize :org-contract) is always-on built-in. Optional DE subdomains, formal libraries (Quint/Lean), and languages default to enable=#f until enabled declaratively here.")
      (cons "supportedFormats" (list "org" "sexp" "json"))
      (cons "recommendedFormat" "sexp+org")
      (cons "inputFields" (list "deConfigSexp" "deConfigOrg" "deConfig" "ascentRulesSexp" "ascentRulesOrg"))
      (cons "precedence" "DE defaults (enable=#f) < Target Project (.aitia/de-config.{org,sexp,json}) < AI Runtime Overlay")
      (cons "availableSubdomains" avail-subs)
      (cons "availableFormalLibraries" (list "quint" "lean"))
      (cons "quintBounds" (list "bound.quick" "bound.standard" "bound.deep" "bound.exhaustive"))
      (cons "availableLanguages" avail-langs)
      (cons "jsonSchema" (alist-schema->json-wire DeProjectConfigJsonSchema))
      (cons "sexpExample"
            "(de-config (subdomains (concurrency (enable #t)) (adp-core (enable #t))) (formal-libraries (quint (enable #t) (bound \"bound.standard\")) (lean (enable #f))) (languages (rust (enable #t))))")
      (cons "orgExample"
            "#+begin_src scheme :de-config\n(de-config (subdomains (concurrency (enable #t))) (formal-libraries (quint (enable #t) (bound \"bound.standard\"))))\n#+end_src\n#+begin_src scheme :ascent-rules\n(ascent-overlay (org-metadata (focus-depth 3) (lens \"ownership-race\")) (obligation \"ob-lock-order\" (when-subdomain \"concurrency\") (method \"de-quint\") (evidence \"ev:quint-itf\")))\n#+end_src")))))
