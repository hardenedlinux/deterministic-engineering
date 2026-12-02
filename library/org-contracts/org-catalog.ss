;;; -*- Gerbil -*-
;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Scheme Dynamic `.org` DE Engineering Library Catalog Parser,
;;; Toggleable Subdomain Resolver & Natural-Language / Signal Matcher.
;;;
;;; Architectural Contract:
;;;   - Rust (`de_library_loader.rs`) is strictly a thin transport that fetches
;;;     the raw `.org` catalog text from a pinned Git REV (`DE_LIBRARY_ROOT` /
;;;     `DE_LIBRARY_REV`) and computes its SHA-256 digest.
;;;   - Scheme owns 100% of `.org` headline/property parsing, `:SUBDOMAIN:` /
;;;     `:DEFAULT_TOGGLE:` toggle resolution (`auto`, `all`, `sub1,sub2`,
;;;     `+sub,-sub`), natural-language trigger matching, language/path/ASP-lens
;;;     scoring, and dynamic merging into `DeMonitoringProjection.`.
;;;   - Zero I/O, zero `eval`, fail-closed on malformed/oversized inputs.

(import (only-in :clan/poo/object .def .o .ref .slot? object?)
        (only-in :gerbil/core string-contains string-join string-suffix?)
        (only-in :std/list/list append-map delete-duplicates/hash filter filter-map)
        (only-in :std/string/misc string-trim string-prefix?)
        (only-in :orgize/languages/org/modules/org-elements/source-interface
                 org-source-element-graph)
        (only-in :orgize/languages/org/modules/org-elements/values
                 org-element-graph-records
                 org-element-graph-parent-of
                 org-element-graph-field-of))

(export DeOrgCatalogEntry.
        parse-de-org-catalog
        resolve-de-subdomain-toggles
        subdomain-active-for-scanner?
        match-de-org-catalog-entries
        merge-dynamic-de-org-projection)

(def +max-de-org-catalog-bytes+ 262144)

(def (opt-slot obj (key :- :symbol) default)
  (if (and (object? obj) (.slot? obj key))
    (.ref obj key)
    default))

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (str-has-ci? hay needle) => :boolean
  (if (and (non-empty-str? hay)
           (non-empty-str? needle)
           (string-contains (string-downcase hay) (string-downcase needle)))
    #t
    #f))

(def (split-lines text)
  (if (not (string? text))
    '()
    (let ((len (string-length text)))
      (let loop ((i 0) (start 0) (acc '()))
        (cond
         ((>= i len)
          (reverse (cons (substring text start len) acc)))
         ((char=? (string-ref text i) #\newline)
          (let* ((end (if (and (> i start) (char=? (string-ref text (- i 1)) #\return))
                        (- i 1) i)))
            (loop (+ i 1) (+ i 1) (cons (substring text start end) acc))))
         (else (loop (+ i 1) start acc)))))))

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

(.def DeOrgCatalogEntry.
  kind: 'deterministic-engineering.org-catalog-entry.v1
  entry-id: ""
  module-id: ""
  subdomain: "adp-core"
  default-toggle: "auto"
  title: ""
  pathology: ""
  mutability: ""
  g2-class: ""
  severity: "medium"
  languages: '()
  nl-triggers: '()
  path-tokens: '()
  asp-lenses: '()
  quint-model-id: ""
  quint-module: ""
  quint-import-path: ""
  lean-module: ""
  quint-role: "required"
  lean-role: "required"
  dispatch-profile: "dual-protocol-and-conservation"
  lean-core-bases: '("LeanPoo.Functional.ObjectContract" "DeterministicEngineering.Core.Transport")
  invariants: '()
  oracle-profiles: '()
  guidance: "")

(def (derive-dispatch-profile (sub :- :string) (qmod :- :string) (lmod :- :string) (explicit-prof :- :string))
  (cond
   ((non-empty-str? explicit-prof) (string-downcase explicit-prof))
   ((equal? sub "compiler-soundness") "compiler-lowering-and-escape-soundness")
   ((and (not (non-empty-str? qmod)) (non-empty-str? lmod)) "unbounded-algebraic-or-refinement")
   ((and (non-empty-str? qmod) (not (non-empty-str? lmod))) "bounded-state-machine-protocol")
   (else "dual-protocol-and-conservation")))

(def (derive-method-role explicit-role (present? :- :boolean) (default-role :- :string))
  (let ((r (string-downcase (or explicit-role ""))))
    (cond
     ((member r '("required" "optional" "not-applicable")) r)
     ((not present?) "not-applicable")
     (else default-role))))

(def (derive-lean-core-bases (prof :- :string) (explicit-bases :- :list))
  (cond
   ((pair? explicit-bases) explicit-bases)
   ((equal? prof "compiler-lowering-and-escape-soundness")
    '("LeanPoo.Functional.ObjectContract"
      "LeanPoo.Proof.Reuse"
      "DeterministicEngineering.Core.Transport"
      "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness"))
   ((equal? prof "aeneas-llbc-functional-verification")
    '("LeanPoo.Functional.ObjectContract"
      "DeterministicEngineering.Core.Transport"
      "DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness"))
   ((equal? prof "unbounded-algebraic-or-refinement")
    '("LeanPoo.Functional.ObjectContract"
      "LeanPoo.Proof.Reuse"
      "DeterministicEngineering.Core.Transport"
      "DeterministicEngineering.Core.Budget"
      "DeterministicEngineering.Core.Conservation"))
   (else
    '("LeanPoo.Functional.ObjectContract"
      "DeterministicEngineering.Core.Conservation"
      "DeterministicEngineering.Core.Transport"))))

(def (dispatch-profile->quint-responsibility (prof :- :string) (qrole :- :string)) => :string
  (cond
   ((equal? qrole "not-applicable") "")
   ((equal? prof "compiler-lowering-and-escape-soundness")
    "Explore finite construction-escape, lazy-slot, 0-trip guard-hoist, alias-mutation, call/cc reentry, and stale-SSXI counterexample traces (ITF -> O0/O1+ASan repro).")
   (else
    "Explore finite-horizon interleavings, fire MR05 dropped-guard countermodels, and emit live ITF traces for P4-T2 runtime alignment (never claim unbounded forall-N proofs in Quint).")))

(def (dispatch-profile->lean-responsibility (prof :- :string) (lrole :- :string)) => :string
  (cond
   ((equal? lrole "not-applicable") "")
   ((equal? prof "compiler-lowering-and-escape-soundness")
    "Prove exact iff unchecked-lowering soundness, unbounded forall-N ir-pass-sequence closure, and LeanPoo Core.Transport footprint-disjointness frame rule.")
   ((equal? prof "aeneas-llbc-functional-verification")
    "Verify pure functional Lean 4 models extracted via Charon (LLBC) -> Aeneas -> Lean 4 with zero sorry/axiom.")
   (else
    "Prove unbounded forall-N algebraic/conservation invariants, LeanPoo ObjectContract.refine monotonicity, and Core.Transport frame rules.")))

(def (dispatch-profile->bridge-kind (prof :- :string)) => :string
  (cond
   ((equal? prof "compiler-lowering-and-escape-soundness") "typed-ir-to-lean-and-quint")
   ((equal? prof "aeneas-llbc-functional-verification") "aeneas-llbc-to-lean")
   ((equal? prof "unbounded-algebraic-or-refinement") "lean-only-algebraic")
   ((equal? prof "bounded-state-machine-protocol") "quint-only-protocol")
   (else "itf-to-theorem-correspondence")))

(def (org-rec-prop (fof :- :procedure) rec (key :- :string) (default ""))
  (let ((v (and rec (fof rec (string-append "property:" key)))))
    (if (string? v) (string-trim v) default)))

;;; Pure Orgize AST parser for declarative `.org` DE Engineering Library catalogs
;;; (zero hand-written `.org` line parser!).
(def (parse-de-org-catalog raw-org)
  (if (or (not (non-empty-str? raw-org))
          (> (string-length raw-org) +max-de-org-catalog-bytes+))
    '()
    (let* ((view (org-source-element-graph raw-org))
           (fof (org-element-graph-field-of view))
           (pof (org-element-graph-parent-of view))
           (recs (org-element-graph-records view))
           (by-id (make-hash-table))
           (body-by-hl (make-hash-table)))
      (for-each (lambda (r) (hash-put! by-id (.ref r 'id) r)) recs)
      ;; Collect paragraph text under each owning level-1 headline
      (for-each
       (lambda (r)
         (when (equal? (.ref r 'kind) "paragraph")
           (let ((txt (or (fof r "text") (fof r "raw-value") "")))
             (when (non-empty-str? (string-trim txt))
               (let ploop ((pid (pof r)))
                 (let ((pr (and pid (hash-get by-id pid))))
                   (cond
                    ((not pr) (void))
                    ((and (equal? (.ref pr 'kind) "headline")
                          (equal? (fof pr "level") 1))
                     (let ((hid (.ref pr 'id)))
                       (hash-put! body-by-hl hid
                                  (cons (string-trim txt) (or (hash-get body-by-hl hid) '())))))
                    (else (ploop (pof pr))))))))))
       recs)
      (filter-map
       (lambda (r)
         (and (equal? (.ref r 'kind) "headline")
              (equal? (fof r "level") 1)
              (let ((mid (org-rec-prop fof r "DE_MODULE" "")))
                (and (non-empty-str? mid)
                     (let* ((sub (string-downcase (org-rec-prop fof r "SUBDOMAIN" "adp-core")))
                            (qmod (org-rec-prop fof r "QUINT_MODULE" ""))
                            (lmod (org-rec-prop fof r "LEAN_MODULE" ""))
                            (dprof (derive-dispatch-profile sub qmod lmod (org-rec-prop fof r "DISPATCH_PROFILE" "")))
                            (qrole (derive-method-role (org-rec-prop fof r "QUINT_ROLE" "") (non-empty-str? qmod) "required"))
                            (lrole (derive-method-role (org-rec-prop fof r "LEAN_ROLE" "") (non-empty-str? lmod) "required"))
                            (lbases (derive-lean-core-bases dprof (split-csv (org-rec-prop fof r "LEAN_CORE_BASES" "")))))
                       (.o (:: @ DeOrgCatalogEntry.)
                           (entry-id := (let ((eid (org-rec-prop fof r "ID" "")))
                                          (if (non-empty-str? eid) eid (string-append "de-mod:" mid))))
                           (module-id := mid)
                           (subdomain := sub)
                           (default-toggle := (string-downcase (org-rec-prop fof r "DEFAULT_TOGGLE" "auto")))
                           (title := (string-trim (or (fof r "title") "")))
                           (pathology := (org-rec-prop fof r "PATHOLOGY" ""))
                           (mutability := (org-rec-prop fof r "MUTABILITY" ""))
                           (g2-class := (org-rec-prop fof r "G2_CLASS" ""))
                           (severity := (org-rec-prop fof r "SEVERITY" "medium"))
                           (languages := (map string-downcase (split-csv (org-rec-prop fof r "LANGUAGES" ""))))
                           (nl-triggers := (split-csv (org-rec-prop fof r "NL_TRIGGERS" "")))
                           (path-tokens := (map string-downcase (split-csv (org-rec-prop fof r "PATH_TOKENS" ""))))
                           (asp-lenses := (split-csv (org-rec-prop fof r "ASP_LENSES" "")))
                           (quint-model-id := (org-rec-prop fof r "QUINT_MODEL_ID" ""))
                           (quint-module := qmod)
                           (quint-import-path := (org-rec-prop fof r "QUINT_IMPORT_PATH" ""))
                           (lean-module := lmod)
                           (quint-role := qrole)
                           (lean-role := lrole)
                           (dispatch-profile := dprof)
                           (lean-core-bases := lbases)
                           (invariants := (let ((inv (split-csv (org-rec-prop fof r "INVARIANTS" ""))))
                                            (if (null? inv) '("safety") inv)))
                           (oracle-profiles := (split-csv (org-rec-prop fof r "ORACLE_PROFILE" "")))
                           (guidance := (string-trim
                                         (string-join (reverse (or (hash-get body-by-hl (.ref r 'id)) '())) " ")))))))))
       recs))))

;;; ── Toggleable Subdomain Resolver ──────────────────────────────────────────
;;; Supports toggle specs:
;;;   "" / "auto"                       -> default-on core + all signal-matched modules
;;;   "all" / "*"                       -> force-enable ALL catalog subdomains (100% coverage)
;;;   "concurrency,adp-core"            -> explicit allowlist (only listed subdomains ON)
;;;   "+storage-durability,-memory-safety" -> delta over auto baseline
;;;   "all,-distributed-consensus"      -> all subdomains except explicitly removed ones
(def (normalize-toggle-tokens toggle-spec)
  (cond
   ((string? toggle-spec)
    (map string-downcase (split-csv toggle-spec)))
   ((list? toggle-spec)
    (append-map (lambda (x) (if (string? x) (map string-downcase (split-csv x)) '()))
                toggle-spec))
   (else '())))

(def (resolve-de-subdomain-toggles (entries : :list) toggle-spec)
  (let* ((available
          (list-sort string<?
                     (delete-duplicates/hash
                      (filter non-empty-str? (map (lambda (e) (.ref e 'subdomain)) entries)))))
         (tokens (normalize-toggle-tokens toggle-spec))
         (norm-spec (if (null? tokens) "discover" (string-join tokens ",")))
         (has-all? (or (and (member "all" tokens) #t) (and (member "*" tokens) #t)))
         (has-none? (or (null? tokens)
                        (and (member "none" tokens) #t)
                        (and (member "discover" tokens) #t)))
         (bare-pos '())
         (plus-subs '())
         (minus-subs '()))
    (for-each
     (lambda (tok)
       (cond
        ((or (equal? tok "") (equal? tok "discover") (equal? tok "auto")
             (equal? tok "all") (equal? tok "*") (equal? tok "none"))
         (void))
        ((string-prefix? "+" tok)
         (let ((s (string-trim (substring tok 1 (string-length tok)))))
           (when (non-empty-str? s) (set! plus-subs (cons s plus-subs)))))
        ((string-prefix? "-" tok)
         (let ((s (string-trim (substring tok 1 (string-length tok)))))
           (when (non-empty-str? s) (set! minus-subs (cons s minus-subs)))))
        (else
         (set! bare-pos (cons tok bare-pos)))))
     tokens)
    (let* ((removed (delete-duplicates/hash minus-subs))
           (added (delete-duplicates/hash plus-subs))
           (bare (delete-duplicates/hash bare-pos))
           (mode
            (cond
             (has-all? "all")
             ((or (pair? bare) (pair? added)) "explicit")
             (has-none? "discover")
             (else "discover")))
           (forced-on
            (cond
             (has-all? (filter (lambda (s) (not (member s removed))) available))
             ((or (pair? bare) (pair? added))
              (filter (lambda (s) (not (member s removed)))
                      (delete-duplicates/hash (append bare added))))
             (else '())))
           (explicit-disabled
            (cond
             ((or (pair? bare) (pair? added))
              (filter (lambda (s) (not (member s forced-on))) available))
             (else removed))))
      (.o (toggle-spec := norm-spec)
          (mode := mode)
          (available-subdomains := available)
          (forced-on-subdomains := (list-sort string<? forced-on))
          (explicit-disabled-subdomains := (list-sort string<? explicit-disabled))))))

;;; Checks whether a named subdomain probe was explicitly activated by the AI.
;;; Returns #f in default `discover` mode (ZERO unsolicited static alarms!).
(def (subdomain-active-for-scanner? toggle-spec subdomain-name)
  (let* ((target (string-downcase (or subdomain-name "")))
         (tokens (normalize-toggle-tokens toggle-spec)))
    (if (null? tokens)
      #f
      (let ((has-all? (or (and (member "all" tokens) #t) (and (member "*" tokens) #t)))
            (bare-pos '())
            (plus-subs '())
            (minus-subs '()))
        (for-each
         (lambda (tok)
           (cond
            ((or (equal? tok "") (equal? tok "discover") (equal? tok "auto")
                 (equal? tok "all") (equal? tok "*") (equal? tok "none"))
             (void))
            ((string-prefix? "+" tok)
             (set! plus-subs (cons (string-trim (substring tok 1 (string-length tok))) plus-subs)))
            ((string-prefix? "-" tok)
             (set! minus-subs (cons (string-trim (substring tok 1 (string-length tok))) minus-subs)))
            (else
             (set! bare-pos (cons tok bare-pos)))))
         tokens)
        (cond
         ((member target minus-subs) #f)
         ((member target plus-subs) #t)
         (has-all? #t)
         ((member target bare-pos) #t)
         (else #f))))))

(def (path->languages path)
  (let ((p (string-downcase (or path ""))))
    (cond
     ((string-suffix? ".py" p) '("python"))
     ((string-suffix? ".rs" p) '("rust"))
     ((string-suffix? ".go" p) '("go"))
     ((or (string-suffix? ".c" p) (string-suffix? ".h" p)) '("c"))
     ((or (string-suffix? ".cc" p) (string-suffix? ".cpp" p)
          (string-suffix? ".cxx" p) (string-suffix? ".hpp" p)) '("cpp" "c"))
     ((or (string-suffix? ".ts" p) (string-suffix? ".tsx" p) (string-suffix? ".js" p)) '("ts"))
     ((or (string-suffix? ".ss" p) (string-suffix? ".scm" p)) '("scheme"))
     (else '()))))

;;; Pure AI-driven scoring: modules activate ONLY from explicit AI choices
;;; (`explicit-modules`, AI `nlQuery`, AI-toggled `deSubdomains`, or AI-supplied
;;; `focusPaths` + `openEdbSignals`). ZERO machine-hardcoded default-on rules!
(def (score-catalog-entry entry (nl-corpus :- :string) (changed-paths :- :list) (open-edb-signals :- :list) (explicit-modules :- :list) toggle-state)
  (let* ((mid (.ref entry 'module-id))
         (sub (.ref entry 'subdomain))
         (langs (.ref entry 'languages))
         (nl-trigs (.ref entry 'nl-triggers))
         (path-toks (.ref entry 'path-tokens))
         (lenses (.ref entry 'asp-lenses))
         (disabled-subs (opt-slot toggle-state 'explicit-disabled-subdomains '()))
         (forced-on-subs (opt-slot toggle-state 'forced-on-subdomains '()))
         (score 0)
         (reasons '()))
    (if (member sub disabled-subs)
      #f
      (begin
        ;; 1. Explicit AI module selection (highest weight)
        (when (member mid explicit-modules)
          (set! score (+ score 100))
          (set! reasons (cons (string-append "ai-module:" mid) reasons)))
        ;; 2. AI Natural-Language hypothesis trigger match
        (let ((nl-hits (filter (lambda (t) (str-has-ci? nl-corpus t)) nl-trigs)))
          (when (pair? nl-hits)
            (set! score (+ score (* 20 (min 4 (length nl-hits)))))
            (set! reasons (cons (string-append "ai-nl:" (string-join (filter non-empty-str? nl-hits) ",")) reasons))))
        ;; 3. AI explicit Subdomain activation (`deSubdomains`)
        (when (member sub forced-on-subs)
          (set! score (+ score 25))
          (set! reasons (cons (string-append "ai-subdomain:" sub) reasons)))
        ;; 4. AI-selected focusPaths token boost (only if AI actually passed paths!)
        (when (pair? changed-paths)
          (let ((path-hits
                 (delete-duplicates/hash
                  (append-map
                   (lambda (p)
                     (filter (lambda (tok) (str-has-ci? p tok)) path-toks))
                   changed-paths))))
            (when (pair? path-hits)
              (set! score (+ score (* 15 (min 4 (length path-hits)))))
              (set! reasons (cons (string-append "focus-path:" (string-join path-hits ",")) reasons)))))
        ;; 5. AI-supplied ASP Open-EDB signals
        (let ((asp-hits (filter (lambda (l) (member l open-edb-signals)) lenses)))
          (when (pair? asp-hits)
            (set! score (+ score (* 12 (min 4 (length asp-hits)))))
            (set! reasons (cons (string-append "asp:" (string-join asp-hits ",")) reasons))))
        ;; 6. Language affinity tie-breaker (ONLY boosts already AI-matched modules!)
        (when (> score 0)
          (let* ((detected-langs (delete-duplicates/hash (append-map path->languages changed-paths)))
                 (lang-hits (filter (lambda (lg) (member lg langs)) detected-langs)))
            (when (pair? lang-hits)
              (set! score (+ score 5))
              (set! reasons (cons (string-append "lang:" (string-join lang-hits ",")) reasons)))))
        (if (> score 0)
          (list score entry (string-join (reverse reasons) "; "))
          #f)))))

;;; Returns list of `(score entry why-string)` sorted by descending score.
(def (match-de-org-catalog-entries
      (entries : :list) nl-query changed-paths open-edb-signals explicit-modules
      (toggle-state #f))
  (let* ((eff-toggle (or toggle-state (resolve-de-subdomain-toggles entries "auto")))
         (nl-corpus
          (string-join
           (filter non-empty-str?
                   (append (list (or nl-query ""))
                           (if (list? open-edb-signals) open-edb-signals '())))
           " "))
         (scored
          (filter-map
           (lambda (e)
             (score-catalog-entry e nl-corpus
                                  (if (list? changed-paths) changed-paths '())
                                  (if (list? open-edb-signals) open-edb-signals '())
                                  (if (list? explicit-modules) explicit-modules '())
                                  eff-toggle))
           entries)))
    (list-sort (lambda (a b) (> (car a) (car b))) scored)))

(def (org-entry->formal-rec entry (why-str :- :string) rev-str)
  (let* ((qrole (.ref entry 'quint-role))
         (lrole (.ref entry 'lean-role))
         (dprof (.ref entry 'dispatch-profile))
         (fkind (cond
                 ((and (equal? qrole "not-applicable") (not (equal? lrole "not-applicable"))) "lean4")
                 ((and (not (equal? qrole "not-applicable")) (equal? lrole "required")) "dual-quint-lean")
                 (else "quint"))))
    (.o (model-id := (if (non-empty-str? (.ref entry 'quint-model-id))
                       (.ref entry 'quint-model-id)
                       (.ref entry 'module-id)))
        (formal-kind := fkind)
        (quint-role := qrole)
        (lean-role := lrole)
        (dispatch-profile := dprof)
        (mode := "dynamic-de-org-catalog")
        (library-package := (if (non-empty-str? rev-str)
                              (string-append "@deterministic-engineering/org-catalog@" rev-str)
                              "@deterministic-engineering/org-catalog"))
        (module-id := (.ref entry 'module-id))
        (why-matched := (string-append "DE .org [" (.ref entry 'subdomain) "] `"
                                       (.ref entry 'module-id) "` (" why-str ", dispatch=" dprof "): " (.ref entry 'title)))
        (ephemeral-overlay-rule
         := (string-append "Dispatch[" dprof "] — Quint(" qrole "): `// @quint-extends " (.ref entry 'quint-module)
                           "` + `// @countermodel` for bounded interleaving/ITF; Lean(" lrole "): `import " (.ref entry 'lean-module)
                           "` (LeanPoo + Core math) for unbounded invariants/refinement. Guidance: " (.ref entry 'guidance))))))

(def (org-entry->formal-library-entry entry)
  (let* ((qrole (.ref entry 'quint-role))
         (lrole (.ref entry 'lean-role))
         (dprof (.ref entry 'dispatch-profile)))
    (.o (model-id := (if (non-empty-str? (.ref entry 'quint-model-id))
                       (.ref entry 'quint-model-id)
                       (.ref entry 'module-id)))
        (domain-module := (.ref entry 'module-id))
        (quint-module := (.ref entry 'quint-module))
        (quint-import-path := (.ref entry 'quint-import-path))
        (lean-module := (.ref entry 'lean-module))
        (quint-role := (string->symbol qrole))
        (lean-role := (string->symbol lrole))
        (dispatch-profile := dprof)
        (lean-core-bases := (.ref entry 'lean-core-bases))
        (responsibility-bridge := (string->symbol (dispatch-profile->bridge-kind dprof)))
        (quint-responsibility := (dispatch-profile->quint-responsibility dprof qrole))
        (lean-responsibility := (dispatch-profile->lean-responsibility dprof lrole))
        (invariants := (.ref entry 'invariants))
        (summary := (string-append "[" (.ref entry 'subdomain) "] "
                                   (.ref entry 'title) " — " (.ref entry 'guidance))))))

(def (take-at-most-list (xs :- :list) (cap :- :fixnum))
  (let loop ((rest xs) (n cap) (acc '()))
    (if (or (null? rest) (<= n 0))
      (reverse acc)
      (loop (cdr rest) (- n 1) (cons (car rest) acc)))))

(def (build-catalog-menu (entries :- :list) (avail-subs :- :list))
  (map (lambda (sub)
         (let ((sub-entries (filter (lambda (e) (equal? (.ref e 'subdomain) sub)) entries)))
           (.o (subdomain := sub)
               (module-count := (length sub-entries))
               (modules := (map (lambda (e) (.ref e 'module-id)) sub-entries)))))
       avail-subs))

;;; Dynamically merges AI-requested `.org` DE catalog modules onto `base-de-proj`.
;;; When the AI has NOT yet chosen any subdomain, module, or NL hypothesis
;;; (`discover` mode), ZERO modules are machine-hardcoded ON — instead,
;;; `de-catalog-menu` is projected so the AI selects subdomains on demand!
(def (merge-dynamic-de-org-projection
      base-de-proj
      catalog-org-text
      de-library-rev
      de-catalog-digest
      de-catalog-source
      nl-query
      changed-paths
      open-edb-signals
      explicit-modules
      (de-subdomains-spec "discover"))
  (let* ((entries (parse-de-org-catalog catalog-org-text))
         (toggle-state (resolve-de-subdomain-toggles entries de-subdomains-spec))
         (toggle-mode (.ref toggle-state 'mode))
         (avail-subs (.ref toggle-state 'available-subdomains))
         (catalog-menu (build-catalog-menu entries avail-subs))
         (ai-requested?
          (or (not (equal? toggle-mode "discover"))
              (non-empty-str? (string-trim (or nl-query "")))
              (pair? explicit-modules)
              (pair? changed-paths)
              (pair? open-edb-signals)))
         (matched
          (if ai-requested?
            (match-de-org-catalog-entries
             entries nl-query changed-paths open-edb-signals explicit-modules toggle-state)
            '()))
         (active-cap (if (or (equal? toggle-mode "all") (equal? toggle-mode "explicit"))
                       (max 64 (length entries))
                       16))
         (top-matched (take-at-most-list matched active-cap))
         (dyn-mods (map (lambda (m) (.ref (cadr m) 'module-id)) top-matched))
         (enabled-subs
          (list-sort string<?
                     (delete-duplicates/hash
                      (map (lambda (m) (.ref (cadr m) 'subdomain)) top-matched))))
         (disabled-subs
          (list-sort string<?
                     (filter (lambda (s) (not (member s enabled-subs))) avail-subs)))
         (dyn-lenses (delete-duplicates/hash
                      (append-map (lambda (m) (.ref (cadr m) 'asp-lenses)) top-matched)))
         (dyn-recs (map (lambda (m) (org-entry->formal-rec (cadr m) (caddr m) de-library-rev))
                        top-matched))
         (dyn-lib (map (lambda (m) (org-entry->formal-library-entry (cadr m))) top-matched))
         (dyn-obs (map (lambda (m)
                         (let ((e (cadr m)))
                           (string-append "[" (.ref e 'subdomain) "/" (.ref e 'module-id) "] "
                                          (.ref e 'guidance)
                                          (if (pair? (.ref e 'oracle-profiles))
                                            (string-append " (Oracles: "
                                                           (string-join (.ref e 'oracle-profiles) ", ")
                                                           ")")
                                            ""))))
                       top-matched))
         (base-explicit? (opt-slot base-de-proj 'explicit-selection? #f))
         (has-dyn? (pair? top-matched))
         (eff-mode (cond
                    ((not ai-requested?) "ai-on-demand-discovery")
                    ((equal? toggle-mode "all") "ai-driven-all-subdomains")
                    ((equal? toggle-mode "explicit") "ai-driven-explicit-subdomains")
                    ((and base-explicit? has-dyn?) "yuanxu-plus-ai-driven-org-catalog")
                    (has-dyn? "ai-driven-nl-or-focus")
                    (else "ai-on-demand-discovery")))
         (base-mods (opt-slot base-de-proj 'enabled-modules '()))
         ;; Never pollute AI discovery or AI-driven selection with hardcoded `mvcc-ssi-write-skew` fallback!
         (merged-mods
          (cond
           ((and (not ai-requested?) (not base-explicit?)) '())
           ((and has-dyn? (not base-explicit?) (equal? base-mods '("mvcc-ssi-write-skew"))) dyn-mods)
           (has-dyn? (delete-duplicates/hash (append dyn-mods base-mods)))
           (else '())))
         (merged-lenses
          (if (and (not ai-requested?) (not base-explicit?))
            '()
            (delete-duplicates/hash
             (append dyn-lenses (if base-explicit? (opt-slot base-de-proj 'required-asp-lenses '()) '())))))
         (merged-recs
          (cond
           ((and (not ai-requested?) (not base-explicit?)) '())
           ((and has-dyn? (not base-explicit?)) dyn-recs)
           (else (append dyn-recs (opt-slot base-de-proj 'recommended-formal-models '())))))
         (merged-lib
          (if (and (not ai-requested?) (not base-explicit?))
            '()
            (append dyn-lib (if base-explicit? (opt-slot base-de-proj 'formal-library-entries '()) '()))))
         (merged-obs
          (if (and (not ai-requested?) (not base-explicit?))
            '()
            (delete-duplicates/hash
             (append dyn-obs (if base-explicit? (opt-slot base-de-proj 'adversarial-obligations '()) '()))))))
    (.o (:: @ base-de-proj)
        (activation-mode := eff-mode)
        (enabled-modules := merged-mods)
        (required-asp-lenses := merged-lenses)
        (recommended-formal-models := merged-recs)
        (formal-library-entries := merged-lib)
        (adversarial-obligations := merged-obs)
        (de-library-rev := (or de-library-rev ""))
        (de-catalog-digest := (or de-catalog-digest ""))
        (de-catalog-source := (or de-catalog-source ""))
        (de-catalog-entry-count := (length entries))
        (de-dynamic-matched-modules := dyn-mods)
        (de-catalog-menu := catalog-menu)
        (subdomain-toggle-spec := (.ref toggle-state 'toggle-spec))
        (available-subdomains := avail-subs)
        (enabled-subdomains := enabled-subs)
        (disabled-subdomains := disabled-subs))))
