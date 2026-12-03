;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Functional AI Self-Tuning ASCENT Policy DSL + Org Metadata Overlay.
;;;
;;; Architectural Soul:
;;;   Org Template + Progressive Disclosure -> AI Self-Tuning ASCENT DSL & Org
;;;   Metadata Overlay -> Hard Anti-Downgrade Core Floor & Orgize `:org-contract`
;;;   Calibration.
;;;
;;; Invariants:
;;;   1. Zero `eval`, zero disk I/O, bounded input size (`<= 64 KiB`).
;;;   2. Unified S-expr (`ascentRulesSexp`) + native Orgize AST
;;;      (`#+begin_src scheme :ascent-rules` inside `ascentRulesOrg` / `deConfigOrg`).
;;;   3. Hard Anti-Downgrade Floor: AI overlays are strictly ADDITIVE/MONOTONIC.
;;;      Any attempt to weaken or disable the Core Floor (`skip-g2`, `waive-g2`,
;;;      `disable-floor`, `suppress-countermodel`, `allow-sorry`, `bypass-nono`,
;;;      `disable-org-contract`, `remove-obligation`, etc.) fails closed immediately.
;;;   4. Executes real `gerbil-ascent` fixed-point derivation over active DE
;;;      subdomains, EDB signals, AI-declared risk facts, and observed evidence.
(import (only-in :clan/poo/object .def .o .ref .slot? object?)
        (only-in :gerbil/core string-contains string-join)
        (only-in :std/error exception->string)
        (only-in :std/list/list delete-duplicates/hash filter filter-map)
        (only-in :std/string/misc string-trim)
        (only-in :orgize/languages/org/modules/org-elements/source-interface
                 org-source-element-graph)
        (only-in :orgize/languages/org/modules/org-elements/values
                 org-element-graph-records
                 org-element-graph-field-of)
        (only-in :gerbil-ascent/program/api
                 relational-choice-program
                 relational-choice-solve
                 relational-program-query))

(export DeAscentOverlayResult.
        parse-ascent-overlay-sexp
        parse-ascent-overlay-org
        evaluate-ai-ascent-overlay)

(def +max-ascent-overlay-bytes+ 65536)

(def +forbidden-downgrade-heads+
  '("disable-floor"
    "disable-core-floor"
    "downgrade-floor"
    "skip-g2"
    "waive-g2"
    "waive-countermodel"
    "suppress-countermodel"
    "disable-org-contract"
    "weaken-contract"
    "allow-sorry"
    "bypass-nono"
    "remove-obligation"
    "disable-ascent"
    "skip-mr05"))

(def +allowed-overlay-methods+
  '("de-quint" "de-lean-poo" "de-native-oracle" "de-source-contract"))

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (nullable-string? v) => :boolean
  (if (or (not v) (string? v)) #t #f))

(def (sym->str x) => :string
  (cond
   ((string? x) (using (x :- :string) x))
   ((symbol? x) (symbol->string x))
   ((number? x) (number->string x))
   (else "")))

(def (as-sym x) => :symbol
  (cond
   ((symbol? x) (using (x :- :symbol) x))
   ((non-empty-str? x) (string->symbol (using (x :- :string) x)))
   (else 'unknown)))

(.def DeAscentOverlayResult.
  kind: 'deterministic-engineering.ascent-overlay-result.v1
  present?: #f
  valid?: #t
  anti-downgrade-intact?: #t
  core-floor-preserved?: #t
  source-format: "none"
  fact-count: 0
  rule-count: 0
  derived-obligations: '()
  discharged-obligations: '()
  open-obligations: '()
  tuned-lenses: '()
  tuned-focus-depth: 0
  tuned-priority-subdomains: '()
  org-metadata-notes: '()
  violations: '()
  action-authorized?: #f)

;;; Recursively scans raw S-expr datums for forbidden Core-Floor downgrade directives.
(def (scan-forbidden-downgrades datum) => :list
  (cond
   ((pair? datum)
    (let* ((head (car datum))
           (h-str (and (or (symbol? head) (string? head))
                       (string-downcase (string-trim (sym->str head)))))
           (hit (if (and h-str (member h-str +forbidden-downgrade-heads+))
                  (list (string-append "anti-downgrade-violation: forbidden directive `" h-str "` cannot weaken immutable Core Floor"))
                  '()))
           (res (append hit
                        (scan-forbidden-downgrades (car datum))
                        (scan-forbidden-downgrades (cdr datum)))))
      (using (res :- :list) res)))
   (else '())))

(def (parse-obligation-clause (form :- :list))
  (if (not (and (list? form) (>= (length form) 2)))
    (values #f (list "invalid-obligation-clause: expected (obligation <id> ...)"))
    (let ((ob-id (string-trim (sym->str (cadr form))))
          (rest (cddr form)))
      (if (not (non-empty-str? ob-id))
        (values #f (list "invalid-obligation-clause: empty obligation id"))
        (let loop ((xs rest) (subs '()) (sigs '()) (method "de-quint") (ev "") (errs '()))
          (if (null? xs)
            (let* ((eff-ev (if (non-empty-str? ev) ev (string-append "ev:" ob-id)))
                   (m-errs (if (member method +allowed-overlay-methods+)
                             errs
                             (cons (string-append "invalid-obligation-method `" method "` on `" ob-id "` (allowed: " (string-join +allowed-overlay-methods+ ", ") ")") errs))))
              (if (null? m-errs)
                (values (.o bind-these: #f
                            id: ob-id
                            when-subdomains: (delete-duplicates/hash (reverse subs))
                            when-signals: (delete-duplicates/hash (reverse sigs))
                            method: method
                            evidence: eff-ev)
                        '())
                (values #f (reverse m-errs))))
            (let ((clause (car xs)))
              (if (and (list? clause) (>= (length clause) 2))
                (let ((k (string-downcase (string-trim (sym->str (car clause)))))
                      (vals (map (lambda (v) (string-trim (sym->str v))) (cdr clause))))
                  (cond
                   ((or (equal? k "when-subdomain") (equal? k "when-subdomains"))
                    (loop (cdr xs) (append (reverse (filter non-empty-str? vals)) subs) sigs method ev errs))
                   ((or (equal? k "when-signal") (equal? k "when-signals"))
                    (loop (cdr xs) subs (append (reverse (filter non-empty-str? vals)) sigs) method ev errs))
                   ((equal? k "method")
                    (loop (cdr xs) subs sigs (string-downcase (car vals)) ev errs))
                   ((equal? k "evidence")
                    (loop (cdr xs) subs sigs method (car vals) errs))
                   (else
                    (loop (cdr xs) subs sigs method ev
                          (cons (string-append "unknown-obligation-field `" k "` on `" ob-id "`") errs)))))
                (loop (cdr xs) subs sigs method ev
                      (cons (string-append "malformed-obligation-field on `" ob-id "`") errs))))))))))

(def (parse-overlay-forms (forms :- :list))
  (let ((anti-errs (delete-duplicates/hash (apply append (map scan-forbidden-downgrades forms)))))
    (let loop ((rest forms) (facts '()) (obs '()) (lenses '()) (depth 0) (pri-subs '()) (notes '()) (errs anti-errs))
      (if (null? rest)
        (.o bind-these: #f
            present?: (or (pair? facts) (pair? obs) (pair? lenses) (> depth 0)
                          (pair? pri-subs) (pair? notes) (pair? errs))
            facts: (reverse facts)
            obligations: (reverse obs)
            lenses: (delete-duplicates/hash (reverse lenses))
            focus-depth: depth
            priority-subdomains: (delete-duplicates/hash (reverse pri-subs))
            notes: (reverse notes)
            anti-downgrade-intact?: (null? anti-errs)
            violations: (delete-duplicates/hash errs))
        (let ((form (car rest)))
          (cond
           ((and (list? form) (pair? form)
                 (member (string-downcase (sym->str (car form))) '("ascent-overlay" "ascent-rules")))
            (loop (append (cdr form) (cdr rest)) facts obs lenses depth pri-subs notes errs))
           ((and (list? form) (pair? form)
                 (equal? (string-downcase (sym->str (car form))) "org-metadata"))
            (let mloop ((ms (cdr form)) (ls lenses) (d depth) (ps pri-subs) (ns notes))
              (if (null? ms)
                (loop (cdr rest) facts obs ls d ps ns errs)
                (let ((m (car ms)))
                  (if (and (list? m) (>= (length m) 2))
                    (let ((mk (string-downcase (sym->str (car m)))))
                      (cond
                       ((and (equal? mk "focus-depth") (exact-integer? (cadr m)) (<= 1 (cadr m) 4))
                        (mloop (cdr ms) ls (max d (cadr m)) ps ns))
                       ((or (equal? mk "lens") (equal? mk "lenses"))
                        (mloop (cdr ms)
                               (append (reverse (filter non-empty-str? (map sym->str (cdr m)))) ls)
                               d ps ns))
                       ((or (equal? mk "priority-subdomain") (equal? mk "priority-subdomains"))
                        (mloop (cdr ms) ls d
                               (append (reverse (filter non-empty-str? (map sym->str (cdr m)))) ps)
                               ns))
                       ((equal? mk "note")
                        (mloop (cdr ms) ls d ps (cons (string-trim (sym->str (cadr m))) ns)))
                       (else (mloop (cdr ms) ls d ps ns))))
                    (mloop (cdr ms) ls d ps ns))))))
           ((and (list? form) (pair? form)
                 (equal? (string-downcase (sym->str (car form))) "fact"))
            (let* ((inner (and (pair? (cdr form)) (cadr form)))
                   (f-sigs
                    (if (and (list? inner) (>= (length inner) 2))
                      (let ((fk (string-downcase (sym->str (car inner))))
                            (args (map (lambda (v) (string-trim (sym->str v))) (cdr inner))))
                        (cond
                         ((and (equal? fk "risk-signal") (>= (length args) 2))
                          (list (cadr args) (string-append "risk-signal:" (cadr args))))
                         (else (list (string-append fk ":" (car args))))))
                      '())))
              (loop (cdr rest) (append (reverse f-sigs) facts) obs lenses depth pri-subs notes errs)))
           ((and (list? form) (pair? form)
                 (equal? (string-downcase (sym->str (car form))) "obligation"))
            (let-values (((ob oerrs) (parse-obligation-clause form)))
              (loop (cdr rest) facts (if ob (cons ob obs) obs) lenses depth pri-subs notes (append errs oerrs))))
           (else
            (let ((head (if (and (pair? form) (or (symbol? (car form)) (string? (car form))))
                          (string-downcase (sym->str (car form)))
                          "")))
              (if (member head +forbidden-downgrade-heads+)
                (loop (cdr rest) facts obs lenses depth pri-subs notes errs)
                (loop (cdr rest) facts obs lenses depth pri-subs notes
                      (cons (string-append "unknown-ascent-overlay-form `" head "`") errs)))))))))))

;;; Surface 1: Zero-`eval` S-expression parser for AI ASCENT overlay rules.
(def (parse-ascent-overlay-sexp (sexp-text :~ nullable-string?))
  (if (or (not (non-empty-str? sexp-text))
          (> (string-length sexp-text) +max-ascent-overlay-bytes+))
    (parse-overlay-forms '())
    (with-catch
     (lambda (exn)
       (.o present?: #t facts: '() obligations: '() lenses: '() focus-depth: 0
           priority-subdomains: '() notes: '() anti-downgrade-intact?: #t
           violations: (list (string-append "ascent-sexp-parse-error: " (exception->string exn)))))
     (lambda ()
       (let ((forms
              (call-with-input-string sexp-text
                (lambda (port)
                  (let loop ((acc '()))
                    (let ((d (read port)))
                      (if (eof-object? d)
                        (reverse acc)
                        (loop (cons d acc)))))))))
         (parse-overlay-forms forms))))))

(def (src-block-is-ascent-rules? (fof :- :procedure) (rec :~ object?)) => :boolean
  (let ((hkeys (fof rec "header-key"))
        (hparams (fof rec "header-parameters")))
    (if (or (and (list? hkeys) (member "ascent-rules" hkeys))
            (and (string? hparams) (string-contains (string-downcase hparams) ":ascent-rules")))
      #t #f)))

;;; Surface 2: Native Orgize AST extractor for `#+begin_src scheme :ascent-rules` blocks.
(def (parse-ascent-overlay-org (raw-org :~ nullable-string?))
  (if (or (not (non-empty-str? raw-org))
          (> (string-length raw-org) +max-ascent-overlay-bytes+))
    (parse-overlay-forms '())
    (with-catch
     (lambda (exn)
       (.o present?: #t facts: '() obligations: '() lenses: '() focus-depth: 0
           priority-subdomains: '() notes: '() anti-downgrade-intact?: #t
           violations: (list (string-append "ascent-org-parse-error: " (exception->string exn)))))
     (lambda ()
       (let* ((view (org-source-element-graph raw-org))
              (fof (org-element-graph-field-of view))
              (blocks (filter (lambda (r)
                                (and (equal? (.ref r 'kind) "src-block")
                                     (src-block-is-ascent-rules? fof r)))
                              (org-element-graph-records view)))
              (joined (string-join (map (lambda (b) (or (fof b "body") "")) blocks) "\n")))
         (if (non-empty-str? (string-trim joined))
           (parse-ascent-overlay-sexp joined)
           (parse-overlay-forms '())))))))

;;; Merges two parsed overlay objects monotonically.
(def (merge-parsed-overlays (a :~ object?) (b :~ object?))
  (.o bind-these: #f
      present?: (or (.ref a 'present?) (.ref b 'present?))
      facts: (delete-duplicates/hash (append (.ref a 'facts) (.ref b 'facts)))
      obligations: (append (.ref a 'obligations) (.ref b 'obligations))
      lenses: (delete-duplicates/hash (append (.ref a 'lenses) (.ref b 'lenses)))
      focus-depth: (max (.ref a 'focus-depth) (.ref b 'focus-depth))
      priority-subdomains: (delete-duplicates/hash
                            (append (.ref a 'priority-subdomains) (.ref b 'priority-subdomains)))
      notes: (append (.ref a 'notes) (.ref b 'notes))
      anti-downgrade-intact?: (and (.ref a 'anti-downgrade-intact?) (.ref b 'anti-downgrade-intact?))
      violations: (delete-duplicates/hash (append (.ref a 'violations) (.ref b 'violations)))))

;;; Executes real `gerbil-ascent` fixed-point derivation over AI-authored overlay
;;; obligations, facts, active DE subdomains, EDB signals, and observed evidence.
(def (evaluate-ai-ascent-overlay
      rules-org: (rules-org :~ nullable-string? := #f)
      rules-sexp: (rules-sexp :~ nullable-string? := #f)
      enabled-subdomains: (enabled-subdomains :~ list? := '())
      active-signals: (active-signals :~ list? := '())
      observed-evidence: (observed-evidence :~ list? := '()))
  (let* ((p-org (parse-ascent-overlay-org rules-org))
         (p-sexp (parse-ascent-overlay-sexp rules-sexp))
         (merged (merge-parsed-overlays p-org p-sexp))
         (has-org? (.ref p-org 'present?))
         (has-sexp? (.ref p-sexp 'present?))
         (src-fmt (cond
                   ((and has-org? has-sexp?) "org+sexp")
                   (has-org? "org")
                   (has-sexp? "sexp")
                   (else "none")))
         (viols (.ref merged 'violations))
         (anti-ok? (.ref merged 'anti-downgrade-intact?)))
    (cond
     ((not (.ref merged 'present?))
      (.o (:: @ DeAscentOverlayResult.)
          (source-format := "none")))
     ((or (not anti-ok?) (pair? viols))
      (.o (:: @ DeAscentOverlayResult.)
          (present? := #t)
          (valid? := #f)
          (anti-downgrade-intact? := anti-ok?)
          (core-floor-preserved? := anti-ok?)
          (source-format := src-fmt)
          (fact-count := (length (.ref merged 'facts)))
          (rule-count := (length (.ref merged 'obligations)))
          (violations := viols)))
     (else
      (let* ((all-subs (delete-duplicates/hash
                        (append enabled-subdomains (.ref merged 'priority-subdomains))))
             (all-sigs (delete-duplicates/hash
                        (append active-signals (.ref merged 'facts))))
             (obs (.ref merged 'obligations))
             (sub-rows (map (lambda (s) (list (as-sym (string-downcase s)))) all-subs))
             (sig-rows (map (lambda (s) (list (as-sym (string-downcase s)))) all-sigs))
             (ev-rows (map (lambda (e) (list (as-sym (string-downcase e)))) observed-evidence))
             (ob-sub-rows '())
             (ob-sig-rows '())
             (ob-uncond-rows '()))
        (for-each
         (lambda (ob)
           (let ((oid (as-sym (.ref ob 'id)))
                 (meth (as-sym (.ref ob 'method)))
                 (ev (as-sym (string-downcase (.ref ob 'evidence))))
                 (wsubs (.ref ob 'when-subdomains))
                 (wsigs (.ref ob 'when-signals)))
             (if (and (null? wsubs) (null? wsigs))
               (set! ob-uncond-rows (cons (list oid meth ev) ob-uncond-rows))
               (begin
                 (for-each (lambda (s)
                             (set! ob-sub-rows
                                   (cons (list oid (as-sym (string-downcase s)) meth ev) ob-sub-rows)))
                           wsubs)
                 (for-each (lambda (s)
                             (set! ob-sig-rows
                                   (cons (list oid (as-sym (string-downcase s)) meth ev) ob-sig-rows)))
                           wsigs)))))
         obs)
        (let* ((program
                (relational-choice-program
                  (relation active_subdomain (sub) sub-rows)
                  (relation active_signal (sig) sig-rows)
                  (relation observed_evidence (ev) ev-rows)
                  (relation ob_by_subdomain (ob sub method ev) ob-sub-rows)
                  (relation ob_by_signal (ob sig method ev) ob-sig-rows)
                  (relation ob_unconditional (ob method ev) ob-uncond-rows)
                  (choice derived_ob (ob value))
                  (choice discharged_ob (ob value))
                  (rule (open (derived_ob ?ob) ?ev)
                        (ob_by_subdomain ?ob ?sub ?m ?ev)
                        (active_subdomain ?sub))
                  (rule (open (derived_ob ?ob) ?ev)
                        (ob_by_signal ?ob ?sig ?m ?ev)
                        (active_signal ?sig))
                  (rule (open (derived_ob ?ob) ?ev)
                        (ob_unconditional ?ob ?m ?ev))
                  (rule (open (discharged_ob ?ob) ?ev)
                        (derived_ob ?ob ?ev)
                        (observed_evidence ?ev))
                  (limits 256 1024 1024)))
               (models (relational-choice-solve program state-budget: 16))
               (model (and (pair? models) (car models)))
               (derived-rows (if model (relational-program-query model 'derived_ob) '()))
               (discharged-rows (if model (relational-program-query model 'discharged_ob) '()))
               (derived-ids (delete-duplicates/hash
                             (map (lambda (r) (sym->str (car r))) derived-rows)))
               (discharged-ids (delete-duplicates/hash
                                (map (lambda (r) (sym->str (car r))) discharged-rows)))
               (open-ids (filter (lambda (id) (not (member id discharged-ids))) derived-ids)))
          (.o (:: @ DeAscentOverlayResult.)
              (present? := #t)
              (valid? := #t)
              (anti-downgrade-intact? := #t)
              (core-floor-preserved? := #t)
              (source-format := src-fmt)
              (fact-count := (length (.ref merged 'facts)))
              (rule-count := (length obs))
              (derived-obligations := derived-ids)
              (discharged-obligations := discharged-ids)
              (open-obligations := open-ids)
              (tuned-lenses := (.ref merged 'lenses))
              (tuned-focus-depth := (.ref merged 'focus-depth))
              (tuned-priority-subdomains := (.ref merged 'priority-subdomains))
              (org-metadata-notes := (.ref merged 'notes))
              (violations := '()))))))))
