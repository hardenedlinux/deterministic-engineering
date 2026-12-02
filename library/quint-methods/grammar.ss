;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Parser-verified SpanEdit rewriting, structural .qnt overlay composition,
;;; and native .qnt SSOT specification parsing built on top of grammar-cst.ss.
(import (only-in :clan/poo/object .o)
        (only-in :std/string/misc string-trim string-join)
        (only-in :gerbil-parser/graph-support/edit
                 span-edit-insert
                 span-edit-replace
                 utf8-byte-slice
                 apply-span-edits/verified)
        "grammar-cst.ss")
(export quint-core-syntax
        quint-core-language
        quint-core-language-grammar
        parse-quint-core
        quint-source-qualified?
        quint-cst-module-info
        quint-cst-declarations
        parse-quint-model-spec
        quint-span-append-decl
        quint-span-strengthen-safety
        quint-span-extend-step
        quint-span-compose-overlay)

;; Parser-verified structural rewriting via gerbil-parser's SpanEdit engine:
;; inserts a new Quint declaration before the closing brace (UTF-8 byte offset)
;; and re-parses the resulting source through parse-quint-core (failing closed on syntax error).
(def (require-non-empty-quint-fragment value (ctx-label : :string))
  (unless (and (string? value) (> (string-length (string-trim value)) 0))
    (error "Quint SpanEdit requires a non-empty fragment" ctx-label)))

(def (quint-span-append-decl (source : :string) decl-text)
  (require-non-empty-quint-fragment decl-text "quint-span-append-decl")
  (def mod-info (quint-cst-module-info source))
  (def close-pos (cdr (assq 'close-brace mod-info)))
  (def edit (span-edit-insert close-pos (string-append "  " decl-text "\n") label: "append-decl"))
  (apply-span-edits/verified
    source
    (list edit)
    (lambda (next-src) (quint-verify-source-or-error next-src decl-text))))

;; Parser-verified monotonic safety strengthening via CST byte spans:
;; locates `val safety = <body>` via gerbil-parser CST events and rewrites it to
;; `val safety = (<body>) and (<extra-expr>)`.
(def (quint-span-strengthen-safety (source : :string) extra-expr)
  (require-non-empty-quint-fragment extra-expr "quint-span-strengthen-safety")
  (def decls (quint-cst-declarations source))
  (def safety-decl (find-decl-by-name decls "safety"))
  (unless safety-decl
    (error "quint-span-strengthen-safety: no 'safety' declaration found"))
  (def bs (cdr (assq 'body-start safety-decl)))
  (def be (cdr (assq 'body-end safety-decl)))
  (def old-body (utf8-byte-slice (string->utf8 source) bs be))
  (def edit (span-edit-replace bs be (string-append "(" old-body ") and (" extra-expr ")")
                               label: "strengthen-safety"))
  (apply-span-edits/verified
    source
    (list edit)
    (lambda (next-src) (quint-verify-source-or-error next-src extra-expr))))

;; Parser-verified step extension via CST byte spans:
;; locates `action step = ...` via gerbil-parser CST events and merges `<extra-branch>`.
(def (quint-span-extend-step (source : :string) extra-branch)
  (require-non-empty-quint-fragment extra-branch "quint-span-extend-step")
  (def decls (quint-cst-declarations source))
  (def step-decl (find-decl-by-name decls "step"))
  (unless step-decl
    (error "quint-span-extend-step: no 'step' declaration found"))
  (def bytes (string->utf8 source))
  (def bs (cdr (assq 'body-start step-decl)))
  (def be (cdr (assq 'body-end step-decl)))
  (def edit
    (if (eq? (cdr (assq 'body-kind step-decl)) 'AnyExpr)
      (let ((bounds (require-brace-bounds bytes bs be "quint-span-extend-step")))
        (span-edit-insert (cdr bounds) (string-append ", " extra-branch " ") label: "extend-step"))
      (let ((old-body (utf8-byte-slice bytes bs be)))
        (span-edit-replace bs be (string-append "any { " old-body ", " extra-branch " }")
                           label: "extend-step"))))
  (apply-span-edits/verified
    source
    (list edit)
    (lambda (next-src) (quint-verify-source-or-error next-src extra-branch))))

;; Helper: find byte index of first '{' (123) and last '}' (125) inside [start, end).
(def (find-brace-bounds (bytes : :u8vector) (start : :fixnum) (end : :fixnum)) => :pair
  (def open-pos
    (let loop ((i start))
      (cond
       ((>= i end) #f)
       ((= (u8vector-ref bytes i) 123) i)
       (else (loop (+ i 1))))))
  (def close-pos
    (let loop ((i (- end 1)))
      (cond
       ((< i start) #f)
       ((= (u8vector-ref bytes i) 125) i)
       (else (loop (- i 1))))))
  (cons open-pos close-pos))

(def (require-brace-bounds (bytes : :u8vector) (start : :fixnum) (end : :fixnum) (context-label : :string)) => :pair
  (def bounds (find-brace-bounds bytes start end))
  (unless (and (car bounds) (cdr bounds))
    (error "Expected brace-delimited Quint block for structural SpanEdit" context-label))
  bounds)

(def (decl-collision-key (d : :list))
  (def k (cdr (assq 'kind d)))
  (if (eq? k 'ImportDeclaration)
    #f
    (cdr (assq 'name d))))

(def (mergeable-decl? (d : :list)) => :boolean
  (def k (cdr (assq 'kind d)))
  (def nm (cdr (assq 'name d)))
  (if (or (eq? k 'ImportDeclaration)
          (and (eq? k 'TypeDeclaration) (equal? nm "State"))
          (and (eq? k 'OpDeclaration) (member nm '("init" "step" "safety"))))
      #t
      #f))

(def (unquote-quint-string s)
  (if (and (string? s) (>= (string-length s) 2)
           (char=? (string-ref s 0) #\")
           (char=? (string-ref s (- (string-length s) 1)) #\"))
    (substring s 1 (- (string-length s) 1))
    s))

;; Native Gerbil-Parser structural .qnt-to-.qnt overlay composition (zero Node/Bun, zero JSON IR):
;; semantic parity with packages/quint-modules-resolver/src/compose.ts:
;;  - adopts overlay module name
;;  - rewrites base relative imports via optional import-rewriter: and merges/deduplicates overlay imports
;;  - merges State fields with duplicate-skip and type-conflict refusal
;;  - merges/overrides init fields and refuses uninitialized added State fields
;;  - refuses non-mergeable symbol collisions
;;  - inserts non-run overlay declarations before step and run traces at module end
;;  - merges step (AnyExpr or single-action) and monotonically strengthens safety via conjunction
(def (quint-span-compose-overlay base-source overlay-source import-rewriter: (import-rewriter #f))
  (def base-mod (quint-cst-module-info base-source))
  (def ov-mod (quint-cst-module-info overlay-source))
  (def base-decls (quint-cst-declarations base-source))
  (def ov-decls (quint-cst-declarations overlay-source))
  (def base-bytes (string->utf8 base-source))
  (def ov-bytes (string->utf8 overlay-source))
  (def edits '())
  (def (add-edit! e) (set! edits (cons e edits)))

  ;; 0. Classify overlay declarations & reject non-mergeable or duplicate symbol collisions.
  (def ov-imports '())
  (def ov-mid-texts '())
  (def ov-run-texts '())
  (def ov-seen-keys '())
  (def base-keys
    (let loop ((xs base-decls) (acc '()))
      (if (null? xs)
        acc
        (let ((k (decl-collision-key (car xs))))
          (loop (cdr xs) (if k (cons k acc) acc))))))
  (for-each
    (lambda (d)
      (let ((k (cdr (assq 'kind d)))
            (q (cdr (assq 'qualifier d)))
            (ck (decl-collision-key d))
            (txt (utf8-byte-slice ov-bytes (cdr (assq 'start d)) (cdr (assq 'end d)))))
        (when ck
          (when (member ck ov-seen-keys)
            (error "Overlay declares duplicate symbol" (cdr (assq 'name d)) (cdr (assq 'name ov-mod))))
          (set! ov-seen-keys (cons ck ov-seen-keys)))
        (cond
         ((eq? k 'ImportDeclaration)
          (set! ov-imports (cons txt ov-imports)))
         ((mergeable-decl? d) #t)
         (else
          (when (and ck (member ck base-keys))
            (error "Overlay redeclares non-mergeable symbol from base module"
                   (cdr (assq 'name d)) (cdr (assq 'name base-mod))))
          (if (equal? q "run")
            (set! ov-run-texts (cons txt ov-run-texts))
            (set! ov-mid-texts (cons txt ov-mid-texts)))))))
    ov-decls)
  (set! ov-imports (reverse ov-imports))
  (set! ov-mid-texts (reverse ov-mid-texts))
  (set! ov-run-texts (reverse ov-run-texts))

  ;; 1. Adopt overlay module name when different from base.
  (unless (equal? (cdr (assq 'name base-mod)) (cdr (assq 'name ov-mod)))
    (add-edit!
      (span-edit-replace
        (cdr (assq 'name-start base-mod))
        (cdr (assq 'name-end base-mod))
        (cdr (assq 'name ov-mod))
        label: "compose-module-name")))

  ;; 2. Rewrite base relative imports (when import-rewriter is supplied) and merge overlay imports.
  (let* ((base-imports
          (filter (lambda (d) (eq? (cdr (assq 'kind d)) 'ImportDeclaration)) base-decls))
         (base-imp-norms
          (map (lambda (d)
                 (let* ((dstart (cdr (assq 'start d)))
                        (dend (cdr (assq 'end d)))
                        (lex (cdr (assq 'source-lexeme d)))
                        (ss (cdr (assq 'source-start d)))
                        (se (cdr (assq 'source-end d)))
                        (eff-txt
                         (if (and import-rewriter lex ss se)
                           (let* ((raw (unquote-quint-string lex))
                                  (rewritten (import-rewriter raw)))
                             (if (and (string? rewritten) (not (equal? rewritten raw)))
                               (let ((quoted (string-append "\"" rewritten "\"")))
                                 (add-edit!
                                   (span-edit-replace ss se quoted label: "compose-rewrite-import"))
                                 (string-append
                                   (utf8-byte-slice base-bytes dstart ss)
                                   quoted
                                   (utf8-byte-slice base-bytes se dend)))
                               (utf8-byte-slice base-bytes dstart dend)))
                           (utf8-byte-slice base-bytes dstart dend))))
                   (normalize-ws eff-txt)))
               base-imports))
         (new-imports
          (filter (lambda (txt) (not (member (normalize-ws txt) base-imp-norms))) ov-imports)))
    (when (pair? new-imports)
      (let ((insert-pos
             (if (pair? base-imports)
               (cdr (assq 'end (car (reverse base-imports))))
               (+ (cdr (assq 'open-brace base-mod)) 1))))
        (add-edit!
          (span-edit-insert
            insert-pos
            (string-append "\n" (string-join (map (lambda (s) (string-append "  " s)) new-imports) "\n"))
            label: "compose-imports")))))

  ;; 3. Merge overlay State fields into base State record type (rejecting type conflicts),
  ;;    or preserve overlay State when base declares none.
  (def added-fields '())
  (let ((b-st (find-decl-by-name base-decls "State"))
        (o-st (find-decl-by-name ov-decls "State")))
    (cond
     ((and b-st o-st)
      (let* ((b-fields (quint-cst-type-fields base-source base-bytes
                                              (cdr (assq 'body-start b-st)) (cdr (assq 'body-end b-st))))
             (o-fields (quint-cst-type-fields overlay-source ov-bytes
                                              (cdr (assq 'body-start o-st)) (cdr (assq 'body-end o-st))))
             (new-decls '()))
        (for-each
          (lambda (of)
            (let* ((nm (cdr (assq 'name of)))
                   (ot (cdr (assq 'type of)))
                   (existing (find-field-by-name b-fields nm)))
              (if existing
                (unless (equal? (normalize-ws (cdr (assq 'type existing))) (normalize-ws ot))
                  (error "State field type conflict" nm (cdr (assq 'type existing)) ot))
                (begin
                  (set! added-fields (cons nm added-fields))
                  (set! new-decls (cons (string-append nm ": " ot) new-decls))))))
          o-fields)
        (set! added-fields (reverse added-fields))
        (set! new-decls (reverse new-decls))
        (when (pair? new-decls)
          (let ((b-bounds (require-brace-bounds base-bytes (cdr (assq 'body-start b-st)) (cdr (assq 'body-end b-st)) "compose-state")))
            (add-edit!
              (span-edit-insert
                (cdr b-bounds)
                (string-append (if (pair? b-fields) ", " " ") (string-join new-decls ", ") " ")
                label: "compose-state"))))))
     ((and (not b-st) o-st)
      (set! ov-mid-texts
            (cons (utf8-byte-slice ov-bytes (cdr (assq 'start o-st)) (cdr (assq 'end o-st)))
                  ov-mid-texts)))))

  ;; 4. Merge/override overlay init record fields (requiring initializers for added State fields),
  ;;    or preserve overlay init when base declares none.
  (let ((b-init (find-decl-by-name base-decls "init"))
        (o-init (find-decl-by-name ov-decls "init")))
    (cond
     ((and (not o-init) (pair? added-fields))
      (error "Overlay adds State field(s) but defines no 'action init'" added-fields))
     ((and (not b-init) o-init)
      (set! ov-mid-texts
            (append ov-mid-texts
                    (list (utf8-byte-slice ov-bytes (cdr (assq 'start o-init)) (cdr (assq 'end o-init)))))))
     ((and b-init o-init)
      (let* ((b-fields (quint-cst-record-fields base-source base-bytes
                                                (cdr (assq 'body-start b-init)) (cdr (assq 'body-end b-init))))
             (o-fields (quint-cst-record-fields overlay-source ov-bytes
                                                (cdr (assq 'body-start o-init)) (cdr (assq 'body-end o-init))))
             (o-names (map (lambda (f) (cdr (assq 'name f))) o-fields))
             (new-inits '()))
        (for-each
          (lambda (af)
            (unless (member af o-names)
              (error "Overlay adds State field without initializing it in 'action init'" af)))
          added-fields)
        (for-each
          (lambda (of)
            (let* ((nm (cdr (assq 'name of)))
                   (ov (cdr (assq 'value of)))
                   (existing (find-field-by-name b-fields nm)))
              (if existing
                (add-edit!
                  (span-edit-replace
                    (cdr (assq 'val-start existing))
                    (cdr (assq 'val-end existing))
                    ov
                    label: "compose-init-override"))
                (set! new-inits (cons (string-append nm ": " ov) new-inits)))))
          o-fields)
        (set! new-inits (reverse new-inits))
        (when (pair? new-inits)
          (let ((b-bounds (require-brace-bounds base-bytes (cdr (assq 'body-start b-init)) (cdr (assq 'body-end b-init)) "compose-init")))
            (add-edit!
              (span-edit-insert
                (cdr b-bounds)
                (string-append (if (pair? b-fields) ", " " ") (string-join new-inits ", ") " ")
                label: "compose-init"))))))))

  ;; 5. Insert non-run overlay declarations right before base step (if present) and merge step.
  (def b-step (find-decl-by-name base-decls "step"))
  (def o-step (find-decl-by-name ov-decls "step"))
  (def tail-texts '())
  (if b-step
    (begin
      (when (pair? ov-mid-texts)
        (add-edit!
          (span-edit-insert
            (cdr (assq 'start b-step))
            (string-append (string-join ov-mid-texts "\n  ") "\n  ")
            label: "compose-mid-decls")))
      (when o-step
        (let* ((b-bs (cdr (assq 'body-start b-step)))
               (b-be (cdr (assq 'body-end b-step)))
               (o-bs (cdr (assq 'body-start o-step)))
               (o-be (cdr (assq 'body-end o-step)))
               (ov-branches
                (if (eq? (cdr (assq 'body-kind o-step)) 'AnyExpr)
                  (let ((o-bounds (require-brace-bounds ov-bytes o-bs o-be "compose-step-overlay")))
                    (utf8-byte-slice ov-bytes (+ (car o-bounds) 1) (cdr o-bounds)))
                  (utf8-byte-slice ov-bytes o-bs o-be))))
          (if (eq? (cdr (assq 'body-kind b-step)) 'AnyExpr)
            (let ((b-bounds (require-brace-bounds base-bytes b-bs b-be "compose-step-base")))
              (add-edit!
                (span-edit-insert (cdr b-bounds) (string-append ", " ov-branches) label: "compose-step")))
            (let ((old-body (utf8-byte-slice base-bytes b-bs b-be)))
              (add-edit!
                (span-edit-replace b-bs b-be (string-append "any { " old-body ", " ov-branches " }")
                                   label: "compose-step")))))))
    (begin
      (set! tail-texts (append tail-texts ov-mid-texts))
      (when o-step
        (set! tail-texts
              (append tail-texts
                      (list (utf8-byte-slice ov-bytes (cdr (assq 'start o-step)) (cdr (assq 'end o-step)))))))))

  ;; 6. Monotonically strengthen base safety with overlay safety (or append if base lacked safety).
  (let ((b-safe (find-decl-by-name base-decls "safety"))
        (o-safe (find-decl-by-name ov-decls "safety")))
    (cond
     ((and b-safe o-safe)
      (let* ((bs (cdr (assq 'body-start b-safe)))
             (be (cdr (assq 'body-end b-safe)))
             (old-body (utf8-byte-slice base-bytes bs be))
             (ov-body (utf8-byte-slice ov-bytes (cdr (assq 'body-start o-safe)) (cdr (assq 'body-end o-safe)))))
        (add-edit! (span-edit-replace bs be (string-append "(" old-body ") and (" ov-body ")")
                                      label: "compose-safety"))))
     ((and (not b-safe) o-safe)
      (set! tail-texts
            (append tail-texts
                    (list (utf8-byte-slice ov-bytes (cdr (assq 'start o-safe)) (cdr (assq 'end o-safe)))))))))

  ;; 7. Append run declarations (and any tail declarations) before module closing '}'.
  (set! tail-texts (append tail-texts ov-run-texts))
  (when (pair? tail-texts)
    (add-edit!
      (span-edit-insert
        (cdr (assq 'close-brace base-mod))
        (string-append (string-join (map (lambda (s) (string-append "  " s)) tail-texts) "\n") "\n")
        label: "compose-tail")))

  (apply-span-edits/verified
    base-source
    (reverse edits)
    (lambda (next-src) (quint-verify-source-or-error next-src "compose-overlay"))))

;; ── Native .qnt SSOT Specification Parser (10.204) ──────────────────────────
;; Parses .qnt header directives (@quint-model, @verify, @countermodel, Limits)
;; together with the verified gerbil-parser LR CST so Scheme NEVER duplicates
;; state, guards, transitions, safety, traces, or countermodels.

(def (qnt-split-lines (str : :string))
  (def len (string-length str))
  (let loop ((i 0) (start 0) (acc '()))
    (cond
     ((>= i len)
      (reverse (cons (substring str start len) acc)))
     ((char=? (string-ref str i) #\newline)
      (let ((end (if (and (> i start) (char=? (string-ref str (- i 1)) #\return)) (- i 1) i)))
        (loop (+ i 1) (+ i 1) (cons (substring str start end) acc))))
     (else (loop (+ i 1) start acc)))))

(def (qnt-after-prefix (s : :string) (prefix : :string)) => :string
  (substring s (string-length prefix) (string-length s)))

(def (qnt-find-substr (hay : :string) (needle : :string) (start 0))
  (def hlen (string-length hay))
  (def nlen (string-length needle))
  (let loop ((i start))
    (cond
     ((> (+ i nlen) hlen) #f)
     ((equal? (substring hay i (+ i nlen)) needle) i)
     (else (loop (+ i 1))))))

(def (qnt-extract-kv (line : :string) (key : :string))
  (def marker (string-append key "="))
  (def pos (qnt-find-substr line marker))
  (if (not pos)
    #f
    (let* ((vstart (+ pos (string-length marker)))
           (len (string-length line)))
      (cond
       ((>= vstart len) #f)
       ((char=? (string-ref line vstart) #\")
        (let ((qend (qnt-find-substr line "\"" (+ vstart 1))))
          (if qend (substring line (+ vstart 1) qend) #f)))
       (else
        (let loop ((i vstart))
          (if (or (>= i len) (char=? (string-ref line i) #\space) (char=? (string-ref line i) #\tab))
            (substring line vstart i)
            (loop (+ i 1)))))))))

(def (qnt-first-token (s : :string))
  (def trimmed (string-trim s))
  (def len (string-length trimmed))
  (let loop ((i 0))
    (if (or (>= i len) (char=? (string-ref trimmed i) #\space) (char=? (string-ref trimmed i) #\tab))
      (substring trimmed 0 i)
      (loop (+ i 1)))))

(def (parse-quint-model-spec source)
  (unless (quint-source-qualified? source)
    (error "parse-quint-model-spec: .qnt source failed gerbil-parser LR qualification"))
  (def mod-info (quint-cst-module-info source))
  (def decls (quint-cst-declarations source))
  (def bytes (string->utf8 source))
  (def mod-name (cdr (assq 'name mod-info)))
  (def parsed-has-state? (and (find-decl-by-name decls "State") #t))
  (def parsed-has-step? (and (find-decl-by-name decls "step") #t))
  (def safety-decl (find-decl-by-name decls "safety"))
  (def parsed-safety-source
    (if safety-decl
      (string-trim (utf8-byte-slice bytes (cdr (assq 'body-start safety-decl)) (cdr (assq 'body-end safety-decl))))
      #f))
  (def all-op-names
    (map (lambda (d) (cdr (assq 'name d)))
         (filter (lambda (d) (eq? (cdr (assq 'kind d)) 'OpDeclaration)) decls)))
  (def all-run-traces
    (map (lambda (d) (cdr (assq 'name d)))
         (filter (lambda (d) (and (eq? (cdr (assq 'kind d)) 'OpDeclaration)
                                  (equal? (cdr (assq 'qualifier d)) "run")))
                 decls)))
  (def hdr-model-id #f)
  (def hdr-verify-depth #f)
  (def hdr-cm-depth #f)
  (def hdr-limits-text #f)
  (def parsed-cms '())
  (for-each
    (lambda (raw-line)
      (def line (string-trim raw-line))
      (cond
       ((string-prefix? "// @quint-model " line)
        (let ((tok (qnt-first-token (qnt-after-prefix line "// @quint-model "))))
          (unless (> (string-length tok) 0)
            (error "parse-quint-model-spec: empty @quint-model identifier" line))
          (when hdr-model-id
            (error "parse-quint-model-spec: duplicate @quint-model directive" hdr-model-id tok line))
          (set! hdr-model-id (string->symbol tok))))
       ((string-prefix? "// @verify " line)
        (let ((ms (qnt-extract-kv line "max-steps")))
          (when ms
            (let ((n (string->number ms)))
              (unless (and (exact-integer? n) (> n 0))
                (error "parse-quint-model-spec: @verify max-steps must be a positive exact integer" ms line))
              (set! hdr-verify-depth n)))))
       ((string-prefix? "// @countermodel " line)
        (let* ((rest (string-trim (qnt-after-prefix line "// @countermodel ")))
               (guard-str (qnt-first-token rest))
               (step-str (qnt-extract-kv rest "step"))
               (ms-str (qnt-extract-kv rest "max-steps"))
               (itf-str (qnt-extract-kv rest "itf")))
          (unless (and (> (string-length guard-str) 0)
                       (string? step-str) (> (string-length step-str) 0)
                       (string? itf-str) (> (string-length itf-str) 0))
            (error "parse-quint-model-spec: malformed @countermodel directive" line))
          (let ((guard-sym (string->symbol guard-str)))
            (when (ormap (lambda (cm) (eq? (.get cm dropped-guard) guard-sym)) parsed-cms)
              (error "parse-quint-model-spec: duplicate @countermodel dropped-guard" guard-sym line))
            (unless (member step-str all-op-names)
              (error "parse-quint-model-spec: @countermodel step action not found in .qnt CST"
                     step-str mod-name))
            (let ((cm-steps
                   (if ms-str
                     (let ((n (string->number ms-str)))
                       (unless (and (exact-integer? n) (> n 0))
                         (error "parse-quint-model-spec: @countermodel max-steps must be a positive exact integer" ms-str line))
                       (unless hdr-cm-depth (set! hdr-cm-depth n))
                       n)
                     6)))
              (set! parsed-cms
                    (cons (.o dropped-guard: guard-sym
                              step-action: step-str
                              max-steps: cm-steps
                              expected-itf-predicate: itf-str)
                          parsed-cms))))))
       ((string-prefix? "// Limits: " line)
        (set! hdr-limits-text (string-trim (qnt-after-prefix line "// Limits: "))))))
    (qnt-split-lines source))
  (let ((final-vdepth (or hdr-verify-depth 12))
        (final-cmdepth (or hdr-cm-depth 6))
        (final-cms (reverse parsed-cms)))
    (.o module-name: mod-name
        model-identity: hdr-model-id
        has-state-record?: parsed-has-state?
        has-step?: parsed-has-step?
        safety-source: parsed-safety-source
        verify-depth: final-vdepth
        countermodel-depth: final-cmdepth
        op-names: all-op-names
        run-traces: all-run-traces
        countermodels: final-cms
        limits: hdr-limits-text)))
