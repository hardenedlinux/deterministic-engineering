;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Native Gerbil-Parser deterministic LR structural grammar pack & CST event
;;; extractors for Quint 0.33.0.
;;; Split out of library/quint-methods/grammar.ss so every Scheme module stays
;;; strictly < 1,000 lines while grammar.ss re-exports all public symbols.
(import (only-in :clan/poo/object .o)
        (only-in :gerbil-parser/language-support/grammar deflanguage)
        (only-in :gerbil-parser/language-support/entry
                 deflanguage-parser-loader language-parser-entry-ref)
        (only-in :gerbil-parser/execution/artifact
                 parse-artifact-success?
                 parse-artifact-valid?
                 parse-artifact-valid-for-source?
                 parse-artifact-roundtrip
                 parse-artifact-events
                 event-kind
                 event-start
                 event-end
                 token-event?
                 token-event-lexeme)
        (only-in :gerbil-parser/graph-support/edit utf8-byte-slice))
(export quint-core-syntax
        quint-core-language
        quint-core-language-grammar
        parse-quint-core
        quint-source-qualified?
        quint-verify-source-or-error
        event-list-of
        normalize-ws
        quint-cst-module-info
        quint-cst-declarations
        quint-cst-type-fields
        quint-cst-record-fields
        find-decl-by-name
        find-field-by-name)

(deflanguage quint-core
  (syntax
    (lexical
     (root source-file)
     (lex
      (horizontal-whitespace HorizontalWhitespace (horizontal-whitespace+))
      (newline Newline (newline+))
      (comment Comment (line-comment "//"))
      (string String (quoted-string "\""))
      (number Number (decimal-digit+))
      (identifier Identifier (identifier))
      (punctuation Punctuation
                   (literals "..." "==" "!=" ">=" "<=" "=>" "->" ".*" "'" "=" "<" ">" "+" "-" "*" "/"
                             "(" ")" "[" "]" "{" "}" "," ":" ".")))
     (extras horizontal-whitespace newline comment)
     (keywords
      (kw-module "module")
      (kw-import "import")
      (kw-from "from")
      (kw-const "const")
      (kw-type "type")
      (kw-var "var")
      (kw-pure "pure")
      (kw-def "def")
      (kw-val "val")
      (kw-action "action")
      (kw-run "run")
      (kw-if "if")
      (kw-else "else")
      (kw-and "and")
      (kw-or "or")
      (kw-any "any")
      (kw-all "all")
      (kw-nondet "nondet")
      (kw-true "true")
      (kw-false "false"))
     (recoveries (module "GERBIL-PARSER-QUINT-V1" preserve-source))
     (conflicts selective-glr)
     (case-insensitive #f)))
  (rules
    (source-file
     (node SourceFile (repeat (field module module-decl))))
    (module-decl
     (node Module "module" (field name identifier) "{"
           (repeat (field decl module-item))
           "}"))
    (module-item
     (choice import-decl const-decl type-decl var-decl op-decl))
    (import-decl
     (node ImportDeclaration "import" (field target identifier)
           (optional (seq "(" (field binding param-binding)
                          (repeat (seq "," (field binding param-binding))) ")"))
           ".*" (optional (seq "from" (field source string)))))
    (param-binding
     (node ParamBinding (field name identifier) "=" (field value expr)))
    (const-decl
     (node ConstDeclaration "const" (field name identifier) ":" (field type type-expr)))
    (type-decl
     (node TypeDeclaration "type" (field name identifier) "=" (field type type-expr)))
    (var-decl
     (node VarDeclaration "var" (field name identifier) ":" (field type type-expr)))
    (op-decl
     (node OpDeclaration
           (optional "pure")
           (field qualifier (choice "action" "val" "def" "run"))
           (field name identifier)
           (optional (seq "("
                          (optional (seq (field param param-decl)
                                         (repeat (seq "," (field param param-decl)))))
                          ")"))
           (optional (seq ":" (field return-type type-expr)))
           "=" (field body expr)))
    (param-decl
     (node ParamDecl (field name identifier) ":" (field type type-expr)))
    (type-expr
     (choice
      (node GenericType (field name identifier) "[" (field arg type-expr)
            (repeat (seq "," (field arg type-expr))) "]")
      (node RecordType "{"
            (optional (seq (field field-decl type-field)
                           (repeat (seq "," (field field-decl type-field)))))
            "}")
      (node NamedType (field name identifier))))
    (type-field
     (node TypeField (field name identifier) ":" (field type type-expr)))

    ;; Stratified unambiguous expression grammar:
    (expr
     (choice
      if-expr
      lambda-expr
      assign-expr
      or-expr))
    (if-expr
     (node IfExpr "if" "(" (field cond expr) ")"
           (field then-branch expr) "else" (field else-branch expr)))
    (lambda-expr
     (node LambdaExpr (field param identifier) "=>" (field body expr)))
    (assign-expr
     (node AssignExpr (field target identifier) "'" "=" (field value expr)))
    (or-expr
     (choice
      (node OrExpr (field left or-expr) "or" (field right and-expr))
      and-expr))
    (and-expr
     (choice
      (node AndExpr (field left and-expr) "and" (field right cmp-expr))
      cmp-expr))
    (cmp-expr
     (choice
      (node CmpExpr (field left add-expr)
            (field op (choice "==" "!=" "<" ">" "<=" ">="))
            (field right add-expr))
      add-expr))
    (add-expr
     (choice
      (node AddExpr (field left add-expr)
            (field op (choice "+" "-"))
            (field right mul-expr))
      mul-expr))
    (mul-expr
     (choice
      (node MulExpr (field left mul-expr)
            (field op (choice "*" "/"))
            (field right unary-expr))
      unary-expr))
    (unary-expr
     (choice
      (node UnaryNegExpr "-" (field operand unary-expr))
      postfix-expr))
    (postfix-expr
     (choice
      (node MethodCallExpr (field receiver postfix-expr) "." (field method identifier)
            "(" (optional (seq (field arg expr) (repeat (seq "," (field arg expr))))) ")")
      (node FieldAccessExpr (field receiver postfix-expr) "." (field field identifier))
      primary-expr))
    (primary-expr
     (choice
      (node CallExpr (field callee identifier)
            "(" (optional (seq (field arg expr) (repeat (seq "," (field arg expr))))) ")")
      any-expr
      all-expr
      nondet-block-expr
      record-expr
      (node GroupedExpr "(" (field inner expr) ")")
      (node BoolLiteral (field value (choice "true" "false")))
      (node NumberLiteral (field value number))
      (node StringLiteral (field value string))
      (node NameExpr (field name identifier))))
    (any-expr
     (node AnyExpr "any" "{"
           (optional (seq (field branch expr) (repeat (seq "," (field branch expr)))))
           "}"))
    (all-expr
     (node AllExpr "all" "{"
           (optional (seq (field item expr) (repeat (seq "," (field item expr)))))
           "}"))
    (nondet-block-expr
     (node NondetBlockExpr "{"
           (field first-nondet nondet-stmt)
           (repeat (field more-nondet nondet-stmt))
           (field body expr)
           "}"))
    (nondet-stmt
     (node NondetStmt "nondet" (field name identifier) "=" (field domain expr)))
    (record-expr
     (node RecordExpr "{"
           (field entry record-entry)
           (repeat (seq "," (field entry record-entry)))
           "}"))
    (record-entry
     (choice
      (node RecordSpread "..." (field base expr))
      (node RecordField (field name identifier) ":" (field value expr))))))

(deflanguage-parser-loader quint-core-language
  (grammar quint-core-syntax)
  (parse parse-quint-core)
  (slots metadata: (.o language: "quint" version: "0.33.0" contract: "quint.native-core.v1")))

(def quint-core-language-grammar
  (language-parser-entry-ref quint-core-language 'descriptor))

(def (quint-source-qualified? source) => :boolean
  (if (and (string? source)
           (let ((art (parse-quint-core source)))
             (and (parse-artifact-success? art)
                  (parse-artifact-valid? art)
                  (parse-artifact-valid-for-source? art source)
                  (equal? (parse-artifact-roundtrip art) source))))
      #t
      #f))

(def (quint-verify-source-or-error (next-src : :string) (ctx-label : :string))
  (def art (parse-quint-core next-src))
  (unless (and (parse-artifact-success? art)
               (parse-artifact-valid-for-source? art next-src))
    (error "gerbil-parser verification failed after SpanEdit" ctx-label))
  art)

(def (event-list-of art)
  (def events (parse-artifact-events art))
  (if (vector? events) (vector->list events) events))

(def (normalize-ws (str : :string))
  (def len (string-length str))
  (let loop ((i 0) (out '()) (in-ws? #t))
    (if (>= i len)
      (let ((chars (reverse out)))
        (list->string
          (if (and (pair? chars) (char=? (car (reverse chars)) #\space))
            (reverse (cdr (reverse chars)))
            chars)))
      (let ((ch (string-ref str i)))
        (if (or (char=? ch #\space) (char=? ch #\tab) (char=? ch #\newline) (char=? ch #\return))
          (if in-ws?
            (loop (+ i 1) out #t)
            (loop (+ i 1) (cons #\space out) #t))
          (loop (+ i 1) (cons ch out) #f))))))

;; Extracts the top-level Module's name, name byte span, and outer brace offsets.
(def (quint-cst-module-info (source : :string)) => :list
  (def art (parse-quint-core source))
  (unless (parse-artifact-success? art)
    (error "quint-cst-module-info: failed to parse Quint source"))
  (def events (event-list-of art))
  (def mod-name #f)
  (def name-start #f)
  (def name-end #f)
  (def open-brace #f)
  (def close-brace #f)
  (def in-mod? #f)
  (def in-mod-name? #f)
  (def mod-id #f)
  (def mod-count 0)
  (def field-depth 0)
  (for-each
    (lambda (ev)
      (let ((k (event-kind ev)))
        (cond
         ((and (eq? k 'start-node) (eq? (vector-ref ev 2) 'Module))
          (set! mod-count (+ mod-count 1))
          (when (> mod-count 1)
            (error "quint-cst-module-info: expected exactly one Module node"))
          (set! in-mod? #t)
          (set! mod-id (vector-ref ev 1))
          (set! field-depth 0))
         ((and (eq? k 'finish-node) in-mod? (= (vector-ref ev 1) mod-id))
          (set! close-brace (- (event-end ev) 1))
          (set! in-mod? #f))
         ((and in-mod? (eq? k 'start-field))
          (when (and (= field-depth 0) (eq? (vector-ref ev 1) 'name))
            (set! in-mod-name? #t))
          (set! field-depth (+ field-depth 1)))
         ((and in-mod? (eq? k 'finish-field))
          (set! field-depth (- field-depth 1))
          (when (and (= field-depth 0) (eq? (vector-ref ev 1) 'name))
            (set! in-mod-name? #f)))
         ((and in-mod? (token-event? ev))
          (when (and in-mod-name? (not mod-name))
            (set! mod-name (token-event-lexeme ev))
            (set! name-start (event-start ev))
            (set! name-end (event-end ev)))
          (when (and (= field-depth 0) (not open-brace) (equal? (token-event-lexeme ev) "{"))
            (set! open-brace (event-start ev)))))))
    events)
  (unless (and (= mod-count 1) mod-name name-start name-end open-brace close-brace)
    (error "quint-cst-module-info: no Module node found"))
  (list (cons 'name mod-name)
        (cons 'name-start name-start)
        (cons 'name-end name-end)
        (cons 'open-brace open-brace)
        (cons 'close-brace close-brace)))

;; Walks gerbil-parser's CST event stream (O(n)) to extract top-level Quint
;; declarations with exact UTF-8 byte spans: ((kind . sym) (qualifier . str/#f)
;; (name . str) (start . int) (end . int) (body-start . int) (body-end . int)
;; (body-kind . sym/#f)).
(def (quint-cst-declarations (source : :string)) => :list
  (def art (parse-quint-core source))
  (unless (parse-artifact-success? art)
    (error "quint-cst-declarations: failed to parse Quint source"))
  (def decl-kinds '(ImportDeclaration ConstDeclaration TypeDeclaration VarDeclaration OpDeclaration))
  (def results '())
  (def active-kind #f)
  (def active-id #f)
  (def active-start #f)
  (def active-name #f)
  (def active-qualifier #f)
  (def active-body-start #f)
  (def active-body-end #f)
  (def active-body-kind #f)
  (def active-source-start #f)
  (def active-source-end #f)
  (def active-source-lexeme #f)
  (def in-name-field? #f)
  (def in-qual-field? #f)
  (def in-body-field? #f)
  (def in-source-field? #f)
  (def field-depth 0)
  (for-each
    (lambda (ev)
      (let ((k (event-kind ev)))
        (cond
         ((and (eq? k 'start-node) (not active-kind) (memq (vector-ref ev 2) decl-kinds))
          (set! active-kind (vector-ref ev 2))
          (set! active-id (vector-ref ev 1))
          (set! active-start (event-start ev))
          (set! active-name #f)
          (set! active-qualifier #f)
          (set! active-body-start #f)
          (set! active-body-end #f)
          (set! active-body-kind #f)
          (set! active-source-start #f)
          (set! active-source-end #f)
          (set! active-source-lexeme #f)
          (set! in-name-field? #f)
          (set! in-qual-field? #f)
          (set! in-body-field? #f)
          (set! in-source-field? #f)
          (set! field-depth 0))
         ((and (eq? k 'finish-node) active-kind (= (vector-ref ev 1) active-id))
          (set! results
                (cons (list (cons 'kind active-kind)
                            (cons 'qualifier active-qualifier)
                            (cons 'name (or active-name ""))
                            (cons 'start active-start)
                            (cons 'end (event-end ev))
                            (cons 'body-start active-body-start)
                            (cons 'body-end active-body-end)
                            (cons 'body-kind active-body-kind)
                            (cons 'source-start active-source-start)
                            (cons 'source-end active-source-end)
                            (cons 'source-lexeme active-source-lexeme))
                      results))
          (set! active-kind #f)
          (set! active-id #f))
         ((and active-kind (eq? k 'start-node) in-body-field? (not active-body-kind))
          (set! active-body-kind (vector-ref ev 2)))
         ((and active-kind (eq? k 'start-field))
          (let ((fname (vector-ref ev 1)))
            (when (and (= field-depth 0) (or (eq? fname 'name) (eq? fname 'target)))
              (set! in-name-field? #t))
            (when (and (= field-depth 0) (eq? fname 'qualifier))
              (set! in-qual-field? #t))
            (when (and (= field-depth 0) (eq? fname 'source))
              (set! in-source-field? #t))
            (when (and (= field-depth 0) (or (eq? fname 'body) (eq? fname 'type)))
              (set! active-body-start (event-start ev))
              (set! in-body-field? #t))
            (set! field-depth (+ field-depth 1))))
         ((and active-kind (eq? k 'finish-field))
          (set! field-depth (- field-depth 1))
          (let ((fname (vector-ref ev 1)))
            (when (and (= field-depth 0) (or (eq? fname 'name) (eq? fname 'target)))
              (set! in-name-field? #f))
            (when (and (= field-depth 0) (eq? fname 'qualifier))
              (set! in-qual-field? #f))
            (when (and (= field-depth 0) (eq? fname 'source))
              (set! in-source-field? #f))
            (when (and (= field-depth 0) (or (eq? fname 'body) (eq? fname 'type)))
              (set! active-body-end (event-end ev))
              (set! in-body-field? #f))))
         ((and active-kind in-name-field? (token-event? ev) (not active-name))
          (set! active-name (token-event-lexeme ev)))
         ((and active-kind in-qual-field? (token-event? ev) (not active-qualifier))
          (set! active-qualifier (token-event-lexeme ev)))
         ((and active-kind in-source-field? (token-event? ev) (not active-source-lexeme))
          (set! active-source-lexeme (token-event-lexeme ev))
          (set! active-source-start (event-start ev))
          (set! active-source-end (event-end ev))))))
    (event-list-of art))
  (reverse results))

;; Structural CST extraction of direct TypeField entries inside a RecordType span.
(def (quint-cst-type-fields (source : :string) (bytes : :u8vector) (span-start : :fixnum) (span-end : :fixnum)) => :list
  (def art (parse-quint-core source))
  (unless (parse-artifact-success? art)
    (error "quint-cst-type-fields: failed to parse Quint source"))
  (def results '())
  (def rtype-depth 0)
  (def tf-id #f)
  (def tf-name #f)
  (def tf-tstart #f)
  (def tf-tend #f)
  (def in-name? #f)
  (def field-depth 0)
  (for-each
    (lambda (ev)
      (let* ((k (event-kind ev))
             (s (event-start ev))
             (e (event-end ev))
             (in-range?
              (if (or (eq? k 'finish-node) (eq? k 'finish-field))
                (and (integer? e) (> e span-start) (<= e span-end))
                (and (integer? s) (>= s span-start) (< s span-end)))))
        (when in-range?
          (cond
           ((and (eq? k 'start-node) (eq? (vector-ref ev 2) 'RecordType))
            (set! rtype-depth (+ rtype-depth 1)))
           ((and (eq? k 'finish-node) (eq? (vector-ref ev 2) 'RecordType))
            (set! rtype-depth (- rtype-depth 1)))
           ((and (= rtype-depth 1) (not tf-id) (eq? k 'start-node) (eq? (vector-ref ev 2) 'TypeField))
            (set! tf-id (vector-ref ev 1))
            (set! tf-name #f)
            (set! tf-tstart #f)
            (set! tf-tend #f)
            (set! in-name? #f)
            (set! field-depth 0))
           ((and tf-id (eq? k 'finish-node) (= (vector-ref ev 1) tf-id))
            (when (and tf-name tf-tstart tf-tend)
              (set! results (cons (list (cons 'name tf-name)
                                        (cons 'type (utf8-byte-slice bytes tf-tstart tf-tend)))
                                  results)))
            (set! tf-id #f))
           ((and tf-id (eq? k 'start-field))
            (let ((fn (vector-ref ev 1)))
              (when (and (= field-depth 0) (eq? fn 'name)) (set! in-name? #t))
              (when (and (= field-depth 0) (eq? fn 'type)) (set! tf-tstart s))
              (set! field-depth (+ field-depth 1))))
           ((and tf-id (eq? k 'finish-field))
            (set! field-depth (- field-depth 1))
            (let ((fn (vector-ref ev 1)))
              (when (and (= field-depth 0) (eq? fn 'name)) (set! in-name? #f))
              (when (and (= field-depth 0) (eq? fn 'type)) (set! tf-tend e))))
           ((and tf-id in-name? (token-event? ev) (not tf-name))
            (set! tf-name (token-event-lexeme ev)))))))
    (event-list-of art))
  (reverse results))

;; Structural CST extraction of direct RecordField entries inside a RecordExpr span.
(def (quint-cst-record-fields (source : :string) (bytes : :u8vector) (span-start : :fixnum) (span-end : :fixnum)) => :list
  (def art (parse-quint-core source))
  (unless (parse-artifact-success? art)
    (error "quint-cst-record-fields: failed to parse Quint source"))
  (def results '())
  (def rec-depth 0)
  (def rf-id #f)
  (def rf-name #f)
  (def rf-vstart #f)
  (def rf-vend #f)
  (def in-name? #f)
  (def field-depth 0)
  (for-each
    (lambda (ev)
      (let* ((k (event-kind ev))
             (s (event-start ev))
             (e (event-end ev))
             (in-range?
              (if (or (eq? k 'finish-node) (eq? k 'finish-field))
                (and (integer? e) (> e span-start) (<= e span-end))
                (and (integer? s) (>= s span-start) (< s span-end)))))
        (when in-range?
          (cond
           ((and (eq? k 'start-node) (eq? (vector-ref ev 2) 'RecordExpr))
            (set! rec-depth (+ rec-depth 1)))
           ((and (eq? k 'finish-node) (eq? (vector-ref ev 2) 'RecordExpr))
            (set! rec-depth (- rec-depth 1)))
           ((and (= rec-depth 1) (not rf-id) (eq? k 'start-node) (eq? (vector-ref ev 2) 'RecordField))
            (set! rf-id (vector-ref ev 1))
            (set! rf-name #f)
            (set! rf-vstart #f)
            (set! rf-vend #f)
            (set! in-name? #f)
            (set! field-depth 0))
           ((and rf-id (eq? k 'finish-node) (= (vector-ref ev 1) rf-id))
            (when (and rf-name rf-vstart rf-vend)
              (set! results (cons (list (cons 'name rf-name)
                                        (cons 'val-start rf-vstart)
                                        (cons 'val-end rf-vend)
                                        (cons 'value (utf8-byte-slice bytes rf-vstart rf-vend)))
                                  results)))
            (set! rf-id #f))
           ((and rf-id (eq? k 'start-field))
            (let ((fn (vector-ref ev 1)))
              (when (and (= field-depth 0) (eq? fn 'name)) (set! in-name? #t))
              (when (and (= field-depth 0) (eq? fn 'value)) (set! rf-vstart s))
              (set! field-depth (+ field-depth 1))))
           ((and rf-id (eq? k 'finish-field))
            (set! field-depth (- field-depth 1))
            (let ((fn (vector-ref ev 1)))
              (when (and (= field-depth 0) (eq? fn 'name)) (set! in-name? #f))
              (when (and (= field-depth 0) (eq? fn 'value)) (set! rf-vend e))))
           ((and rf-id in-name? (token-event? ev) (not rf-name))
            (set! rf-name (token-event-lexeme ev)))))))
    (event-list-of art))
  (reverse results))

(def (find-decl-by-name (decls : :list) (name : :string))
  (let loop ((rest decls))
    (cond
     ((null? rest) #f)
     ((equal? (cdr (assq 'name (car rest))) name) (car rest))
     (else (loop (cdr rest))))))

(def (find-field-by-name (fields : :list) (name : :string))
  (let loop ((rest fields))
    (cond
     ((null? rest) #f)
     ((equal? (cdr (assq 'name (car rest))) name) (car rest))
     (else (loop (cdr rest))))))
