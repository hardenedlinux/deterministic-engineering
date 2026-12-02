;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Fun-Flow Execution Control Plane — Native Stdlib Utilities, POSIX lstat Guards,
;;; S-Expression Metadata/Dependency Extractors & Content-Addressed SHA-256 Digest.
;;; Uses Gerbil 0.19 native `:std/string/misc` (`string-trim`, `string-join`) and
;;; shared NUL-checked `posix-shell-quote` from `library/verification-flow/attestation`.
(import
  :std/crypto/digest
  :std/encoding/hex
  :std/list/list
  :std/misc/ports
  (only-in :std/string/misc string-trim string-join)
  (only-in :clan/poo/object .get)
  (only-in :deterministic-engineering/library/verification-flow/attestation
           posix-shell-quote
           safe-relative-child-path?))
(export
  skip-walk-dirs
  auto-env-prefixes
  lstat-file-type
  dir-exists?
  regular-file?
  non-symlink-dir?
  regular-non-symlink-file?
  assert-not-symlink-path!
  sort-strings
  list-take
  list-dir-sorted
  strip-trailing-slash
  strip-dot-slash
  rel-path
  path-join
  path-basename
  path-stem
  find-files
  collect-input-files
  read-all-sexprs
  sym-or-str->string
  str-join
  str-trim
  shell-quote
  split-csv
  string-downcase-ascii
  dedup-sorted-strings
  sha256-of-unit
  extract-quoted-symbol-list
  extract-interface-meta
  extract-library-imports-from-form
  build-library-dep-graph
  transitive-library-deps
  detect-mandatory-env-tags)

(def skip-walk-dirs
  '("node_modules" "target" ".lake" ".devenv" "vendor" ".git" ".gerbil" ".data"))

(def auto-env-prefixes
  '("RESOURCE_CARGO" "RESOURCE_RUSTC" "SOURCE_CONTRACT_"))

(def (lstat-file-type p)
  (with-catch (lambda (_) #f)
    (lambda () (file-info-type (file-info p #f)))))

(def (dir-exists? p)
  (and (file-exists? p) (eq? (file-type p) 'directory)))

(def (regular-file? p)
  (and (file-exists? p) (eq? (file-type p) 'regular)))

(def (non-symlink-dir? p)
  (eq? (lstat-file-type p) 'directory))

(def (regular-non-symlink-file? p)
  (eq? (lstat-file-type p) 'regular))

;; Native POSIX lstat() anti-symlink guard (BUG-R19/R20): rejects symlinked cache/report paths.
(def (assert-not-symlink-path! path label)
  (when (eq? (lstat-file-type path) 'symbolic-link)
    (error (string-append "Refusing symlink for " label) path)))

(def (sort-strings xs)
  (list-sort string<? xs))

(def (list-take xs n)
  (if (or (<= n 0) (null? xs))
    '()
    (cons (car xs) (list-take (cdr xs) (- n 1)))))

(def (list-dir-sorted dir)
  (if (dir-exists? dir)
    (sort-strings (directory-files dir))
    '()))

(def (strip-trailing-slash p)
  (let ((n (string-length p)))
    (if (and (> n 1) (string-suffix? "/" p))
      (substring p 0 (- n 1))
      p)))

(def (strip-dot-slash p)
  (if (and (>= (string-length p) 2) (string-prefix? "./" p))
    (substring p 2 (string-length p))
    p))

(def (rel-path repo-root full)
  (def norm-root
    (if (string-suffix? "/" repo-root) repo-root (string-append repo-root "/")))
  (if (string-prefix? norm-root full)
    (substring full (string-length norm-root) (string-length full))
    full))

(def (path-join a b)
  (cond
   ((or (equal? a "") (equal? a ".")) b)
   ((string-suffix? "/" a) (string-append a b))
   (else (string-append a "/" b))))

(def (path-basename p)
  (path-strip-directory p))

(def (path-stem p suffix)
  (def b (path-basename p))
  (if (string-suffix? suffix b)
    (substring b 0 (- (string-length b) (string-length suffix)))
    b))

(def (find-files dir pred)
  (def acc '())
  (let walk ((cur dir))
    (for-each
      (lambda (name)
        (unless (member name skip-walk-dirs)
          (let* ((full (path-join cur name))
                 (ft (lstat-file-type full)))
            (cond
             ((eq? ft 'directory) (walk full))
             ((and (eq? ft 'regular) (pred full name))
              (set! acc (cons full acc)))))))
      (list-dir-sorted cur)))
  (sort-strings acc))

(def (collect-input-files repo-root rel-paths)
  (def seen (make-hash-table))
  (def acc '())
  (def (add-file! full)
    (def r (rel-path repo-root full))
    (unless (hash-key? seen r)
      (hash-put! seen r #t)
      (set! acc (cons r acc))))
  (for-each
    (lambda (rp)
      (def full (path-expand rp repo-root))
      (def ft (lstat-file-type full))
      (cond
       ((eq? ft 'directory)
        (for-each add-file! (find-files full (lambda (_ __) #t))))
       ((eq? ft 'regular)
        (add-file! full))))
    rel-paths)
  (sort-strings acc))

(def (read-all-sexprs file-path)
  (if (not (regular-non-symlink-file? file-path))
    '()
    (call-with-input-file file-path
      (lambda (port)
        (let loop ((acc '()))
          (let ((form (read port)))
            (if (eof-object? form)
              (reverse acc)
              (loop (cons form acc)))))))))

(def (sym-or-str->string x)
  (cond
   ((symbol? x) (symbol->string x))
   ((keyword? x) (keyword->string x))
   ((string? x) x)
   (else #f)))

;; Direct native Gerbil 0.19 stdlib & shared leaf aliases (zero hand-rolled duplicates).
(def str-join string-join)
(def str-trim string-trim)
(def shell-quote posix-shell-quote)

(def (split-csv s)
  (filter (lambda (x) (> (string-length x) 0))
          (map str-trim (string-split s #\,))))

(def (string-downcase-ascii s)
  (list->string (map char-downcase (string->list s))))

(def (dedup-sorted-strings xs)
  (def seen (make-hash-table))
  (def acc '())
  (for-each
    (lambda (s)
      (when (and (string? s) (not (hash-key? seen s)))
        (hash-put! seen s #t)
        (set! acc (cons s acc))))
    xs)
  (sort-strings acc))

(def (resolve-contained-unit-input repo-root rp)
  (unless (safe-relative-child-path? rp)
    (error "Refusing unsafe or repo-escaping verification input path" rp))
  (let loop ((segs (string-split rp #\/)) (acc repo-root))
    (let* ((seg (car segs))
           (rest (cdr segs))
           (cur (path-expand seg acc))
           (ft (lstat-file-type cur)))
      (when (eq? ft 'symbolic-link)
        (error "Refusing symlinked verification input" rp cur))
      (if (null? rest)
        (values cur ft)
        (cond
         ((not ft) (values cur #f))
         ((eq? ft 'directory) (loop rest cur))
         (else (error "Refusing non-directory intermediate verification input path" rp cur)))))))

(def (sha256-of-unit repo-root unit)
  (def parts
    (list (string-append "unit:" (.get unit id) "\nkind:" (symbol->string (.get unit kind))
                         "\nscript:" (.get unit script) "\n")))
  (for-each
    (lambda (rp)
      (let-values (((full ft) (resolve-contained-unit-input repo-root rp)))
        (set! parts (cons (string-append "file:" rp "\n") parts))
        (when (eq? ft 'regular)
          (set! parts (cons (hex-encode (sha256 (read-file-u8vector full))) parts))
          (set! parts (cons "\n" parts)))))
    (.get unit inputs))
  (hex-encode (sha256 (string->bytes (apply string-append (reverse parts))))))

(def (extract-quoted-symbol-list val)
  (def raw
    (cond
     ((and (pair? val) (eq? (car val) 'quote) (pair? (cdr val)) (list? (cadr val)))
      (cadr val))
     ((list? val) val)
     (else '())))
  (filter-map (lambda (x) (and (symbol? x) (symbol->string x))) raw))

(def (extract-interface-meta iface-path)
  (def forms (read-all-sexprs iface-path))
  (def identity-str #f)
  (def tags '())
  (let walk ((node forms))
    (when (pair? node)
      (let loop ((cur node))
        (when (pair? cur)
          (let ((head (car cur)))
            (cond
             ((and (keyword? head) (equal? (keyword->string head) "identity") (pair? (cdr cur)))
              (let ((v (cadr cur)))
                (cond
                 ((and (pair? v) (eq? (car v) 'quote) (pair? (cdr v)) (symbol? (cadr v)))
                  (set! identity-str (symbol->string (cadr v))))
                 ((symbol? v) (set! identity-str (symbol->string v)))
                 ((string? v) (set! identity-str v))))
              (loop (cddr cur)))
             ((and (keyword? head) (equal? (keyword->string head) "tags") (pair? (cdr cur)))
              (set! tags (append tags (extract-quoted-symbol-list (cadr cur))))
              (loop (cddr cur)))
             (else
              (when (pair? head) (walk head))
              (loop (cdr cur)))))))))
  (values identity-str (dedup-sorted-strings tags)))

(def (extract-library-imports-from-form form)
  (cond
   ((symbol? form)
    (let ((s (symbol->string form)))
      (if (string-prefix? ":deterministic-engineering/library/" s)
        (let* ((rest (substring s (string-length ":deterministic-engineering/library/") (string-length s)))
               (slash (string-index rest #\/)))
          (if slash (list (substring rest 0 slash)) '()))
        '())))
   ((string? form)
    (if (string-prefix? "../" form)
      (let* ((rest (substring form 3 (string-length form)))
             (slash (string-index rest #\/)))
        (if slash (list (substring rest 0 slash)) '()))
      '()))
   ((pair? form)
    (append (extract-library-imports-from-form (car form))
            (extract-library-imports-from-form (cdr form))))
   (else '())))

(def (build-library-dep-graph repo-root)
  (def lib-dir (path-expand "library" repo-root))
  (def graph (make-hash-table))
  (for-each
    (lambda (mod)
      (def mod-dir (path-join lib-dir mod))
      (when (non-symlink-dir? mod-dir)
        (let ((deps '()))
          (for-each
            (lambda (fname)
              (when (string-suffix? ".ss" fname)
                (for-each
                  (lambda (f)
                    (when (and (pair? f) (eq? (car f) 'import))
                      (for-each
                        (lambda (d)
                          (when (and (not (equal? d mod))
                                     (non-symlink-dir? (path-join lib-dir d))
                                     (not (member d deps)))
                            (set! deps (cons d deps))))
                        (extract-library-imports-from-form (cdr f)))))
                  (read-all-sexprs (path-join mod-dir fname)))))
            (list-dir-sorted mod-dir))
          (hash-put! graph mod (sort-strings deps)))))
    (list-dir-sorted lib-dir))
  graph)

(def (transitive-library-deps graph root-mod)
  (def visited (make-hash-table))
  (hash-put! visited root-mod #t)
  (let loop ((queue (list root-mod)))
    (unless (null? queue)
      (let* ((cur (car queue))
             (next-deps (filter (lambda (d) (and (hash-key? graph d) (not (hash-key? visited d))))
                                (or (hash-get graph cur) '()))))
        (for-each (lambda (d) (hash-put! visited d #t)) next-deps)
        (loop (append (cdr queue) next-deps)))))
  (sort-strings (hash-keys visited)))

(def (detect-mandatory-env-tags file-path)
  (def forms (read-all-sexprs file-path))
  (def needs-env? #f)
  (let walk ((node forms))
    (when (and (not needs-env?) (pair? node))
      (if (and (eq? (car node) 'getenv)
               (pair? (cdr node))
               (string? (cadr node))
               (null? (cddr node)))
        (let ((var-name (cadr node)))
          (unless (ormap (lambda (p) (string-prefix? p var-name)) auto-env-prefixes)
            (set! needs-env? #t)))
        (begin
          (walk (car node))
          (walk (cdr node))))))
  (if needs-env? '("requires:env") '()))
