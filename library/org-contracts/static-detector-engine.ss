;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Scheme Declarative Static-Detector Engine (`de.static-detector.v1`).
;;;
;;; Ownership boundary:
;;;   - Detection knowledge lives ONLY in `catalog/rule-id-contract.org` as
;;;     `#+begin_src json :static-detector` blocks (one block per detector), bound
;;;     to a registered `:RULE_ID:`. This module never hardcodes a rule pattern.
;;;   - This engine is a generic evaluator: Scheme-aware comment/string stripping,
;;;     anchor regex iteration, balanced-form extraction, and a small predicate
;;;     language (`all`/`any`/`not`/`block`/`head`/`window`/`around`/`file`/
;;;     `path-suffix`/`true`) plus two structural kinds (`pass-sequence-dag`,
;;;     `catalog-coherence`) and per-line `line-lens` ASP lenses.
;;;   - Pure functional: zero I/O, zero `eval`; JSON is decoded as data only.
(import (only-in :clan/poo/object .o .ref .slot? object?)
        (only-in :gerbil/core string-contains string-join string-prefix? string-suffix?)
        (only-in :std/encoding/json JSONReadOptions current-json-read-options read-json)
        (only-in :std/list/list delete-duplicates/hash filter filter-map)
        (only-in :std/list/walist PureAList? walist->list)
        (only-in :std/string/misc string-trim)
        (only-in :std/text/pregexp pregexp pregexp-match-positions pregexp-quote)
        (only-in :orgize/languages/org/modules/org-elements/values
                 org-element-graph-records))

(export extract-static-detectors
        run-static-detectors
        strip-scheme-comments-and-strings
        static-detector-kinds)

(def static-detector-kinds '("anchor-block" "pass-sequence-dag" "catalog-coherence" "line-lens"))

;;; ── small helpers ───────────────────────────────────────────────────────────

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (json->data v)
  (cond
   ((PureAList? v)
    (map (lambda (kv) (cons (car kv) (json->data (cdr kv)))) (walist->list v)))
   ((pair? v) (map json->data v))
   (else v)))

(def (dget d (k :- :symbol) (default #f))
  (let ((e (and (list? d) (assq k d))))
    (if e (cdr e) default)))

(def (opt-slot obj (key :- :symbol) default)
  (if (and (object? obj) (.slot? obj key)) (.ref obj key) default))

(def (take-chars (s :- :string) (n :- :fixnum)) => :string
  (if (<= (string-length s) n) s (substring s 0 n)))

(def (collapse-ws (s :- :string)) => :string
  (let ((out (open-output-string)) (len (string-length s)))
    (let loop ((i 0) (in-ws? #f))
      (if (>= i len)
        (get-output-string out)
        (let ((c (string-ref s i)))
          (if (char-whitespace? c)
            (begin (unless in-ws? (write-char #\space out)) (loop (+ i 1) #t))
            (begin (write-char c out) (loop (+ i 1) #f))))))))

(def (substring-index (s :- :string) (needle :- :string) (start :- :fixnum))
  (let ((slen (string-length s))
        (nlen (string-length needle)))
    (if (= nlen 0)
      start
      (let ((limit (- slen nlen)))
        (let loop ((i start))
          (cond
           ((> i limit) #f)
           ((let match-at ((j 0))
              (cond
               ((>= j nlen) #t)
               ((char=? (string-ref s (+ i j)) (string-ref needle j)) (match-at (+ j 1)))
               (else #f)))
            i)
           (else (loop (+ i 1)))))))))

(def (replace-all (s :- :string) (needle :- :string) (rep :- :string)) => :string
  (let ((nlen (string-length needle)))
    (if (= nlen 0)
      s
      (let loop ((start 0) (acc '()))
        (let ((idx (substring-index s needle start)))
          (if idx
            (loop (+ idx nlen) (cons rep (cons (substring s start idx) acc)))
            (apply string-append (reverse (cons (substring s start (string-length s)) acc)))))))))

(def (detect-lang (path :- :string))
  (let ((p (string-downcase path)))
    (cond
     ((or (string-suffix? ".ss" p) (string-suffix? ".scm" p) (string-suffix? ".sld" p)) "scheme")
     ((string-suffix? ".rs" p) "rust")
     ((string-suffix? ".go" p) "go")
     ((string-suffix? ".py" p) "python")
     ((or (string-suffix? ".ts" p) (string-suffix? ".tsx" p) (string-suffix? ".mts" p)) "typescript")
     ((or (string-suffix? ".c" p) (string-suffix? ".h" p)) "c")
     ((or (string-suffix? ".cc" p) (string-suffix? ".cpp" p) (string-suffix? ".hpp" p)) "cpp")
     (else #f))))

;;; Strip Scheme/Gerbil line comments (`;`), nested block comments (`#| |#`), and
;;; string literal contents (quotes kept) while preserving every newline offset.
(def (strip-scheme-comments-and-strings (src :- :string)) => :string
  (let ((out (open-output-string)) (n (string-length src)))
    (let loop ((i 0) (depth 0) (in-str? #f))
      (if (>= i n)
        (get-output-string out)
        (let ((ch (string-ref src i))
              (nx (and (< (+ i 1) n) (string-ref src (+ i 1)))))
          (cond
           ((> depth 0)
            (cond
             ((and (char=? ch #\#) (eqv? nx #\|)) (loop (+ i 2) (+ depth 1) #f))
             ((and (char=? ch #\|) (eqv? nx #\#)) (loop (+ i 2) (- depth 1) #f))
             (else (when (char=? ch #\newline) (write-char #\newline out))
                   (loop (+ i 1) depth #f))))
           (in-str?
            (cond
             ((and (char=? ch #\\) nx)
              (when (char=? nx #\newline) (write-char #\newline out))
              (loop (+ i 2) 0 #t))
             ((char=? ch #\") (write-char #\" out) (loop (+ i 1) 0 #f))
             (else (when (char=? ch #\newline) (write-char #\newline out))
                   (loop (+ i 1) 0 #t))))
           ((char=? ch #\") (write-char #\" out) (loop (+ i 1) 0 #t))
           ((and (char=? ch #\#) (eqv? nx #\|)) (loop (+ i 2) 1 #f))
           ((char=? ch #\;)
            (let skip ((j i))
              (if (or (>= j n) (char=? (string-ref src j) #\newline))
                (loop j 0 #f)
                (skip (+ j 1)))))
           (else (write-char ch out) (loop (+ i 1) 0 #f))))))))

(def (newline-index (text :- :string)) => :vector
  (let ((n (string-length text)))
    (let loop ((i 0) (acc '()))
      (cond
       ((>= i n) (list->vector (reverse acc)))
       ((char=? (string-ref text i) #\newline) (loop (+ i 1) (cons i acc)))
       (else (loop (+ i 1) acc))))))

;;; 1-based line number of character offset `idx` (binary search over newlines).
(def (line-at (nl :- :vector) (idx :- :fixnum)) => :fixnum
  (let loop ((lo 0) (hi (vector-length nl)))
    (if (>= lo hi)
      (+ lo 1)
      (let ((mid (quotient (+ lo hi) 2)))
        (if (< (vector-ref nl mid) idx) (loop (+ mid 1) hi) (loop lo mid))))))

(def (balanced-end (text :- :string) (open :- :fixnum)) => :fixnum
  (let ((n (string-length text)))
    (let loop ((j open) (depth 0))
      (if (>= j n)
        n
        (let ((c (string-ref text j)))
          (cond
           ((or (char=? c #\() (char=? c #\[)) (loop (+ j 1) (+ depth 1)))
           ((or (char=? c #\)) (char=? c #\]))
            (if (= depth 1) (+ j 1) (loop (+ j 1) (- depth 1))))
           (else (loop (+ j 1) depth))))))))

;;; ── regex cache ─────────────────────────────────────────────────────────────

(def (make-regex-cache) (make-hash-table))

(def (rx cache (src :- :string))
  (or (hash-get cache src)
      (let ((compiled (pregexp src)))
        (hash-put! cache src compiled)
        compiled)))

(def (rx-search? cache (src :- :string) (text :- :string)) => :boolean
  (if (pregexp-match-positions (rx cache src) text) #t #f))

(def (substitute-captures (template :- :string) (captures : :list) (quote? :- :boolean)) => :string
  (let loop ((k 1) (cs captures) (acc template))
    (if (null? cs)
      acc
      (let ((c (or (car cs) "")))
        (loop (+ k 1) (cdr cs)
              (replace-all acc (string-append "{" (number->string k) "}")
                           (if quote? (pregexp-quote c) c)))))))

;;; ── catalog extraction (Orgize AST src blocks) ─────────────────────────────

(def (src-block-static-detector? (fof :- :procedure) rec) => :boolean
  (let ((hkeys (fof rec "header-key"))
        (hparams (fof rec "header-parameters")))
    (if (or (and (list? hkeys) (member "static-detector" hkeys))
            (and (string? hparams) (string-contains (string-downcase hparams) ":static-detector")))
      #t #f)))

(def (decode-json-body (body :- :string))
  (with-catch
   (lambda (_) #f)
   (lambda ()
     (json->data
      (parameterize ((current-json-read-options (JSONReadOptions key-as-symbol: #t)))
        (call-with-input-string body read-json))))))

;;; Returns `(values detectors lenses rejections)`; each detector is a decoded
;;; association list. Unknown kinds or undecodable blocks fail closed into
;;; `rejections` (never silently admitted).
(def (extract-static-detectors view (fof :- :procedure))
  (let ((dets '()) (lenses '()) (rejections '()))
    (for-each
     (lambda (r)
       (when (and (equal? (.ref r 'kind) "src-block") (src-block-static-detector? fof r))
         (let* ((body (or (fof r "body") ""))
                (d (decode-json-body body)))
           (cond
            ((not (and (list? d) (pair? d)))
             (set! rejections (cons "INVALID_STATIC_DETECTOR_JSON" rejections)))
            ((not (equal? (dget d 'schema "") "de.static-detector.v1"))
             (set! rejections (cons (string-append "UNSUPPORTED_STATIC_DETECTOR_SCHEMA: " (dget d 'id "?")) rejections)))
            ((not (member (dget d 'kind "") static-detector-kinds))
             (set! rejections (cons (string-append "UNKNOWN_STATIC_DETECTOR_KIND: " (dget d 'id "?")) rejections)))
            ((equal? (dget d 'kind) "line-lens") (set! lenses (cons d lenses)))
            ((not (non-empty-str? (dget d 'ruleId #f)))
             (set! rejections (cons (string-append "STATIC_DETECTOR_MISSING_RULE_ID: " (dget d 'id "?")) rejections)))
            (else (set! dets (cons d dets)))))))
     (org-element-graph-records view))
    (values (reverse dets) (reverse lenses) (reverse rejections))))

;;; ── predicate evaluation ───────────────────────────────────────────────────

(def (eval-pred cache pred ctx)
  ;; ctx: alist (text path start block-end len captures)
  (let ((text (dget ctx 'text)) (start (dget ctx 'start)) (bend (dget ctx 'block-end))
        (len (dget ctx 'len)) (caps (dget ctx 'captures '())))
    (def (search-in (re :- :string) (s :- :fixnum) (e :- :fixnum))
      (rx-search? cache (substitute-captures re caps #t)
                  (substring text (max 0 s) (min len (max (max 0 s) e)))))
    (if (not (pair? pred))
      #f
      (let ((op (car pred)) (args (cdr pred)))
        (cond
         ((equal? op "true") #t)
         ((equal? op "all") (let loop ((ps args)) (or (null? ps) (and (eval-pred cache (car ps) ctx) (loop (cdr ps))))))
         ((equal? op "any") (let loop ((ps args)) (and (pair? ps) (or (eval-pred cache (car ps) ctx) (loop (cdr ps))))))
         ((equal? op "not") (not (eval-pred cache (car args) ctx)))
         ((equal? op "block") (search-in (car args) start bend))
         ((equal? op "head") (search-in (cadr args) start (min bend (+ start (car args)))))
         ((equal? op "window") (search-in (caddr args) (- start (car args)) (+ bend (cadr args))))
         ((equal? op "around") (search-in (caddr args) (- start (car args)) (+ start (cadr args))))
         ((equal? op "file") (rx-search? cache (substitute-captures (car args) caps #t) text))
         ((equal? op "path-suffix") (string-suffix? (car args) (dget ctx 'path "")))
         (else #f))))))

;;; ── detector kinds ─────────────────────────────────────────────────────────

(def (mk-finding rule-spec det (path :- :string) (line :- :fixnum) (snippet :- :string) (detail :- :string) (in-focus? :- :boolean))
  (let ((sev (let ((s (dget det 'severity #f))) (if (non-empty-str? s) s (.ref rule-spec 'severity))))
        (excerpt (take-chars (string-trim snippet) 120))
        (det-id (dget det 'id "")))
    (.o (kind := 'deterministic-engineering.adp-hotspot.v1)
        (path := path)
        (line := line)
        (language := "scheme")
        (rule-id := (.ref rule-spec 'rule-id))
        (pathology := (.ref rule-spec 'pathology))
        (severity := sev)
        (de-module := (.ref rule-spec 'de-module))
        (subdomain := (.ref rule-spec 'subdomain))
        (profile := (.ref rule-spec 'profile))
        (detector-id := det-id)
        (detail := detail)
        (excerpt := excerpt)
        (in-focus? := in-focus?))))

(def (run-anchor-block cache det rule-spec (path :- :string) (text :- :string) nl (in-focus? :- :boolean))
  (let ((gate (dget det 'fileGate #f))
        (len (string-length text)))
    (if (and gate (not (eval-pred cache gate (list (cons 'text text) (cons 'path path) (cons 'start 0)
                                                  (cons 'block-end len) (cons 'len len)))))
      '()
      (let ((re (rx cache (dget det 'anchor ""))) (when-p (dget det 'when '("true"))))
        (let loop ((pos 0) (acc '()))
          (let ((m (and (< pos len) (pregexp-match-positions re text pos))))
            (if (not m)
              (reverse acc)
              (let* ((s (caar m)) (e (cdar m))
                     (caps (map (lambda (p) (and p (substring text (car p) (cdr p)))) (cdr m)))
                     (bend (balanced-end text s))
                     (ctx (list (cons 'text text) (cons 'path path) (cons 'start s) (cons 'block-end bend)
                                (cons 'len len) (cons 'captures caps)))
                     (next (if (> e s) e (+ s 1))))
                (if (eval-pred cache when-p ctx)
                  (let* ((mode (dget det 'snippet "block"))
                         (snip (cond
                                ((equal? mode "match") (collapse-ws (substring text s e)))
                                ((equal? mode "lead") (collapse-ws (substring text s (min len (+ s 120)))))
                                (else (collapse-ws (substring text s bend)))))
                         (detail (substitute-captures (dget det 'detail "") caps #f)))
                    (loop next (cons (mk-finding rule-spec det path (line-at nl s) snip detail in-focus?) acc)))
                  (loop next acc))))))))))

(def (split-tokens (s :- :string)) => :list
  (filter non-empty-str?
          (let loop ((i 0) (start 0) (acc '()))
            (cond
             ((>= i (string-length s)) (reverse (cons (substring s start i) acc)))
             ((char-whitespace? (string-ref s i)) (loop (+ i 1) (+ i 1) (cons (substring s start i) acc)))
             (else (loop (+ i 1) start acc))))))

(def (run-pass-sequence-dag cache det rule-spec (path :- :string) (text :- :string) nl (in-focus? :- :boolean))
  (let ((seq-re (rx cache (dget det 'sequenceAnchor "")))
        (hdr-re (rx cache (dget det 'passHeader "")))
        (len (string-length text)))
    (let collect ((pos 0) (passes '()))
      (let ((m (and (< pos len) (pregexp-match-positions seq-re text pos))))
        (if m
          (let* ((s (caar m)) (bend (balanced-end text s)) (body (substring text s bend)))
            (let hdr ((hp 0) (ps passes))
              (let ((hm (and (< hp (string-length body)) (pregexp-match-positions hdr-re body hp))))
                (if hm
                  (let ((g (lambda (k) (let ((p (list-ref hm k))) (substring body (car p) (cdr p))))))
                    (hdr (max (+ (caar hm) 1) (cdar hm))
                         (cons (list (g 1) (line-at nl (+ s (caar hm)))
                                     (split-tokens (g 2)) (split-tokens (g 3)) (split-tokens (g 4)))
                               ps)))
                  (collect (max (+ s 1) (cdar m)) ps)))))
          ;; adjudicate the file's pass DAG in declaration order
          (let ((available (make-hash-table)) (invalidated (make-hash-table)) (out '()))
            (for-each
             (lambda (p)
               (let ((name (car p)) (line (cadr p)))
                 (for-each
                  (lambda (req)
                    (unless (hash-get available req)
                      (let ((stale? (hash-get invalidated req)))
                        (set! out
                              (cons (mk-finding rule-spec det path line
                                                (string-append "pass=" name (if stale? " stale-requires=" " missing-requires=") req)
                                                (replace-all (replace-all (dget det (if stale? 'detailStale 'detailDangling) "")
                                                                          "{pass}" name)
                                                             "{token}" req)
                                                in-focus?)
                                    out)))))
                  (caddr p))
                 (for-each (lambda (inv) (hash-remove! available inv) (hash-put! invalidated inv #t)) (list-ref p 4))
                 (for-each (lambda (prod) (hash-put! available prod #t) (hash-remove! invalidated prod)) (cadddr p))))
             (reverse passes))
            (reverse out)))))))

;;; Cross-file: compare two declarative catalog encodings of the same entity.
(def (run-catalog-coherence cache det rule-spec files)
  (let ((legacy-re (rx cache (dget det 'legacyEntry "")))
        (block-re (rx cache (dget det 'typedBlockAnchor "")))
        (typed-re (rx cache (dget det 'typedEntry "")))
        (legacy (make-hash-table)) (typed (make-hash-table)) (order '()))
    (def (groups m s) (map (lambda (p) (substring s (car p) (cdr p))) (cdr m)))
    (for-each
     (lambda (f)
       (let ((path (car f)) (text (cadr f)) (nl (caddr f)))
         (let loop ((pos 0))
           (let ((m (and (< pos (string-length text)) (pregexp-match-positions legacy-re text pos))))
             (when m
               (let ((g (groups m text)))
                 (unless (hash-get legacy (car g)) (set! order (cons (car g) order)))
                 (hash-put! legacy (car g) (list path (line-at nl (caar m)) (cadr g) (caddr g))))
               (loop (max (+ (caar m) 1) (cdar m))))))
         (let loop ((pos 0))
           (let ((m (and (< pos (string-length text)) (pregexp-match-positions block-re text pos))))
             (when m
               (let* ((s (caar m)) (bend (balanced-end text s)) (body (substring text s bend)))
                 (let tl ((tp 0))
                   (let ((tm (and (< tp (string-length body)) (pregexp-match-positions typed-re body tp))))
                     (when tm
                       (let ((g (groups tm body)))
                         (hash-put! typed (car g) (list path (line-at nl (+ s (caar tm))) (cadr g) (caddr g))))
                       (tl (max (+ (caar tm) 1) (cdar tm)))))))
               (loop (max (+ (caar m) 1) (cdar m))))))))
     files)
    (filter-map
     (lambda (id)
       (let ((l (hash-get legacy id)) (t (hash-get typed id)))
         (and t (equal? (caddr l) (caddr t)) (not (equal? (cadddr l) (cadddr t)))
              (mk-finding rule-spec det (car l) (cadr l)
                          (string-append id " (" (caddr l) "): legacy=" (cadddr l) " vs catalog=" (cadddr t))
                          (let* ((d (dget det 'detail ""))
                                 (d (replace-all d "{id}" id))
                                 (d (replace-all d "{legacy}" (cadddr l)))
                                 (d (replace-all d "{typed}" (cadddr t)))
                                 (d (replace-all d "{typedFile}" (car t))))
                            (replace-all d "{typedLine}" (number->string (cadr t))))
                          #f))))
     (reverse order))))

(def (run-line-lens cache lens (path :- :string) (text :- :string))
  (let ((re (rx cache (dget lens 'pattern ""))) (name (dget lens 'lens "")))
    (let loop ((start 0) (line 1) (acc '()))
      (if (> start (string-length text))
        (reverse acc)
        (let* ((nl-pos (or (char-index-from text #\newline start) (string-length text)))
               (ln (substring text start nl-pos))
               (acc (if (and (non-empty-str? (string-trim ln)) (pregexp-match-positions re ln))
                      (let ((excerpt (take-chars (string-trim ln) 120)))
                        (cons (.o (kind := 'deterministic-engineering.asp-lens-hit.v1)
                                  (path := path) (line := line) (lens := name)
                                  (excerpt := excerpt))
                              acc))
                      acc)))
          (loop (+ nl-pos 1) (+ line 1) acc))))))

(def (char-index-from (s :- :string) (ch :- :char) (start :- :fixnum))
  (let loop ((i start))
    (cond ((>= i (string-length s)) #f)
          ((char=? (string-ref s i) ch) i)
          (else (loop (+ i 1))))))

;;; ── public runner ──────────────────────────────────────────────────────────

(def (lang-admitted? det (lang :- :string)) => :boolean
  (let ((langs (dget det 'languages '())))
    (if (or (null? langs) (member lang langs)) #t #f)))

;;; samples: `(list (cons path text) ...)`; returns
;;; `(values findings lens-hits evaluated-detector-ids rejections)`.
(def (run-static-detectors samples rule-contract (enabled-subdomains : :list) (focus-paths : :list))
  (let* ((dets (opt-slot rule-contract 'static-detectors '()))
         (lenses (opt-slot rule-contract 'static-lenses '()))
         (tbl (opt-slot rule-contract 'rules-table #f))
         (cache (make-regex-cache))
         (rejections '())
         (active
          (filter-map
           (lambda (d)
             (let ((spec (and (hash-table? tbl) (hash-get tbl (dget d 'ruleId "")))))
               (cond
                ((not spec)
                 (set! rejections (cons (string-append "STATIC_DETECTOR_UNREGISTERED_RULE: " (dget d 'ruleId "")) rejections))
                 #f)
                ((member (.ref spec 'subdomain) enabled-subdomains) (cons d spec))
                (else #f))))
           dets))
         (active-lenses (filter (lambda (l) (member (dget l 'subdomain "") enabled-subdomains)) lenses))
         (files
          (filter-map
           (lambda (s)
             (and (pair? s) (non-empty-str? (car s)) (string? (cdr s))
                  (let ((lang (detect-lang (car s))))
                    (and lang
                         (let ((stripped (if (equal? lang "scheme") (strip-scheme-comments-and-strings (cdr s)) (cdr s))))
                           (list (car s) stripped (newline-index stripped) lang))))))
           (if (list? samples) samples '())))
         (findings '())
         (lens-hits '()))
    (when (or (pair? active) (pair? active-lenses))
      (for-each
       (lambda (f)
         (let ((path (car f)) (text (cadr f)) (nl (caddr f)) (lang (cadddr f))
               (in-f? (and (member (car f) focus-paths) #t)))
           (for-each
            (lambda (ds)
              (let ((d (car ds)) (spec (cdr ds)))
                (when (lang-admitted? d lang)
                  (let ((kind (dget d 'kind "")))
                    (set! findings
                          (append findings
                                  (cond
                                   ((equal? kind "anchor-block") (run-anchor-block cache d spec path text nl in-f?))
                                   ((equal? kind "pass-sequence-dag") (run-pass-sequence-dag cache d spec path text nl in-f?))
                                   (else '()))))))))
            active)
           (for-each
            (lambda (l)
              (when (lang-admitted? l lang)
                (set! lens-hits (append lens-hits (run-line-lens cache l path text)))))
            active-lenses)))
       files)
      (for-each
       (lambda (ds)
         (when (equal? (dget (car ds) 'kind "") "catalog-coherence")
           (set! findings
                 (append findings
                         (run-catalog-coherence cache (car ds) (cdr ds)
                                                (filter (lambda (f) (lang-admitted? (car ds) (cadddr f))) files))))))
       active))
    (values findings lens-hits (map (lambda (ds) (dget (car ds) 'id "")) active) (reverse rejections))))
