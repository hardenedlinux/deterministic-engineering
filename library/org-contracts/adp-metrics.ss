;;; -*- Gerbil -*-
;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Scheme Deterministic Repo-Wide AI Anti-Defensive-Programming (ADP)
;;; Scanner & Quantitative Engineering Robustness Metrics Engine.
;;;
;;; Ownership Boundary:
;;;   - Rust (`repo_source_sampler.rs`) strictly reads bounded regular non-symlink
;;;     production source files and forwards `(path . text)` pairs.
;;;   - Scheme owns 100% of lexer-backed code-only stripping, P1–P4 AI defensive
;;;     programming anti-pattern detection, hotspot ranking, and quantitative
;;;     robustness Metric aggregation (`lambda-aitia.engineering-metrics.v1`).
;;;   - Pure functional Scheme: zero I/O, zero `eval`, `action-authorized?: #f`.

(import (only-in :clan/poo/object .def .o .ref .slot? object?)
        (only-in :gerbil/core string-contains string-join string-prefix? string-suffix?)
        (only-in :std/list/list delete-duplicates/hash filter filter-map)
        (only-in :std/string/misc string-trim)
        (only-in "concurrency-scanner.ss" scan-file-concurrency-hotspots)
        (only-in "storage-scanner.ss" scan-file-storage-hotspots)
        (only-in "static-detector-engine.ss" run-static-detectors)
        (only-in "contract-validator.ss" validate-hotspots-against-rule-contract))

(def (default-strip-code-only (lang :- :string) line)
  (let ((t (string-trim (or line ""))))
    (cond
     ((and (equal? lang "python") (string-prefix? "#" t)) "")
     ((and (equal? lang "scheme") (string-prefix? ";" t)) "")
     ((string-prefix? "//" t) "")
     (else t))))

(export AdpHotspot.
        EngineeringMetrics.
        scan-repo-sources-adp-metrics)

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

(def (str-has-any? hay (needles :- :list))
  (let loop ((xs needles))
    (cond
     ((null? xs) #f)
     ((str-has? hay (car xs)) #t)
     (else (loop (cdr xs))))))

(def (take-chars (str :- :string) (n :- :fixnum)) => :string
  (if (<= (string-length str) n) str (substring str 0 n)))

(def (split-lines text)
  (if (not (string? text))
    '()
    (let ((len (string-length text)))
      (let loop ((i 0) (start 0) (acc '()))
        (cond
         ((>= i len)
          (reverse (cons (substring text start len) acc)))
         ((char=? (string-ref text i) #\newline)
          (let ((end (if (and (> i start) (char=? (string-ref text (- i 1)) #\return))
                       (- i 1) i)))
            (loop (+ i 1) (+ i 1) (cons (substring text start end) acc))))
         (else (loop (+ i 1) start acc)))))))

(def (detect-source-lang file-path)
  (let ((p (string-downcase (or file-path ""))))
    (cond
     ((string-suffix? ".rs" p) "rust")
     ((string-suffix? ".py" p) "python")
     ((string-suffix? ".go" p) "go")
     ((or (string-suffix? ".c" p) (string-suffix? ".h" p)) "c")
     ((or (string-suffix? ".cc" p) (string-suffix? ".cpp" p)
          (string-suffix? ".cxx" p) (string-suffix? ".hpp" p)) "cpp")
     ((or (string-suffix? ".ts" p) (string-suffix? ".tsx" p) (string-suffix? ".mts" p)) "typescript")
     ((or (string-suffix? ".js" p) (string-suffix? ".jsx" p) (string-suffix? ".mjs" p)) "javascript")
     ((or (string-suffix? ".ss" p) (string-suffix? ".scm" p)) "scheme")
     (else #f))))

(def (rust-option-chain? (code :- :string))
  (and (not (str-has? code ".ok()"))
       (or (str-has-any? code '(".get(" ".remove(" ".as_str()" ".as_deref()" ".strip_prefix("
                                ".strip_suffix(" ".and_then(" ".first()" ".last()"
                                ".next()" ".file_name()" ".extension()" ".parent()"
                                ".find(" ".position(" ".cloned()" ".copied()"
                                ".to_str()" ".filter(" ".map("))
           (string-prefix? ".unwrap_or_default()" code))))

(def (rust-fn-def-line? (code :- :string))
  (or (string-prefix? "fn " code)
      (string-prefix? "pub fn " code)
      (string-prefix? "pub(crate) fn " code)
      (string-prefix? "pub(super) fn " code)
      (string-prefix? "async fn " code)
      (string-prefix? "pub async fn " code)))

(def (cache-or-store-path? path)
  (let ((p (string-downcase (or path ""))))
    (str-has-any? p '("cache" "store" "registry" "index" "pool" "state" "session"))))

(.def AdpHotspot.
  kind: 'deterministic-engineering.adp-hotspot.v1
  path: ""
  line: 0
  language: ""
  rule-id: ""
  pathology: ""
  severity: "medium"
  de-module: ""
  subdomain: "adp-core"
  profile: "de/profile/adp-core"
  excerpt: ""
  in-focus?: #f)

(.def EngineeringMetrics.
  schema: "lambda-aitia.engineering-metrics.v1"
  de-library-rev: ""
  de-catalog-digest: ""
  de-catalog-total-modules: 0
  de-catalog-activated-modules: 0
  de-catalog-coverage-pct: 0
  subdomain-toggle-spec: "auto"
  enabled-subdomains: '()
  disabled-subdomains: '()
  files-scanned: 0
  total-loc-scanned: 0
  languages-detected: '()
  adp-findings-total: 0
  adp-density-per-kloc: "0.00"
  adp-by-pathology: '()
  adp-by-rule: '()
  concurrency-findings-total: 0
  concurrency-by-rule: '()
  storage-findings-total: 0
  storage-by-rule: '()
  static-detector-findings-total: 0
  static-detector-by-rule: '()
  static-detectors-evaluated: '()
  static-detector-rejections: '()
  asp-lens-hits-total: 0
  asp-lens-by-lens: '()
  asp-lens-top-hits: '()
  rule-contract-violations: '()
  adp-top-hotspots: '()
  adp-triggered-de-modules: '()
  robustness-grade: "A"
  formal-models-verified: 0
  confirmed-repro-witnesses: 0
  diff-findings-count: 0
  nine-pillar-scorecard: '()
  action-authorized?: #f)

(def (mk-hotspot (path :- :string) (line :- :fixnum) (lang :- :string) (rule-id :- :string) (pathology :- :string) (severity :- :string) (de-module :- :string) (excerpt :- :string) (in-focus? :- :boolean))
  (.o (:: @ AdpHotspot.)
      (path := path)
      (line := line)
      (language := lang)
      (rule-id := rule-id)
      (pathology := pathology)
      (severity := severity)
      (de-module := de-module)
      (excerpt := (take-chars (string-trim excerpt) 120))
      (in-focus? := in-focus?)))

(def (scan-line-rules (path :- :string) (line-num :- :fixnum) (lang :- :string) (raw-line :- :string) (code :- :string) (prev-window :- :string) (next-code :- :string) (in-focus? :- :boolean))
  (let ((hits '()))
    (def (emit! (rid :- :string) (pathol :- :string) (sev :- :string) (mod :- :string))
      (set! hits (cons (mk-hotspot path line-num lang rid pathol sev mod raw-line in-focus?) hits)))
    (cond
     ;; ── Python AI Defensive Programming Rules ──
     ((equal? lang "python")
      (when (or (str-has-any? code '("except: pass" "except Exception: pass"
                                     "except BaseException: pass"))
                (string-prefix? "except:" code)
                (and (string-prefix? "except " code)
                     (str-has-any? code '("return None" "return {}" "return []" "return True" "return False")))
                (and (or (string-prefix? "except " code) (equal? code "except:"))
                     (non-empty-str? next-code)
                     (or (equal? next-code "pass")
                         (equal? next-code "continue")
                         (equal? next-code "return None")
                         (equal? next-code "return {}")
                         (equal? next-code "return []"))))
        (emit! "ADP-P1-PY-SILENT-EXCEPT" "P1-masking" "high" "adp-p1-silent-fallback-on-defect"))
      (when (and (cache-or-store-path? path) (str-has? code ".clear()"))
        (emit! "ADP-P3-GLOBAL-CACHE-PURGE" "P3-over-blocking" "medium" "adp-p3-global-purge-and-overblocking"))
      (when (or (str-has-any? raw-line '("pytest.mark.skip" "unittest.skip"))
                (and (str-has? raw-line "# noqa") (not (str-has? raw-line "# noqa:")))
                (and (str-has? raw-line "# type: ignore") (not (str-has? raw-line "# type: ignore["))))
        (emit! "ADP-P4-FLOOR-SUPPRESSION" "P4-bloat" "medium" "adp-p4-floor-weakening-and-test-suppression")))

     ;; ── Rust AI Defensive Programming Rules ──
     ((equal? lang "rust")
      (when (or (and (str-has? code ".unwrap_or_default()")
                     (not (rust-option-chain? code)))
                (str-has-any? code '(".ok().unwrap_or(" "Err(_) => Ok(())"
                                     "Err(_) => return Ok(())" "Err(_) => {}")))
        (emit! "ADP-P1-RUST-SILENT-FALLBACK" "P1-masking" "high" "adp-p1-silent-fallback-on-defect"))
      (when (and (not (rust-fn-def-line? code))
                 (str-has-any? code '("unbounded_channel(" "thread::sleep(")))
        (emit! "CONC-P2-UNBOUNDED-CONCURRENCY" "P2-misplaced" "high" "async-cancellation-and-backpressure"))
      (when (and (not (rust-fn-def-line? code))
                 (str-has? code "read_to_end(")
                 (not (str-has? code ".take("))
                 (not (str-has? prev-window ".take(")))
        (emit! "CONC-P2-UNBOUNDED-READ" "P2-misplaced" "high" "adp-p2-premature-permit-release"))
      (when (and (cache-or-store-path? path) (str-has? code ".clear()"))
        (emit! "ADP-P3-GLOBAL-CACHE-PURGE" "P3-over-blocking" "medium" "adp-p3-global-purge-and-overblocking"))
      (when (str-has-any? code '("#[allow(warnings)]" "#[allow(clippy::all)]" "#[ignore]"))
        (emit! "ADP-P4-FLOOR-SUPPRESSION" "P4-bloat" "medium" "adp-p4-floor-weakening-and-test-suppression")))

     ;; ── Go AI Defensive Programming Rules ──
     ((equal? lang "go")
      (when (or (str-has? code "recover()")
                (str-has? code "_ = err")
                (and (str-has? code "err != nil") (str-has? code "return nil")))
        (emit! "ADP-P1-GO-SILENT-ERROR" "P1-masking" "high" "adp-p1-silent-fallback-on-defect"))
      (when (and (cache-or-store-path? path) (str-has? code "clear("))
        (emit! "ADP-P3-GLOBAL-CACHE-PURGE" "P3-over-blocking" "medium" "adp-p3-global-purge-and-overblocking")))

     ;; ── TypeScript / JavaScript AI Defensive Programming Rules ──
     ((or (equal? lang "typescript") (equal? lang "javascript"))
      (when (or (str-has-any? code '("catch {}" "catch () {}" "catch (e) {}"
                                     "catch (err) {}" "catch (_) {}"))
                (and (str-has? code "catch")
                     (str-has-any? code '("return true" "return {}" "return []" "return null"))))
        (emit! "ADP-P1-TS-SILENT-CATCH" "P1-masking" "high" "adp-p1-silent-fallback-on-defect"))
      (when (str-has-any? raw-line '("@ts-ignore" "@ts-nocheck" "eslint-disable" "test.skip(" "it.skip("))
        (emit! "ADP-P4-FLOOR-SUPPRESSION" "P4-bloat" "medium" "adp-p4-floor-weakening-and-test-suppression")))

     ;; ── C / C++ Memory & Fallback Rules ──
     ((or (equal? lang "c") (equal? lang "cpp"))
      (when (or (str-has-any? code '("catch (...) {}" "catch(...) {}"))
                (and (str-has? code "catch (...)") (str-has? code "return 0")))
        (emit! "ADP-P1-CPP-SILENT-CATCH" "P1-masking" "high" "adp-p1-silent-fallback-on-defect"))
      (when (str-has-any? code '("strcpy(" "strcat(" "sprintf(" "gets("))
        (set! hits
              (cons (mk-hotspot path line-num lang "MEM-P2-C-UNBOUNDED-COPY"
                                "P2-misplaced" "critical" "c-memory-lifecycle"
                                "unbounded C string API call (recommend bounded memcpy/snprintf with explicit capacity check)"
                                in-focus?)
                    hits)))
      (when (str-has? code "#define NDEBUG")
        (emit! "ADP-P4-FLOOR-SUPPRESSION" "P4-bloat" "high" "adp-p4-floor-weakening-and-test-suppression")))

     ;; ── Scheme Rules ──
     ((equal? lang "scheme")
      (when (or (str-has? code "(ignore-errors")
                (and (str-has? code "(with-catch")
                     (str-has-any? code '("(lambda (_) #f)" "(lambda (_) '())" "(lambda (_) (void))"))))
        (emit! "ADP-P1-SCHEME-SILENT-CATCH" "P1-masking" "high" "adp-p1-silent-fallback-on-defect"))))
    (reverse hits)))

(def (scan-one-file (path :- :string) (text :- :string) (in-focus? :- :boolean)
                    (adp-core-enabled? #f)
                    (concurrency-enabled? #f)
                    (storage-enabled? #f)
                    (memory-enabled? #f)
                    (strip-fn default-strip-code-only))
  (let ((lang (detect-source-lang path)))
    (if (not lang)
      (values 0 #f '())
      (let* ((lines (split-lines text))
             (n (length lines)))
        (if (not (or adp-core-enabled? concurrency-enabled? storage-enabled? memory-enabled?))
          ;; ZERO unsolicited static alarms before the AI activates subdomains!
          (values n lang '())
          (let* ((stripped (list->vector (map (lambda (l) (strip-fn lang l)) lines)))
                 (raw-vec (list->vector lines))
                 (findings '()))
            (let loop ((i 0))
              (if (>= i n)
                (let ((conc-hits
                       (if concurrency-enabled?
                         (scan-file-concurrency-hotspots path lang raw-vec stripped in-focus?)
                         '()))
                      (stor-hits
                       (if storage-enabled?
                         (scan-file-storage-hotspots path lang raw-vec stripped in-focus?)
                         '())))
                  (values n lang (append (reverse findings) conc-hits stor-hits)))
                (let* ((raw (vector-ref raw-vec i))
                       (code (vector-ref stripped i))
                       (prev-window
                        (let ploop ((k (max 0 (- i 5))) (acc '()))
                          (if (>= k i)
                            (string-join (reverse acc) " ")
                            (ploop (+ k 1) (cons (vector-ref stripped k) acc)))))
                       (next-code
                        (let nloop ((j (+ i 1)))
                          (cond
                           ((or (>= j n) (> j (+ i 3))) "")
                           ((non-empty-str? (vector-ref stripped j)) (vector-ref stripped j))
                           (else (nloop (+ j 1))))))
                       (line-hits
                        (if (or adp-core-enabled? memory-enabled? concurrency-enabled?)
                          (filter
                           (lambda (h)
                             (let ((rid (.ref h 'rule-id)))
                               (cond
                                ((string-prefix? "CONC-" rid) concurrency-enabled?)
                                ((string-prefix? "MEM-" rid) memory-enabled?)
                                (else adp-core-enabled?))))
                           (scan-line-rules path (+ i 1) lang raw code prev-window next-code in-focus?))
                          '())))
                  (when (pair? line-hits)
                    (set! findings (append (reverse line-hits) findings)))
                  (loop (+ i 1)))))))))))

(def (severity-rank (sev :- :string)) => :fixnum
  (cond
   ((equal? sev "critical") 3)
   ((equal? sev "high") 2)
   (else 1)))

(def (hotspot-rank<? a b)
  (let ((fa (if (.ref a 'in-focus?) 1 0))
        (fb (if (.ref b 'in-focus?) 1 0))
        (sa (severity-rank (.ref a 'severity)))
        (sb (severity-rank (.ref b 'severity))))
    (cond
     ((not (= fa fb)) (> fa fb))
     ((not (= sa sb)) (> sa sb))
     ((not (equal? (.ref a 'path) (.ref b 'path))) (string<? (.ref a 'path) (.ref b 'path)))
     (else (< (.ref a 'line) (.ref b 'line))))))

(def (format-density-per-kloc (findings-count :- :fixnum) (total-loc :- :fixnum)) => :string
  (if (<= total-loc 0)
    "0.00"
    (let* ((scaled (quotient (* findings-count 100000) total-loc))
           (whole (quotient scaled 100))
           (frac (remainder scaled 100)))
      (string-append (number->string whole) "."
                     (if (< frac 10) "0" "")
                     (number->string frac)))))

(def (compute-robustness-grade (findings-count :- :fixnum) (total-loc :- :fixnum) (p1-count :- :fixnum) (p2-count :- :fixnum) (diff-findings :- :fixnum)) => :string
  (let ((scaled (if (<= total-loc 0) 0 (quotient (* findings-count 100000) total-loc))))
    (cond
     ((or (> diff-findings 0) (> scaled 2500)) "F")
     ((> scaled 1000) "D")
     ((or (> scaled 400) (>= (+ p1-count p2-count) 6)) "C")
     ((or (> scaled 100) (> (+ p1-count p2-count) 0)) "B")
     (else "A"))))

(def (take-at-most (xs :- :list) (n :- :fixnum))
  (let loop ((rest xs) (k n) (acc '()))
    (if (or (null? rest) (<= k 0))
      (reverse acc)
      (loop (cdr rest) (- k 1) (cons (car rest) acc)))))

;;; Scans bounded repo source samples `(list (cons path text) ...)` and produces
;;; `EngineeringMetrics.` (`lambda-aitia.engineering-metrics.v1`).
(def (scan-repo-sources-adp-metrics
      source-samples
      (focus-paths : :list)
      de-library-rev
      de-catalog-digest
      (de-catalog-total-modules : :fixnum)
      (de-catalog-activated-modules : :fixnum)
      (formal-models-verified : :fixnum)
      (confirmed-repro-witnesses : :fixnum)
      (diff-findings-count : :fixnum)
      (concurrency-enabled? #f)
      (subdomain-toggle-spec "discover")
      (enabled-subdomains '())
      (disabled-subdomains '())
      (storage-enabled? #f)
      (rule-contract #f)
      (strip-code-fn #f))
  (let ((eff-strip (or strip-code-fn default-strip-code-only))
        (adp-core-enabled? (and (member "adp-core" enabled-subdomains) #t))
        (memory-enabled? (and (member "memory-safety" enabled-subdomains) #t))
        (eff-conc? (or concurrency-enabled? (and (member "concurrency" enabled-subdomains) #t)))
        (eff-stor? (or storage-enabled? (and (member "storage-durability" enabled-subdomains) #t)))
        (total-loc 0)
        (files-scanned 0)
        (langs '())
        (raw-findings '())
        (by-pathol (make-hash-table))
        (by-rule (make-hash-table))
        (conc-by-rule (make-hash-table))
        (conc-total 0)
        (stor-by-rule (make-hash-table))
        (stor-total 0)
        (static-lens-hits '())
        (static-evaluated '())
        (static-rejections '())
        (sd-by-rule (make-hash-table))
        (sd-total 0))
    (hash-put! by-pathol "P1-masking" 0)
    (hash-put! by-pathol "P2-misplaced" 0)
    (hash-put! by-pathol "P3-over-blocking" 0)
    (hash-put! by-pathol "P4-bloat" 0)
    (for-each
     (lambda (sample)
       (when (and (pair? sample) (non-empty-str? (car sample)) (string? (cdr sample)))
         (let* ((p (car sample))
                (txt (cdr sample))
                (in-f? (and (member p focus-paths) #t)))
           (let-values (((loc lang hits)
                         (scan-one-file p txt in-f? adp-core-enabled? eff-conc? eff-stor? memory-enabled? eff-strip)))
             (when lang
               (set! files-scanned (+ files-scanned 1))
               (set! total-loc (+ total-loc loc))
               (set! langs (cons lang langs))
               (for-each (lambda (h) (set! raw-findings (cons h raw-findings))) hits))))))
     (if (list? source-samples) source-samples '()))
    ;; Contract-declared static detectors (`de.static-detector.v1`) evaluated by the
    ;; generic DE engine; gated by the AI/project-enabled subdomains only.
    (let-values (((sd-findings sd-lens-hits sd-evaluated sd-rejections)
                  (run-static-detectors (if (list? source-samples) source-samples '())
                                        rule-contract enabled-subdomains focus-paths)))
      (for-each (lambda (h) (set! raw-findings (cons h raw-findings))) sd-findings)
      (set! static-lens-hits sd-lens-hits)
      (set! static-evaluated sd-evaluated)
      (set! static-rejections sd-rejections))
    (let-values (((all-findings contract-violations)
                  (validate-hotspots-against-rule-contract (reverse raw-findings) rule-contract)))
      (for-each
       (lambda (h)
         (let ((pt (.ref h 'pathology))
               (rid (.ref h 'rule-id)))
           (hash-put! by-pathol pt (+ (or (hash-get by-pathol pt) 0) 1))
           (hash-put! by-rule rid (+ (or (hash-get by-rule rid) 0) 1))
           (when (string-prefix? "CONC-" rid)
             (set! conc-total (+ conc-total 1))
             (hash-put! conc-by-rule rid (+ (or (hash-get conc-by-rule rid) 0) 1)))
           (when (string-prefix? "STOR-" rid)
             (set! stor-total (+ stor-total 1))
             (hash-put! stor-by-rule rid (+ (or (hash-get stor-by-rule rid) 0) 1)))
           (when (and (object? h) (.slot? h 'detector-id))
             (set! sd-total (+ sd-total 1))
             (hash-put! sd-by-rule rid (+ (or (hash-get sd-by-rule rid) 0) 1)))))
       all-findings)
      (let* ((sorted-hits (list-sort hotspot-rank<? all-findings))
             (top-hotspots (take-at-most sorted-hits 32))
             (triggered-mods (delete-duplicates/hash
                              (filter non-empty-str?
                                      (map (lambda (h) (.ref h 'de-module)) top-hotspots))))
             (total-findings (length all-findings))
             (density-str (format-density-per-kloc total-findings total-loc))
             (p1-n (or (hash-get by-pathol "P1-masking") 0))
             (p2-n (or (hash-get by-pathol "P2-misplaced") 0))
             (grade (compute-robustness-grade total-findings total-loc p1-n p2-n diff-findings-count))
             (cov-pct (if (> de-catalog-total-modules 0)
                        (min 100 (quotient (* de-catalog-activated-modules 100) de-catalog-total-modules))
                        0))
             (pathol-alist
              (list (cons "P1-masking" p1-n)
                    (cons "P2-misplaced" p2-n)
                    (cons "P3-over-blocking" (or (hash-get by-pathol "P3-over-blocking") 0))
                    (cons "P4-bloat" (or (hash-get by-pathol "P4-bloat") 0))))
             (rule-alist
              (list-sort (lambda (a b) (> (cdr a) (cdr b)))
                         (hash->list by-rule)))
             (conc-rule-alist
              (list-sort (lambda (a b) (> (cdr a) (cdr b)))
                         (hash->list conc-by-rule)))
             (stor-rule-alist
              (list-sort (lambda (a b) (> (cdr a) (cdr b)))
                         (hash->list stor-by-rule)))
             (nine-pillars
              (list
               (list "PR01" "adversarial-reflection"
                     (if (> confirmed-repro-witnesses 0) "verified" "pending")
                     (string-append "confirmed_repro_witnesses=" (number->string confirmed-repro-witnesses)))
               (list "PR02" "architectural-leverage"
                     (if (> (length top-hotspots) 1) "observed" "pending")
                     (string-append "ranked_hotspots=" (number->string (length top-hotspots))
                                    " conc=" (number->string conc-total)
                                    " stor=" (number->string stor-total)))
               (list "PR03" "scientific-measurement"
                     (if (> total-loc 0) "verified" "pending")
                     (string-append "files=" (number->string files-scanned)
                                    " loc=" (number->string total-loc)
                                    " adp_per_kloc=" density-str
                                    " conc=" (number->string conc-total)
                                    " stor=" (number->string stor-total)
                                    " grade=" grade))
               (list "PR04" "zero-hardcoding"
                     (if (and (non-empty-str? de-library-rev) (null? contract-violations)) "verified" "observed")
                     (string-append "de_library_rev=" (if (non-empty-str? de-library-rev) de-library-rev "static")
                                    " subdomains=" subdomain-toggle-spec
                                    " rule_contract_violations=" (number->string (length contract-violations))))
               (list "PR05" "repo-wide-root-cause-audit"
                     (if (>= files-scanned 4) "verified" (if (> files-scanned 0) "observed" "pending"))
                     (string-append "files_swept=" (number->string files-scanned)
                                    " adp_findings=" (number->string total-findings)
                                    " conc_findings=" (number->string conc-total)
                                    " stor_findings=" (number->string stor-total)))
               (list "PR06" "native-semantics-extension"
                     (if (> confirmed-repro-witnesses 0) "verified" "pending")
                     (string-append "languages=" (string-join (list-sort string<? (delete-duplicates/hash langs)) ",")))
               (list "PR07" "formal-model-code-binding"
                     (if (> formal-models-verified 0) "verified" "pending")
                     (string-append "formal_models_verified=" (number->string formal-models-verified)))
               (list "PR08" "zero-reinvention"
                     (if (> de-catalog-activated-modules 0) "verified" "pending")
                     (string-append "de_catalog_activated=" (number->string de-catalog-activated-modules)
                                    "/" (number->string de-catalog-total-modules)
                                    " (" (number->string cov-pct) "%)"))
               (list "PR09" "anti-ai-defensive-audit"
                     (if (and (= diff-findings-count 0) (null? contract-violations)) "verified" "attention")
                     (string-append "repo_adp_total=" (number->string total-findings)
                                    " P1=" (number->string p1-n)
                                    " P2=" (number->string p2-n)
                                    " conc=" (number->string conc-total)
                                    " stor=" (number->string stor-total)
                                    " diff_g2=" (number->string diff-findings-count))))))
        (.o (:: @ EngineeringMetrics.)
            (de-library-rev := (or de-library-rev ""))
            (de-catalog-digest := (or de-catalog-digest ""))
            (de-catalog-total-modules := de-catalog-total-modules)
            (de-catalog-activated-modules := de-catalog-activated-modules)
            (de-catalog-coverage-pct := cov-pct)
            (subdomain-toggle-spec := subdomain-toggle-spec)
            (enabled-subdomains := enabled-subdomains)
            (disabled-subdomains := disabled-subdomains)
            (files-scanned := files-scanned)
            (total-loc-scanned := total-loc)
            (languages-detected := (list-sort string<? (delete-duplicates/hash langs)))
            (adp-findings-total := total-findings)
            (adp-density-per-kloc := density-str)
            (adp-by-pathology := pathol-alist)
            (adp-by-rule := rule-alist)
            (concurrency-findings-total := conc-total)
            (concurrency-by-rule := conc-rule-alist)
            (storage-findings-total := stor-total)
            (storage-by-rule := stor-rule-alist)
            (static-detector-findings-total := sd-total)
            (static-detector-by-rule := (list-sort (lambda (a b) (> (cdr a) (cdr b))) (hash->list sd-by-rule)))
            (static-detectors-evaluated := static-evaluated)
            (static-detector-rejections := static-rejections)
            (asp-lens-hits-total := (length static-lens-hits))
            (asp-lens-by-lens
             := (let ((tbl (make-hash-table)))
                  (for-each (lambda (lh) (hash-put! tbl (.ref lh 'lens) (+ 1 (or (hash-get tbl (.ref lh 'lens)) 0))))
                            static-lens-hits)
                  (list-sort (lambda (a b) (> (cdr a) (cdr b))) (hash->list tbl))))
            (asp-lens-top-hits := (take-at-most static-lens-hits 24))
            (rule-contract-violations := contract-violations)
            (adp-top-hotspots := top-hotspots)
            (adp-triggered-de-modules := triggered-mods)
            (robustness-grade := grade)
            (formal-models-verified := formal-models-verified)
            (confirmed-repro-witnesses := confirmed-repro-witnesses)
            (diff-findings-count := diff-findings-count)
            (nine-pillar-scorecard := nine-pillars)
            (action-authorized? := #f))))))
