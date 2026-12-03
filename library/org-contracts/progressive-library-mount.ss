;;; -*- Gerbil -*-
;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Scheme Progressive Org Formal-Library Mount Projector.
;;;
;;; Architectural Contract:
;;;   - NEVER dumps a static Skill or whole formal catalog upfront.
;;;   - On Turn 1 (zero AI-activated DE modules), or once all active formal
;;;     obligations (Quint / Lean) are already discharged, returns `disclosed?: #f`
;;;     with empty `mount-org` (0 token overhead).
;;;   - On Stage 2 (after AI explicitly activates DE subdomains/modules via
;;;     `deConfigOrg`/`deConfigSexp`/`deConfig`), parses ONLY the real `.qnt`
;;;     and `.lean` headers of the activated modules (supplied as read-only
;;;     `(key . text)` excerpts by the thin host frame) and renders a compact,
;;;     progressive Org-mode mounting guide showing exact `import` statements,
;;;     real exported `type`/`var`/`val`/`action` and `namespace`/`structure`/
;;;     `def`/`theorem` signatures, and natural-language composition rules
;;;     (how to extend the DE base while mutating target-repo overlay vars so
;;;     `shadowImportOnlyCounterexample` stays false).
;;;   - Zero disk I/O, zero `eval`, strictly typed (zero `Any`).

(import (only-in :clan/poo/object .def .o .ref .slot? object?)
        (only-in :gerbil/core string-contains string-join string-suffix?)
        (only-in :std/list/list delete-duplicates/hash filter filter-map)
        (only-in :std/string/misc string-trim string-prefix?))

(export DeProgressiveLibraryMount.
        extract-quint-mount-signature
        extract-lean-mount-signature
        project-progressive-library-mount-org)

(def +max-mount-modules+ 3)
(def +max-mount-org-bytes+ 5120)

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (nullable-string? v) => :boolean
  (if (or (not v) (string? v)) #t #f))

(def (opt-slot obj (key :- :symbol) default)
  (if (and (object? obj) (.slot? obj key))
    (.ref obj key)
    default))

(def (split-lines text) => :list
  (if (not (string? text))
    '()
    (using (text :- :string)
      (let* ((len (string-length text))
             (res
              (let loop ((i 0) (start 0) (acc '()))
                (cond
                 ((>= i len)
                  (reverse (cons (substring text start len) acc)))
                 ((char=? (string-ref text i) #\newline)
                  (let ((end (if (and (> i start) (char=? (string-ref text (- i 1)) #\return))
                               (- i 1) i)))
                    (loop (+ i 1) (+ i 1) (cons (substring text start end) acc))))
                 (else (loop (+ i 1) start acc))))))
        (using (res :- :list) res)))))

(def (take-at-most (lst :- :list) (n :- :fixnum)) => :list
  (let ((res
         (let loop ((xs lst) (k n) (acc '()))
           (if (or (null? xs) (<= k 0))
             (reverse acc)
             (loop (cdr xs) (- k 1) (cons (car xs) acc))))))
    (using (res :- :list) res)))

(def (string-index-of (hay :- :string) (needle :- :string))
  (let ((hlen (string-length hay))
        (nlen (string-length needle)))
    (cond
     ((= nlen 0) 0)
     ((> nlen hlen) #f)
     (else
      (let loop ((i 0))
        (cond
         ((> (+ i nlen) hlen) #f)
         ((let match ((j 0))
            (cond
             ((>= j nlen) #t)
             ((char=? (string-ref hay (+ i j)) (string-ref needle j)) (match (+ j 1)))
             (else #f)))
          i)
         (else (loop (+ i 1)))))))))

(def (strip-line-comment (line :- :string) (marker :- :string)) => :string
  (let ((pos (string-index-of line marker)))
    (if pos (substring line 0 (using (pos :- :fixnum) pos)) line)))

(def (first-ident-after (line :- :string) (prefix :- :string))
  (if (string-prefix? prefix line)
    (let* ((rest (string-trim (substring line (string-length prefix) (string-length line))))
           (len (string-length rest)))
      (let loop ((i 0))
        (if (or (>= i len)
                (let ((c (string-ref rest i)))
                  (not (or (char-alphabetic? c)
                           (char-numeric? c)
                           (char=? c #\_)
                           (char=? c #\.)
                           (char=? c #\')))))
          (if (> i 0) (substring rest 0 i) #f)
          (loop (+ i 1)))))
    #f))

(def (truncate-str (s :- :string) (max-len :- :fixnum)) => :string
  (if (<= (string-length s) max-len)
    s
    (string-append (substring s 0 (max 0 (- max-len 3))) "...")))

;; ── Pure Scheme Quint & Lean Signature Extractors ────────────────────────

(def (extract-quint-mount-signature (source :~ nullable-string?))
  (if (not (non-empty-str? source))
    (.o bind-these: #f
        module-name: ""
        quint-model-id: ""
        types: '()
        vars: '()
        vals: '()
        actions: '()
        runs: '()
        countermodels: '())
    (let ((mod-name "")
          (model-id "")
          (types '())
          (vars '())
          (vals '())
          (actions '())
          (runs '())
          (cms '()))
      (for-each
       (lambda (raw-line)
         (let* ((trimmed (string-trim (using (raw-line :- :string) raw-line)))
                (code (string-trim (strip-line-comment (using (trimmed :- :string) trimmed) "//"))))
           (using ((trimmed :- :string) (code :- :string))
             (when (string-prefix? "// @quint-model " trimmed)
               (let ((id (string-trim (substring trimmed 16 (string-length trimmed)))))
                 (when (non-empty-str? id) (set! model-id id))))
             (when (string-prefix? "// @countermodel " trimmed)
               (let ((cm (string-trim (substring trimmed 17 (string-length trimmed)))))
                 (set! cms (cons (truncate-str (using (cm :- :string) cm) 110) cms))))
             (cond
              ((first-ident-after code "module ")
               => (lambda (m) (when (not (non-empty-str? mod-name)) (set! mod-name m))))
              ((string-prefix? "type " code)
               (set! types (cons (truncate-str code 110) types)))
              ((string-prefix? "var " code)
               (set! vars (cons (truncate-str code 90) vars)))
              ((string-prefix? "val " code)
               (let ((nm (first-ident-after code "val ")))
                 (when nm (set! vals (cons nm vals)))))
              ((string-prefix? "pure val " code)
               (let ((nm (first-ident-after code "pure val ")))
                 (when nm (set! vals (cons nm vals)))))
              ((string-prefix? "pure def " code)
               (let ((nm (first-ident-after code "pure def ")))
                 (when nm (set! vals (cons nm vals)))))
              ((string-prefix? "action " code)
               (let ((nm (first-ident-after code "action ")))
                 (when nm (set! actions (cons nm actions)))))
              ((string-prefix? "run " code)
               (let ((nm (first-ident-after code "run ")))
                 (when nm (set! runs (cons nm runs)))))))))
       (split-lines source))
      (.o bind-these: #f
          module-name: mod-name
          quint-model-id: model-id
          types: (take-at-most (reverse types) 3)
          vars: (take-at-most (reverse vars) 6)
          vals: (take-at-most (delete-duplicates/hash (reverse vals)) 6)
          actions: (take-at-most (delete-duplicates/hash (reverse actions)) 8)
          runs: (take-at-most (delete-duplicates/hash (reverse runs)) 4)
          countermodels: (take-at-most (reverse cms) 3)))))

(def (strip-lean-modifiers (line :- :string)) => :string
  (let ((res
         (let loop ((s (string-trim line)))
           (using (s :- :string)
             (cond
              ((string-prefix? "private " s) (loop (string-trim (substring s 8 (string-length s)))))
              ((string-prefix? "protected " s) (loop (string-trim (substring s 10 (string-length s)))))
              ((string-prefix? "noncomputable " s) (loop (string-trim (substring s 14 (string-length s)))))
              (else s))))))
    (using (res :- :string) res)))

(def (extract-lean-mount-signature (source :~ nullable-string?))
  (if (not (non-empty-str? source))
    (.o bind-these: #f
        namespace: ""
        structures: '()
        defs: '()
        theorems: '())
    (let ((ns "")
          (structs '())
          (defs '())
          (thms '()))
      (for-each
       (lambda (raw-line)
         (let ((code (strip-lean-modifiers
                      (strip-line-comment (using (raw-line :- :string) raw-line) "--"))))
           (cond
            ((first-ident-after code "namespace ")
             => (lambda (n) (when (not (non-empty-str? ns)) (set! ns n))))
            ((or (string-prefix? "structure " code) (string-prefix? "inductive " code))
             (let ((nm (or (first-ident-after code "structure ")
                           (first-ident-after code "inductive "))))
               (when nm (set! structs (cons nm structs)))))
            ((or (string-prefix? "def " code) (string-prefix? "abbrev " code))
             (let ((nm (or (first-ident-after code "def ")
                           (first-ident-after code "abbrev "))))
               (when nm (set! defs (cons nm defs)))))
            ((or (string-prefix? "theorem " code) (string-prefix? "lemma " code))
             (let ((nm (or (first-ident-after code "theorem ")
                           (first-ident-after code "lemma "))))
               (when nm (set! thms (cons nm thms))))))))
       (split-lines source))
      (.o bind-these: #f
          namespace: ns
          structures: (take-at-most (delete-duplicates/hash (reverse structs)) 4)
          defs: (take-at-most (delete-duplicates/hash (reverse defs)) 6)
          theorems: (take-at-most (delete-duplicates/hash (reverse thms)) 6)))))

;; ── Lookup Helpers ───────────────────────────────────────────────────────

(def (lookup-source-excerpt (sources :- :list) (key :~ nullable-string?))
  (if (or (not (non-empty-str? key)) (not (list? sources)))
    #f
    (let loop ((xs sources))
      (if (null? xs)
        #f
        (let ((pair (car xs)))
          (if (and (pair? pair)
                   (string? (car pair))
                   (string? (cdr pair))
                   (equal? (car pair) key))
            (cdr pair)
            (loop (cdr xs))))))))

;; ── Progressive Org Mount Renderer ───────────────────────────────────────

(.def DeProgressiveLibraryMount.
  kind: 'deterministic-engineering.progressive-library-mount.v1
  disclosed?: #f
  mounted-quint-count: 0
  mounted-lean-count: 0
  mounted-modules: '()
  mount-org: ""
  mount-pointer-org: "")

(def (render-module-org-section (entry :~ object?) (sources :- :list) (quint-enabled? :- :boolean) (lean-enabled? :- :boolean))
  (let* ((mod-id (opt-slot entry 'module-id ""))
         (sub (opt-slot entry 'subdomain "adp-core"))
         (q-imp (opt-slot entry 'quint-import-path ""))
         (q-mod-hint (opt-slot entry 'quint-module ""))
         (l-mod (opt-slot entry 'lean-module ""))
         (l-bases (opt-slot entry 'lean-core-bases '()))
         (invs (opt-slot entry 'invariants '()))
         (guidance (opt-slot entry 'guidance ""))
         (q-src (and quint-enabled? (non-empty-str? q-imp) (lookup-source-excerpt sources q-imp)))
         (l-src-primary (and lean-enabled? (non-empty-str? l-mod) (lookup-source-excerpt sources l-mod)))
         (l-resolved
          (cond
           (l-src-primary (cons l-mod l-src-primary))
           ((and lean-enabled? (pair? l-bases))
            (let loop ((bs l-bases))
              (if (null? bs)
                #f
                (let ((hit (lookup-source-excerpt sources (car bs))))
                  (if hit (cons (car bs) hit) (loop (cdr bs)))))))
           (else #f)))
         (q-sig (and q-src (extract-quint-mount-signature q-src)))
         (l-sig (and l-resolved (extract-lean-mount-signature (cdr l-resolved))))
         (lines '()))
    (if (and (not q-sig) (not l-sig))
      (values #f #f #f)
      (begin
        (set! lines
          (append lines
                  (list (string-append "** " mod-id " (" sub ")")
                        ":PROPERTIES:"
                        (string-append ":DE_MODULE: " mod-id)
                        (string-append ":SUBDOMAIN: " sub)
                        (if (non-empty-str? q-imp) (string-append ":QUINT_IMPORT_PATH: " q-imp) ":QUINT_IMPORT_PATH: none")
                        (if l-resolved (string-append ":LEAN_MODULE: " (car l-resolved)) ":LEAN_MODULE: none")
                        ":END:")))
        (when (non-empty-str? guidance)
          (set! lines (append lines (list (truncate-str (using (guidance :- :string) guidance) 240)))))
        (when (pair? invs)
          (set! lines (append lines (list (string-append "- Invariants: " (string-join (take-at-most (using (invs :- :list) invs) 4) ", "))))))
        (when q-sig
          (let* ((qmod (if (non-empty-str? (.ref q-sig 'module-name))
                         (.ref q-sig 'module-name)
                         q-mod-hint))
                 (vars (.ref q-sig 'vars))
                 (vals (.ref q-sig 'vals))
                 (acts (.ref q-sig 'actions))
                 (cms (.ref q-sig 'countermodels)))
            (set! lines
              (append lines
                      (list "*** Quint Base Import & Exported Symbols"
                            (string-append "- Mount line (qualified alias avoids `init`/`step`/`safety` collisions): `import " qmod " as Base from \"" q-imp "\"`")
                            (if (pair? vars) (string-append "- Base vars (prefix with `Base::`): `" (string-join vars "`; `") "`") "- Base vars: (none)")
                            (if (pair? vals) (string-append "- Exported vals/invariants (prefix with `Base::`): `" (string-join vals "`, `") "`") "- Exported vals: (none)")
                            (if (pair? acts) (string-append "- Exported actions (prefix with `Base::`): `" (string-join acts "`, `") "`") "- Exported actions: (none)"))))
            (when (pair? cms)
              (set! lines (append lines (list (string-append "- Base @countermodel examples: " (string-join cms " | "))))))))
        (when l-sig
          (let* ((lmod-name (car l-resolved))
                 (ns (.ref l-sig 'namespace))
                 (structs (.ref l-sig 'structures))
                 (defs (.ref l-sig 'defs))
                 (thms (.ref l-sig 'theorems)))
            (set! lines
              (append lines
                      (list "*** Lean 4 Base Import & Exported Symbols"
                            (string-append "- Mount line: `import " lmod-name "`"
                                           (if (non-empty-str? ns) (string-append " (namespace `" ns "`)") ""))
                            (if (pair? structs) (string-append "- Structures/Inductives: `" (string-join structs "`, `") "`") "- Structures: (none)")
                            (if (pair? defs) (string-append "- Exported defs: `" (string-join defs "`, `") "`") "- Exported defs: (none)")
                            (if (pair? thms) (string-append "- Exported theorems: `" (string-join thms "`, `") "`") "- Exported theorems: (none)"))))))
        (values (string-join lines "\n")
                (if q-sig #t #f)
                (if l-sig #t #f))))))

(def (project-progressive-library-mount-org
      (activated-entries : :list)
      (library-sources : :list)
      quint-enabled?: (quint-enabled? : :boolean := #f)
      lean-enabled?: (lean-enabled? : :boolean := #f)
      quint-discharged?: (quint-discharged? : :boolean := #f)
      lean-discharged?: (lean-discharged? : :boolean := #f)
      force-disclose?: (force-disclose? : :boolean := #f))
  (let* ((need-quint? (if (and quint-enabled? (or force-disclose? (not quint-discharged?))) #t #f))
         (need-lean? (if (and lean-enabled? (or force-disclose? (not lean-discharged?))) #t #f)))
    (if (or (null? activated-entries)
            (null? library-sources)
            (and (not need-quint?) (not need-lean?)))
      DeProgressiveLibraryMount.
      (let ((sections '())
            (mounted-mods '())
            (q-count 0)
            (l-count 0))
        (for-each
         (lambda (entry)
           (when (and (object? entry) (< (length mounted-mods) +max-mount-modules+))
             (let-values (((sec has-q? has-l?)
                           (render-module-org-section entry library-sources need-quint? need-lean?)))
               (when sec
                 (set! sections (cons sec sections))
                 (set! mounted-mods (cons (opt-slot entry 'module-id "") mounted-mods))
                 (when has-q? (set! q-count (+ q-count 1)))
                 (when has-l? (set! l-count (+ l-count 1)))))))
         activated-entries)
        (if (null? sections)
          DeProgressiveLibraryMount.
          (let* ((mods-rev (reverse mounted-mods))
                 (header
                  (string-join
                   (list "* Progressive DE Formal Library Mount Guide"
                         ":PROPERTIES:"
                         ":MOUNT_SCOPE: stage-2-active-modules-only"
                         (string-append ":MOUNTED_QUINT_COUNT: " (number->string q-count))
                         (string-append ":MOUNTED_LEAN_COUNT: " (number->string l-count))
                         (string-append ":MOUNTED_MODULES: " (string-join mods-rev ","))
                         ":END:"
                         "These formal library definitions are progressively disclosed ONLY for the DE modules you just activated (and fold away automatically once Stage 2 discharges). Compose your overlay by importing the matching base instead of rewriting from scratch:"
                         "- Quint (ALWAYS use qualified alias `as Base`, NEVER `.*`, to prevent `init`/`step`/`safety` name collisions): `import <BaseModule> as Base from \"./de-library/...\"`, compose `action init = all { Base::init, <myVar>' = ... }`, `action stepBuggy = all { Base::step, <myVar>' = ... }`, `val overlaySafety = Base::safety and (...)`. CRITICAL Quint 0.33 rule: NEVER write bare `.then(assert(...))` (causes QNT000 update-set mismatch with `Base::h`); wrap every assert in a stuttering action `action assertViolated = all { assert(not(overlaySafety)), Base::h' = Base::h, <myVar>' = <myVar> }` and run `init.then(stepBuggy).then(assertViolated)` so BOTH `Base::h` and overlay vars evolve together (`shadowImportOnlyCounterexample` stays false)."
                         "- Lean 4: add `import DeterministicEngineering.<Module>` at the top, open/reference its exported `def`/`theorem` (or `LeanPoo`), and prove a non-reflexive target-domain invariant + `*Countermodel*` theorem over your target `structure`/`def` (zero `sorry`/`axiom`, zero `a = a` tautologies).")
                   "\n"))
                 (full-org (string-join (cons header (reverse sections)) "\n\n"))
                 (bounded-org (truncate-str (using (full-org :- :string) full-org) +max-mount-org-bytes+))
                 (pointer-org
                  (string-join
                   (list "* Progressive DE Formal Library Mount Active (Stage 2)"
                         (string-append "Activated modules mounted in `progressiveLibraryMount.mountOrg` (Quint="
                                        (number->string q-count) ", Lean=" (number->string l-count) "): "
                                        (string-join mods-rev ", ") ".")
                         "Compose your Quint using qualified alias `import <Mod> as Base from \"./de-library/...\"` (avoiding `.*` collisions; wrap asserts in stuttering actions `action assertViolated = all { assert(not(overlaySafety)), Base::h' = Base::h, <myVar>' = <myVar> }`) and Lean 4 (`import DeterministicEngineering.<Mod>` + concrete target `def`/`structure`).")
                   "\n")))
            (.o bind-these: #f
                kind: 'deterministic-engineering.progressive-library-mount.v1
                disclosed?: #t
                mounted-quint-count: q-count
                mounted-lean-count: l-count
                mounted-modules: mods-rev
                mount-org: bounded-org
                mount-pointer-org: pointer-org)))))))
