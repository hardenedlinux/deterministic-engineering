;;; -*- Gerbil -*-
;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Scheme Formal Overlay Semantic & Anti-Junk Gate (Lean 4 & Quint).
;;;
;;; Architectural Contract:
;;;   - ALL dynamic semantic adjudication of AI-authored Quint and Lean 4
;;;     overlays lives here in pure Scheme (NOT duplicated in Rust!).
;;;   - Rust (`quint_overlay.rs`, `lean_overlay.rs`) remains strictly a thin
;;;     isolated-vault I/O & kernel/simulator subprocess runner.
;;;   - Enforces:
;;;     1. Forbidden Lean proof-bypass tokens (`sorry`, `admit`, `sorryAx`,
;;;        `axiom`, `unsafe`, `native_decide`, `implemented_by`).
;;;     2. Multi-line Lean `theorem`/`lemma` parsing + generalized syntactic
;;;        reflexive identity rejection (`lhs == rhs`, e.g. `0 = 0`, `2 = 2`,
;;;        `x = x`, `(a + b) = (a + b)`), plus `True` / `False ->` rejection.
;;;     3. Domainless Lean overlay rejection (zero `def`/`structure`/
;;;        `inductive`/`abbrev`/`class`/`opaque` AND zero DE library imports
;;;        while proving only trivial ground tactics).
;;;     4. Quint vacuous invariant (`val ... = true`) & missing-countermodel
;;;        checks.
;;;     5. Explicit DE formal-library import & reuse telemetry + actionable
;;;        Org self-healing guidance.
;;;   - Zero disk I/O, zero `eval`, strictly typed (zero `Any`).

(import (only-in :clan/poo/object .def .o .ref)
        (only-in :gerbil/core string-contains string-join)
        (only-in :std/list/list delete-duplicates/hash)
        (only-in :std/string/misc string-trim string-prefix?))

(export DeFormalOverlayGateResult.
        evaluate-lean-overlay-semantics
        evaluate-quint-overlay-semantics)

(def +forbidden-lean-tokens+
  '("sorry" "admit" "sorryAx" "axiom" "unsafe" "native_decide" "implemented_by"))

(def +trivial-lean-bodies+
  '("rfl" "by rfl" "trivial" "by trivial" "True.intro" "by decide" "decide" "by simp" "by omega"))

(def (non-empty-str? v)
  (and (string? v) (> (string-length v) 0)))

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

(def (string-index-of hay needle)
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

(def (strip-line-comment line marker)
  (let ((pos (string-index-of line marker)))
    (if pos (substring line 0 pos) line)))

(def (collapse-whitespace s)
  (let ((len (string-length s)))
    (let loop ((i 0) (in-ws? #t) (acc '()))
      (if (>= i len)
        (let ((res (list->string (reverse acc))))
          (string-trim res))
        (let ((c (string-ref s i)))
          (if (char-whitespace? c)
            (loop (+ i 1) #t (if in-ws? acc (cons #\space acc)))
            (loop (+ i 1) #f (cons c acc))))))))

(def (ident-char? c)
  (or (char-alphabetic? c) (char-numeric? c) (char=? c #\_)))

(def (tokenize-idents line)
  (let ((len (string-length line)))
    (let loop ((i 0) (start #f) (acc '()))
      (cond
       ((>= i len)
        (reverse (if start (cons (substring line start len) acc) acc)))
       ((ident-char? (string-ref line i))
        (loop (+ i 1) (or start i) acc))
       (else
        (loop (+ i 1) #f (if start (cons (substring line start i) acc) acc)))))))

(def (strip-lean-modifiers line)
  (let loop ((s (string-trim line)))
    (cond
     ((string-prefix? "private " s) (loop (string-trim (substring s 8 (string-length s)))))
     ((string-prefix? "protected " s) (loop (string-trim (substring s 10 (string-length s)))))
     ((string-prefix? "noncomputable " s) (loop (string-trim (substring s 14 (string-length s)))))
     (else s))))

(def (lean-decl-boundary? line)
  (let ((u (strip-lean-modifiers line)))
    (or (string-prefix? "theorem " u)
        (string-prefix? "lemma " u)
        (string-prefix? "def " u)
        (string-prefix? "structure " u)
        (string-prefix? "inductive " u)
        (string-prefix? "abbrev " u)
        (string-prefix? "class " u)
        (string-prefix? "opaque " u)
        (string-prefix? "end " u)
        (string-prefix? "namespace " u))))

(def (has-lean-domain-definition? lines)
  (let loop ((xs lines))
    (if (null? xs)
      #f
      (let ((u (strip-lean-modifiers (strip-line-comment (car xs) "--"))))
        (if (or (string-prefix? "def " u)
                (string-prefix? "structure " u)
                (string-prefix? "inductive " u)
                (string-prefix? "abbrev " u)
                (string-prefix? "class " u)
                (string-prefix? "opaque " u))
          #t
          (loop (cdr xs)))))))

(def (extract-lean-de-imports lines)
  (let loop ((xs lines) (acc '()))
    (if (null? xs)
      (delete-duplicates/hash (reverse acc))
      (let ((code (string-trim (strip-line-comment (car xs) "--"))))
        (if (string-prefix? "import " code)
          (let* ((rest (string-trim (substring code 7 (string-length code))))
                 (sp (let sl ((i 0))
                       (if (or (>= i (string-length rest))
                               (char-whitespace? (string-ref rest i)))
                         i
                         (sl (+ i 1)))))
                 (mod (substring rest 0 sp)))
            (if (or (string-prefix? "DeterministicEngineering" mod)
                    (string-prefix? "LeanPoo" mod))
              (loop (cdr xs) (cons mod acc))
              (loop (cdr xs) acc)))
          (loop (cdr xs) acc))))))

(def (extract-lean-theorem-blocks lines)
  (let ((vec (list->vector lines))
        (n (length lines)))
    (let loop ((i 0) (acc '()))
      (if (>= i n)
        (reverse acc)
        (let ((u (strip-lean-modifiers (strip-line-comment (vector-ref vec i) "--"))))
          (if (or (string-prefix? "theorem " u) (string-prefix? "lemma " u))
            (let gather ((j (+ i 1)) (parts (list u)))
              (if (or (>= j n)
                      (lean-decl-boundary? (strip-line-comment (vector-ref vec j) "--")))
                (let* ((joined (string-join (reverse parts) " "))
                       (assign-pos (string-index-of joined ":="))
                       (sig (string-trim (if assign-pos (substring joined 0 assign-pos) joined)))
                       (body (string-trim (if assign-pos (substring joined (+ assign-pos 2) (string-length joined)) ""))))
                  (loop j (cons (list (+ i 1) sig body) acc)))
                (let ((next-code (string-trim (strip-line-comment (vector-ref vec j) "--"))))
                  (gather (+ j 1) (if (non-empty-str? next-code) (cons next-code parts) parts)))))
            (loop (+ i 1) acc)))))))

(def (extract-theorem-return-prop sig)
  (let ((len (string-length sig)))
    (let loop ((i 0) (depth 0))
      (if (>= i len)
        ""
        (let ((c (string-ref sig i)))
          (cond
           ((or (char=? c #\() (char=? c #\{) (char=? c #\[))
            (loop (+ i 1) (+ depth 1)))
           ((or (char=? c #\)) (char=? c #\}) (char=? c #\]))
            (loop (+ i 1) (max 0 (- depth 1))))
           ((and (char=? c #\:) (= depth 0))
            (if (and (< (+ i 1) len) (char=? (string-ref sig (+ i 1)) #\=))
              (loop (+ i 2) depth)
              (string-trim (substring sig (+ i 1) len))))
           (else (loop (+ i 1) depth))))))))

(def (strip-balanced-outer-parens s)
  (let loop ((t (string-trim s)))
    (let ((len (string-length t)))
      (if (and (>= len 2)
               (char=? (string-ref t 0) #\()
               (char=? (string-ref t (- len 1)) #\)))
        (let ((inner (substring t 1 (- len 1))))
          (let check ((i 0) (d 0))
            (cond
             ((>= i (string-length inner))
              (if (= d 0) (loop (string-trim inner)) t))
             ((char=? (string-ref inner i) #\()
              (check (+ i 1) (+ d 1)))
             ((char=? (string-ref inner i) #\))
              (if (<= d 0) t (check (+ i 1) (- d 1))))
             (else (check (+ i 1) d)))))
        t))))

(def (is-syntactic-reflexive-identity? prop)
  (let ((len (string-length prop)))
    (let loop ((i 0) (depth 0) (eq-pos #f))
      (if (>= i len)
        (if (not eq-pos)
          #f
          (let ((lhs (collapse-whitespace (strip-balanced-outer-parens (substring prop 0 eq-pos))))
                (rhs (collapse-whitespace (strip-balanced-outer-parens (substring prop (+ eq-pos 1) len)))))
            (and (non-empty-str? lhs) (equal? lhs rhs))))
        (let ((c (string-ref prop i)))
          (cond
           ((or (char=? c #\() (char=? c #\{) (char=? c #\[))
            (loop (+ i 1) (+ depth 1) eq-pos))
           ((or (char=? c #\)) (char=? c #\}) (char=? c #\]))
            (loop (+ i 1) (max 0 (- depth 1)) eq-pos))
           ((and (char=? c #\=) (= depth 0))
            (let* ((prev (and (> i 0) (string-ref prop (- i 1))))
                   (next (and (< (+ i 1) len) (string-ref prop (+ i 1))))
                   (compound? (or (and prev (memv prev '(#\! #\< #\> #\: #\=)))
                                  (and next (memv next '(#\= #\>))))))
              (if compound?
                (loop (+ i 1) depth eq-pos)
                (if eq-pos
                  #f
                  (loop (+ i 1) depth i)))))
           (else (loop (+ i 1) depth eq-pos))))))))

(def (trivial-ground-proof-body? body)
  (let ((norm (collapse-whitespace body)))
    (or (and (member norm +trivial-lean-bodies+) #t)
        (string-prefix? "Eq.refl " norm))))

;; ── Result Prototype & Public Evaluators ─────────────────────────────────

(.def DeFormalOverlayGateResult.
  kind: 'deterministic-engineering.formal-overlay-gate-result.v1
  language: "none"
  present?: #f
  valid?: #t
  anti-junk-clean?: #t
  de-library-imported?: #f
  imported-de-modules: '()
  violations: '()
  org-self-healing-hint: ""
  action-authorized?: #f)

(def (evaluate-lean-overlay-semantics source (expected-de-modules '()))
  (if (not (non-empty-str? source))
    DeFormalOverlayGateResult.
    (let* ((lines (split-lines source))
           (imports (extract-lean-de-imports lines))
           (blocks (extract-lean-theorem-blocks lines))
           (has-dom? (has-lean-domain-definition? lines))
           (violations '())
           (all-trivial? (pair? blocks)))
      ;; 1. Forbidden proof-bypass tokens
      (let ((bad-toks '()))
        (for-each
         (lambda (ln)
           (let ((code (strip-line-comment ln "--")))
             (for-each
              (lambda (tok)
                (when (member tok +forbidden-lean-tokens+)
                  (set! bad-toks (cons tok bad-toks))))
              (tokenize-idents code))))
         lines)
        (let ((uniq-bad (delete-duplicates/hash (reverse bad-toks))))
          (when (pair? uniq-bad)
            (set! violations
              (cons (string-append "forbidden Lean proof-bypass token(s): " (string-join uniq-bad ", "))
                    violations)))))
      ;; 2. Per-theorem anti-junk checks
      (for-each
       (lambda (blk)
         (let* ((line-no (car blk))
                (sig (cadr blk))
                (body (caddr blk))
                (prop (extract-theorem-return-prop sig))
                (norm-body (collapse-whitespace body)))
           (when (or (equal? prop "True")
                     (member norm-body '("True.intro" "trivial" "by trivial")))
             (set! violations
               (cons (string-append "line " (number->string line-no) ": vacuous `True` theorem")
                     violations)))
           (when (or (string-contains prop "False ->")
                     (string-contains prop "False →"))
             (set! violations
               (cons (string-append "line " (number->string line-no) ": vacuous `False -> ...` ex-falso theorem")
                     violations)))
           (when (is-syntactic-reflexive-identity? prop)
             (set! violations
               (cons (string-append "line " (number->string line-no)
                                    ": vacuous reflexive identity theorem `" prop "` (lhs == rhs)")
                     violations)))
           (when (not (trivial-ground-proof-body? body))
             (set! all-trivial? #f))))
       blocks)
      ;; 3. Domainless tautology gate
      (when (and all-trivial? (not has-dom?) (null? imports))
        (set! violations
          (cons "domainless Lean overlay: declares zero domain definitions (def/structure/inductive/abbrev) and zero DE library imports while proving only trivial ground tactics"
                violations)))
      (let* ((v-rev (reverse violations))
             (ok? (null? v-rev))
             (imported? (pair? imports))
             (hint (cond
                    ((not ok?)
                     (string-append
                      "* Lean 4 Overlay Self-Healing\n"
                      "- Rejected by DE Scheme Formal Overlay Gate: " (string-join v-rev "; ") "\n"
                      "- Define a concrete `structure`/`def` modeling the target defect (or `import DeterministicEngineering.*`) and prove a non-reflexive invariant + `*Countermodel*` witness."))
                    ((and (not imported?) (pair? expected-de-modules))
                     (string-append
                      "Note: mounted DE Lean modules were available ("
                      (string-join expected-de-modules ", ")
                      "); consider adding `import <Module>` to build on DE's proven theorems."))
                    (else ""))))
        (.o bind-these: #f
            kind: 'deterministic-engineering.formal-overlay-gate-result.v1
            language: "lean4"
            present?: #t
            valid?: ok?
            anti-junk-clean?: ok?
            de-library-imported?: imported?
            imported-de-modules: imports
            violations: v-rev
            org-self-healing-hint: hint
            action-authorized?: #f)))))

(def (extract-quint-de-imports lines)
  (let loop ((xs lines) (acc '()))
    (if (null? xs)
      (delete-duplicates/hash (reverse acc))
      (let* ((code (string-trim (strip-line-comment (car xs) "//")))
             (pos (string-index-of code "./de-library/")))
        (if (and (string-prefix? "import " code) pos)
          (let* ((rest (substring code pos (string-length code)))
                 (end (let sl ((i 0))
                        (if (or (>= i (string-length rest))
                                (char=? (string-ref rest i) #\")
                                (char-whitespace? (string-ref rest i)))
                          i
                          (sl (+ i 1)))))
                 (path (substring rest 0 end)))
            (loop (cdr xs) (cons path acc)))
          (loop (cdr xs) acc))))))

(def (evaluate-quint-overlay-semantics source (expected-de-modules '()))
  (if (not (non-empty-str? source))
    DeFormalOverlayGateResult.
    (let* ((lines (split-lines source))
           (imports (extract-quint-de-imports lines))
           (has-cm? (if (string-contains source "@countermodel") #t #f))
           (has-var? #f)
           (has-action? #f)
           (violations '()))
      (let loop ((xs lines) (idx 1))
        (unless (null? xs)
          (let ((code (string-trim (strip-line-comment (car xs) "//"))))
            (when (string-prefix? "var " code) (set! has-var? #t))
            (when (string-prefix? "action " code) (set! has-action? #t))
            (when (and (string-prefix? "val " code)
                       (let ((norm (collapse-whitespace code)))
                         (or (string-contains norm "= true")
                             (string-contains norm "= (true)"))))
              (let ((norm (collapse-whitespace code)))
                (when (or (equal? (substring norm (max 0 (- (string-length norm) 6)) (string-length norm)) "= true")
                          (equal? (substring norm (max 0 (- (string-length norm) 8)) (string-length norm)) "= (true)"))
                  (set! violations
                    (cons (string-append "line " (number->string idx) ": vacuous Quint invariant `" code "`")
                          violations))))))
          (loop (cdr xs) (+ idx 1))))
      (when (not has-cm?)
        (set! violations
          (cons "missing `// @countermodel step=<action> invariant=<inv> max-steps=<N>` annotation"
                violations)))
      (when (and (not has-var?) (not has-action?) (null? imports))
        (set! violations
          (cons "empty Quint overlay: declares zero `var`/`action` transitions and zero `./de-library/` imports"
                violations)))
      (let* ((v-rev (reverse violations))
             (ok? (null? v-rev))
             (imported? (pair? imports))
             (hint (cond
                    ((not ok?)
                     (string-append
                      "* Quint Overlay Self-Healing\n"
                      "- Rejected by DE Scheme Formal Overlay Gate: " (string-join v-rev "; ") "\n"
                      "- Include `// @countermodel step=<buggyAction> invariant=<inv> max-steps=<N>`, real `var`/`action` transitions, and import the mounted `./de-library/...` base."))
                    ((and (not imported?) (pair? expected-de-modules))
                     (string-append
                      "Note: mounted DE Quint library modules were available ("
                      (string-join expected-de-modules ", ")
                      "); import `./de-library/...` and compose with overlay-specific vars to reuse DE invariants."))
                    (else ""))))
        (.o bind-these: #f
            kind: 'deterministic-engineering.formal-overlay-gate-result.v1
            language: "quint"
            present?: #t
            valid?: ok?
            anti-junk-clean?: ok?
            de-library-imported?: imported?
            imported-de-modules: imports
            violations: v-rev
            org-self-healing-hint: hint
            action-authorized?: #f)))))
