;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;;; -*- Gerbil -*-
(import
  :std/test
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
  (only-in :clan/poo/object .o .cc .get)
  (only-in :clan/poo/type validate TypeError?)
  :deterministic-engineering/init

  (only-in :gerbil-ascent/program/session
           gerbil-ascent-open-session gerbil-ascent-session-run gerbil-ascent-session-replace-sources!)
  (only-in :gerbil-ascent/rules/declaration ascent-rule-module rule-module? rule-module-program)
  (only-in "../../../../library/evidence/types.ss"
           ResourceEvidenceScopeContract ResourceSourcesSignature ResourceMakeEvidenceSignature)
  (only-in "../../../../library/rust-resources/interface.ss" RustResources))

(def LocalProfile (.get deterministic-engineering.init.exports Library gateway-profiles profiles LocalProfile))
(def RustEntry (.get RustResources core exports entry))
(export
  resource-evidence-contract-test)

(def (open-evidence-session scope entry profile usage snapshot scopes)
  (def session (gerbil-ascent-open-session (rule-module-program ((.get scope make-evidence)))))
  (gerbil-ascent-session-replace-sources!
   session
   ((.get scope sources) entry profile usage snapshot scopes))
  session)

(def expected-methods
  '((BP-O01 review) (BP-O02 quint) (BP-O03 lean) (BP-O04 review)
    (BP-O07 native) (TR-O01 native) (TR-O02 review) (TR-O03 quint)))

(def (expected-obligations usage)
  (map (lambda (row) (cons usage row)) expected-methods))

(def (same-rows? actual expected)
  (and (= (length actual) (length expected))
       (andmap (lambda (row) (and (member row expected) #t)) actual)))

(def resource-evidence-contract-test
  (test-suite "Native Evidence Module method boundaries"
    (yuanxu-test-case "actual publication constructs a checked Program and runs native inference"
      (def scope (.get deterministic-engineering.init.exports Library evidence))
      (def entry RustEntry)
      ;; Exercise the published boundary too, rather than only a test-local wrapper.
      (check-exception
       ((.get scope sources) entry LocalProfile "invalid-usage" "source/A" '())
       TypeError?)
      (def checked (validate ResourceEvidenceScopeContract scope))
      (check-equal? (rule-module? ((.get checked make-evidence))) #t)
      (def session (open-evidence-session checked entry LocalProfile 'typed-current "source/A" '()))
      (def result (gerbil-ascent-session-run session))
      (check-equal?
       (same-rows? ((.get result rows-of) 'obligation) (expected-obligations 'typed-current))
       #t)
      (check-equal?
       (same-rows? ((.get result rows-of) 'pending) (expected-obligations 'typed-current))
       #t)
      (check-equal? ((.get result rows-of) 'support) '())
      (check-equal? (.get checked policy result-kind) 'recorded-only)
      (check-equal?
       (eq? scope (.get deterministic-engineering.init.exports Library evidence))
       #t))

    (yuanxu-test-case "invalid arguments and arity are rejected before the real operation runs"
      (def scope (.get deterministic-engineering.init.exports Library evidence))
      (def entry RustEntry)
      (def calls 0)
      (def operation
        (validate ResourceSourcesSignature
                  (lambda args
                    (set! calls (1+ calls))
                    (apply (.get scope sources) args))))
      (for-each
       (lambda (arguments)
         (check-exception (apply operation arguments) TypeError?))
       (list
        (list (.cc entry 'rules '((bad-row))) LocalProfile 'u "source/A" '())
        (list entry (.cc LocalProfile 'factors '(tokio "rayon")) 'u "source/A" '())
        (list entry LocalProfile "u" "source/A" '())
        (list entry LocalProfile 'u "" '())
        (list entry LocalProfile 'u "source/A" '((u source)))
        (list entry LocalProfile 'u "source/A" '((u source "digest" extra)))
        (list entry LocalProfile 'u "source/A" '((u source 7)))
        (list entry LocalProfile 'u "source/A" '() 'extra)))
      (check-equal? calls 0)
      (def src-rows (operation entry LocalProfile 'typed-effect "source/A" '()))
      (check-equal? calls 1)
      (def session (gerbil-ascent-open-session (rule-module-program ((.get scope make-evidence)))))
      (gerbil-ascent-session-replace-sources! session src-rows)
      (check-equal?
       (same-rows? ((.get (gerbil-ascent-session-run session) rows-of) 'obligation)
                   (expected-obligations 'typed-effect))
       #t))

    (yuanxu-test-case "a callable with the wrong result cannot satisfy a method signature"
      (def make-invalid (validate ResourceMakeEvidenceSignature (lambda () (ascent-rule-module (.o)))))
      (check-exception (make-invalid) TypeError?)
      (def scope (.get deterministic-engineering.init.exports Library evidence))
      (def entry RustEntry)
      (def sources-invalid (validate ResourceSourcesSignature (lambda args 'not-a-list)))
      (check-exception (sources-invalid entry LocalProfile 'u "source/A" '()) TypeError?))

    (yuanxu-test-case "policy changes and undeclared permission fields cannot grant authority"
      (def scope (.get deterministic-engineering.init.exports Library evidence))
      (check-exception
       (validate ResourceEvidenceScopeContract
                 (.cc scope 'policy (.cc (.get scope policy) 'result-kind 'authorized)))
       TypeError?)
      (check-exception
       (validate ResourceEvidenceScopeContract (.cc scope 'authorization #t))
       TypeError?)
      (check-exception
       (validate ResourceEvidenceScopeContract
                 (.cc scope 'policy (.cc (.get scope policy) 'outcomes '(pass))))
       TypeError?))

    (yuanxu-test-case "typed normalization preserves immutable old results across a real source update"
      (def scope (.get deterministic-engineering.init.exports Library evidence))
      (def entry RustEntry)
      (def session (open-evidence-session scope entry LocalProfile 'typed-before "source/A" '()))
      (def before (gerbil-ascent-session-run session))
      (gerbil-ascent-session-replace-sources!
       session
       (list
        (cons 'application (list (list 'typed-after "source/B" (.get entry identity))))
        (cons 'factor (map (lambda (factor) (list 'typed-after factor)) (.get LocalProfile factors)))))
      (def after (gerbil-ascent-session-run session))
      (check-equal?
       (same-rows? ((.get before rows-of) 'obligation) (expected-obligations 'typed-before)) #t)
      (check-equal?
       (same-rows? ((.get after rows-of) 'obligation) (expected-obligations 'typed-after)) #t)
      (check-equal? ((.get before rows-of) 'support) '())
      (check-equal? ((.get after rows-of) 'support) '()))

    (yuanxu-test-case "Red-Team hardening: non-'pass applicable checked witness ('error/'inconclusive) counters and blocks unopposed_support"
      (def scope (.get deterministic-engineering.init.exports Library evidence))
      (def entry RustEntry)
      (def session (open-evidence-session scope entry LocalProfile 'rt-u "source/A" '()))
      (gerbil-ascent-session-replace-sources!
       session
       (list
        (cons 'scope '((rt-u BP-O02 "d1")))
        (cons 'catalog_dependency (list (list (.get entry identity) 'BP-O02 'BP-O02)))
        (cons 'witness '((w-pass BP-O02 quint "v1" pass)
                         (w-err BP-O02 quint "v2" error)))
        (cons 'witness_input '((w-pass BP-O02 "d1")
                               (w-err BP-O02 "d1")))
        (cons 'checked '((w-pass "v1" "rev-1")
                         (w-err "v2" "rev-2")))))
      (def res (gerbil-ascent-session-run session))
      (check-equal? (pair? ((.get res rows-of) 'support)) #t)
      (check-equal? (pair? ((.get res rows-of) 'counter)) #t)
      (check-equal? (and (member '(rt-u BP-O02) ((.get res rows-of) 'unopposed_support)) #t) #f))))
