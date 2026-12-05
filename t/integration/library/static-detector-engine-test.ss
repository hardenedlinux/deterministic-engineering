;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Parity suite for the declarative `de.static-detector.v1` catalog: the same
;;; fixtures (and expected counts) as the TypeScript CLI suite
;;; `packages/agent-defense-audit/test/gerbil-compiler-soundness-audit.test.ts`,
;;; evaluated here by the Scheme engine consumed by lambda-aitia. Both runtimes
;;; read ONE catalog (`catalog/rule-id-contract.org`); drift fails here.
(import :std/test
        :clan/poo/object
        (only-in :std/list/list delete-duplicates/hash filter)
        (only-in :std/source this-source-file)
        (only-in :deterministic-engineering/library/org-contracts/contract-validator
                 parse-de-rule-id-contract)
        (only-in :deterministic-engineering/library/org-contracts/static-detector-engine
                 run-static-detectors)
        (only-in :deterministic-engineering/library/org-contracts/adp-metrics
                 scan-repo-sources-adp-metrics))
(export static-detector-engine-test)

(def +contract+
  (parse-de-rule-id-contract
   (call-with-input-file
       (path-expand "../../../catalog/rule-id-contract.org" (path-directory (this-source-file)))
     (lambda (p) (read-line p #f)))))

(def +subs+ '("compiler-soundness" "api-contracts"))

(def (findings samples (subs +subs+))
  (let-values (((fs lens ev rej) (run-static-detectors samples +contract+ subs '())))
    fs))

(def (lens-hits samples)
  (let-values (((fs lens ev rej) (run-static-detectors samples +contract+ +subs+ '())))
    lens))

(def (by-rule fs rid) (filter (lambda (h) (equal? (.ref h 'rule-id) rid)) fs))
(def (rules-of fs) (map (lambda (h) (.ref h 'rule-id)) fs))

(def static-detector-engine-test
  (test-suite "DE declarative static-detector engine (catalog SSOT parity)"
    (test-case "catalog admits every detector with zero rejections"
      (check-equal? (.ref +contract+ 'static-detector-rejections) '())
      (check-equal? (>= (length (.ref +contract+ 'static-detectors)) 22) #t)
      (check-equal? (length (.ref +contract+ 'static-lenses)) 6))

    (test-case "zero unsolicited alarms when the subdomain is not enabled"
      (check-equal?
       (findings [(cons "src/gerbil/compiler/x.ss" "(def (f t) (with-catch (lambda (e) #f) t))")] '("adp-core"))
       '()))

    (test-case "6 ASP lenses ignore comments and strings"
      (def src (string-append
                ";; comment with ##unchecked-structure-ref and @unsafe\n"
                "#| nested #| block with with-debug and call/cc |# comment |#\n"
                "(def msg \"string with (declare (not safe)) and ir-load-ssxi!\")\n"
                "(def (emit-bad obj)\n"
                "  (##unchecked-structure-ref obj 1 #f #f))\n"
                "(def (check-init x) (ir-lazy-bind! x))\n"
                "(def (capture-k f) (call/cc f))\n"
                "(def (load-meta s c) (ir-load-ssxi! s c))\n"
                "(def (ann-tag) '@unsafe)\n"
                "(def (dbg) (with-debug (assert! ok #t)))"))
      (def hits (lens-hits [(cons "src/gerbil/compiler/sample.ss" src)]))
      (check-equal? (list-sort string<? (delete-duplicates/hash (map (lambda (h) (.ref h 'lens)) hits)))
                    '("compiler-self-cert-annotation" "continuation-reentry-boundary" "cross-module-ssxi-trust"
                      "debug-only-admission-guard" "init-escape-boundary" "unchecked-lowering-escape"))
      (check-equal? (andmap (lambda (h) (>= (.ref h 'line) 4)) hits) #t))

    (test-case "pass DAG, with-debug admission mask, silent with-catch"
      (def fs (findings
               [(cons "src/gerbil/compiler/ir-optimize.ss"
                      "(ir-pass-sequence ()\n ((admission requires: () produces: (admitted) invalidates: ()) (ok))\n ((lowering requires: (admitted missing-proof) produces: (ready) invalidates: ()) (bad)))")
                (cons "src/gerbil/compiler/ir-verify.ss"
                      "(def (bad-check node)\n (with-debug\n  (when (not valid?)\n   (raise-compile-error \"invalid user source\" node))))\n(def (bad-swallow thunk)\n (with-catch (lambda (e) #f) thunk))")]))
      (check-equal? (and (member "COMP-P2-GERBIL-SSXI-EPOCH-DRIFT" (rules-of fs)) #t) #t)
      (check-equal? (and (member "COMP-P1-DEBUG-ONLY-ADMISSION-MASK" (rules-of fs)) #t) #t)
      (check-equal? (and (member "COMP-P4-COMPILER-ESCAPE-HATCH" (rules-of fs)) #t) #t))

    (test-case "intrinsic identity, reflective slot bypass x3, make-object bound; fixed variant is clean"
      (def buggy (findings
                  [(cons "src/gerbil/compiler/sample-intrinsic.ss"
                         "(def (ir-runtime-ref? node state name)\n (and (IRRef? node)\n  (eq? (ir-state-runtime-name state node.binding) name)))")
                   (cons "src/gerbil/runtime/sample-mop.ss"
                         (string-append
                          "(def ((make-struct-subclass-slot-accessor klass slot field) obj)\n (if (class-instance? klass obj)\n  (unchecked-slot-ref obj field)\n  (not-an-instance obj klass slot)))\n"
                          "(def (class-slot-ref klass obj slot)\n (if (class-instance? klass obj)\n  (let (off (class-slot-offset (##structure-type obj) slot))\n   (##unchecked-structure-ref obj off klass slot))\n  (not-an-instance obj klass)))\n"
                          "(def (make-object klass k)\n (let (obj (##make-structure klass k))\n  (__object-fill! obj #f)))\n"
                          "(def (slot-set! obj slot val)\n (__slot-e obj slot (lambda (off) (unchecked-field-set! obj off val)) __slot-error))"))]))
      (check-equal? (and (member "COMP-P2-GERBIL-INTRINSIC-IDENTITY-CONFUSION" (rules-of buggy)) #t) #t)
      (check-equal? (and (member "COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS" (rules-of buggy)) #t) #t)
      (check-equal? (length (by-rule buggy "COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS")) 3)
      (def fixed (findings
                  [(cons "src/gerbil/compiler/sample-intrinsic-fixed.ss"
                         "(def (ir-runtime-ref? node state name)\n (and (IRRef? node)\n  (let (b node.binding)\n   (and (eq? (ir-state-runtime-name state b) name)\n    (or (IRRuntimeBinding? b) (extern-binding? b))))))")
                   (cons "src/gerbil/runtime/sample-mop-fixed.ss"
                         (string-append
                          "(def ((make-struct-subclass-slot-accessor klass slot field) obj)\n (if (class-instance? klass obj)\n  (unchecked-field-ref obj field)\n  (not-an-instance obj klass slot)))\n"
                          "(def (class-slot-ref klass obj slot)\n (if (class-instance? klass obj)\n  (let (off (class-slot-offset (##structure-type obj) slot))\n   (if off\n    (##unchecked-structure-ref obj off klass slot)\n    (abort! (error \"unknown slot\" slot))))\n  (not-an-instance obj klass)))\n"
                          "(def (make-object klass k)\n (let (min-size (##vector-length (&class-type-slot-vector klass)))\n  (when (##fx< k min-size)\n   (abort! (error \"too small\" k)))\n  (let (obj (##make-structure klass k))\n   (__object-fill! obj #f))))"))]))
      (check-equal? fixed '()))

    (test-case "ctor @type escape x2, specializer slot-set lowering, unsafe resize + fixnum casts x3"
      (def buggy (findings
                  [(cons "src/gerbil/core/sample-contract.ss"
                         "(def (expand-dotted type part expr)\n (if (!class-slot-nullable? type part)\n  (list '@type (list ':? 'T) expr)\n  (list '@type 'T expr)))")
                   (cons "src/gerbil/runtime/sample-mop-rebind.ss"
                         "(def (bind-class-initializer! klass declaration original)\n (when (and (car declaration) (car original))\n  (verify-identity declaration original)))")
                   (cons "src/gerbil/compiler/sample-ir-spec.ss"
                         "(def (ir-object-operation name)\n (memq name '(call-method slot-ref unchecked-slot-ref slot-set! unchecked-slot-set!)))\n(def (emit-write) '%#struct-unchecked-set!)")
                   (cons "src/std/struct/sample-pqueue.ss"
                         (string-append
                          "(declare (not safe))\n"
                          "(def (heap-size (e : :vector)) => :fixnum (:- (vector-ref e 0) :fixnum))\n"
                          "(def (heap-top (e : :vector)) => :fixnum (:- (cdr (vector-ref e 1)) :fixnum))\n"
                          "(def (heap-prio (e : :vector) (i : :fixnum)) => :fixnum (:- (car (vector-ref e i)) :fixnum))\n"
                          "(def (heap-resize! (e : :vector) (sz+1 : :fixnum))\n (let (len (vector-length e))\n  (let (new (make-vector (fxquotient (fx* 3 len) 2))) new)))"))]))
      (check-equal? (length (by-rule buggy "COMP-P2-GERBIL-INIT-ESCAPE")) 2)
      (check-equal? (length (by-rule buggy "COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS")) 1)
      (check-equal? (length (by-rule buggy "COMP-P2-GERBIL-UNCHECKED-LOWERING")) 3))

    (test-case "negative prototype cache void sentinel; fixed variant is clean"
      (def buggy (findings
                  [(cons "src/gerbil/runtime/sample-interface.ss"
                         "(def (do-create-prototype tab descriptor fail! method-spec)\n (__prototype-table-set! tab descriptor #!void)\n (fail! method-spec))\n(def (cast-lookup tab descriptor klass obj-klass obj do-prototype do-instance)\n (cond\n  ((__prototype-table-get tab descriptor)\n   => (lambda (prototype)\n    (if (void? prototype)\n     (do-instance descriptor #f obj)\n     (do-instance descriptor prototype obj))))))")]))
      (check-equal? (length (by-rule buggy "API-P1-NEGATIVE-CACHE-DIAGNOSTIC-LOSS")) 1))

    (test-case "SSXI sentinel returns x6 + top-level-only method collection; fixed is clean"
      (def buggy (findings
                  [(cons "src/gerbil/builtin.ssxi.ss"
                         (string-append
                          "(string->number [((string::t) number::t effect: (pure) unchecked:)\n ((string::t fixnum::t) number::t effect: (pure) unchecked:)])\n"
                          "(digit-value (char::t) fixnum::t unchecked:)\n"
                          "(get-environment-variable (string::t) string::t)\n"
                          "(read-bytevector [((fixnum::t) u8vector::t effect: (io))])\n"
                          "(read-bytevector! [((u8vector::t) fixnum::t effect: (io mut))])\n"
                          "(read-string [((fixnum::t) string::t effect: (io))])"))
                   (cons "src/gerbil/compiler/sample-ir-top.ss"
                         "(defir-visitor (ir-collect-module-methods node unit view (state : IRState))\n default: ignore\n ((IRBegin n) (descend n))\n ((IRCall n)\n  (when (ir-runtime-ref? n.operator state 'bind-method!)\n   (ir-env-declare-method! state.session.env 'C ':init! 'impl #f))))")]))
      (check-equal? (length (by-rule buggy "COMP-P2-GERBIL-UNCHECKED-LOWERING")) 7)
      (def fixed (findings
                  [(cons "src/gerbil/builtin.ssxi.ss"
                         (string-append
                          "(string->number [((string::t) (nullable number::t) effect: (pure) unchecked:)\n ((string::t fixnum::t) (nullable number::t) effect: (pure) unchecked:)])\n"
                          "(digit-value (char::t) (nullable fixnum::t) unchecked:)\n"
                          "(get-environment-variable (string::t) (nullable string::t))\n"
                          "(read-bytevector [((fixnum::t) t::t effect: (io))])\n"
                          "(read-bytevector! [((u8vector::t) t::t effect: (io mut))])\n"
                          "(read-string [((fixnum::t) t::t effect: (io))])"))]))
      (check-equal? fixed '()))

    (test-case "split-brain system class catalog x2 (cross-file)"
      (def buggy (findings
                  [(cons "src/gerbil/core/mop.ss"
                         "(defsystem-class-info :sequence sequence::t (:subtyped) sequence?)\n(defsystem-class-info :dssl-token dssl-token::t (:atom) dssl-token?)\n(defsystem-class-info :fixnum fixnum::t (:integer :immediate) fixnum?)")
                   (cons "src/gerbil/core/system.ss"
                         "(defsystem-types system-class-catalog\n (:sequence sequence::t sequence-instance? (:subtyped))\n (:dssl-token dssl-token::t dssl-object? (:atom))\n (:fixnum fixnum::t fixnum? (:integer :immediate)))")]))
      (check-equal? (length (by-rule buggy "COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS")) 2))

    (test-case "adp-metrics surfaces contract detectors + lens hits when compiler-soundness is enabled"
      (def m (scan-repo-sources-adp-metrics
              [(cons "src/gerbil/compiler/x.ss" "(def (f t) (with-catch (lambda (e) #f) t))\n(def (g o) (##unchecked-structure-ref o 1 #f #f))")]
              '() "rev" "digest" 35 1 0 0 0 #f "compiler-soundness" '("compiler-soundness") '() #f +contract+ #f))
      (check-equal? (.ref m 'static-detector-findings-total) 1)
      (check-equal? (.ref m 'adp-findings-total) 1)
      (check-equal? (.ref m 'asp-lens-hits-total) 1)
      (check-equal? (.ref m 'rule-contract-violations) '()))))
