// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

import {describe, expect, test} from 'bun:test';
import {
  auditGerbilCompilerSources,
  auditIrPassSequenceDag,
  extractGerbilCompilerAspLenses,
  partitionGerbilPrFiles,
} from '../src/gerbil-compiler-soundness-audit.ts';

describe('Gerbil Compiler Soundness, ASP Lens & Pass-DAG Static Auditor (ADR 10.225)', () => {
  test('M1 bootstrap noise filter separates generated src/bootstrap/** from semantic compiler sources', () => {
    const part = partitionGerbilPrFiles([
      'src/bootstrap/gerbil/compiler/gambit.scm',
      'src/bootstrap/gerbil/core/type.ssi',
      'src/gerbil/compiler/gambit.ss',
      'src/gerbil/compiler/ir-lazy.ss',
      'src/gerbil/core/type.ss',
      'AGENTS.md',
    ]);

    expect(part.generatedBootstrapFiles).toHaveLength(2);
    expect(part.semanticCompilerFiles).toEqual([
      'src/gerbil/compiler/gambit.ss',
      'src/gerbil/compiler/ir-lazy.ss',
      'src/gerbil/core/type.ss',
    ]);
    expect(part.otherFiles).toEqual(['AGENTS.md']);
    expect(part.bootstrapRatio).toBeCloseTo(2 / 6);
  });

  test('extracts all 6 canonical compiler ASP lenses while ignoring Scheme comments and string literals', () => {
    const source = [
      ';; comment with ##unchecked-structure-ref and @unsafe',
      '#| nested #| block with with-debug and call/cc |# comment |#',
      '(def msg "string with (declare (not safe)) and ir-load-ssxi!")',
      '(def (emit-bad obj)',
      '  (##unchecked-structure-ref obj 1 #f #f))',
      '(def (check-init x) (ir-lazy-bind! x))',
      '(def (capture-k f) (call/cc f))',
      '(def (load-meta s c) (ir-load-ssxi! s c))',
      '(def (ann-tag) \'@unsafe)',
      '(def (dbg) (with-debug (assert! ok #t)))',
    ].join('\n');

    const hits = extractGerbilCompilerAspLenses('src/gerbil/compiler/sample.ss', source);
    const lenses = Array.from(new Set(hits.map(h => h.lens))).sort();
    expect(lenses).toEqual([
      'compiler-self-cert-annotation',
      'continuation-reentry-boundary',
      'cross-module-ssxi-trust',
      'debug-only-admission-guard',
      'init-escape-boundary',
      'unchecked-lowering-escape',
    ]);
    expect(hits.every(h => h.line >= 4)).toBe(true);
  });

  test('adjudicates ir-pass-sequence DAG acyclicity, dangling requires, and post-invalidation consumption', () => {
    const validDag = `
      (ir-pass-sequence ()
        ((admission requires: () produces: (admitted) invalidates: ())
          (step-1))
        ((inference requires: (admitted) produces: (inferred) invalidates: ())
          (step-2))
        ((rewrites requires: (inferred) produces: (rewritten) invalidates: (inferred))
          (step-3))
        ((lowering requires: (admitted rewritten) produces: (ready) invalidates: ())
          (step-4)))
    `;
    const ok = auditIrPassSequenceDag(validDag);
    expect(ok.dagSound).toBe(true);
    expect(ok.passesFound).toBe(4);

    const brokenDag = `
      (ir-pass-sequence ()
        ((admission requires: () produces: (admitted) invalidates: ())
          (step-1))
        ((rewrites requires: (admitted ghost) produces: (rewritten) invalidates: (admitted))
          (step-2))
        ((lowering requires: (admitted rewritten) produces: (ready) invalidates: ())
          (step-3)))
    `;
    const bad = auditIrPassSequenceDag(brokenDag);
    expect(bad.dagSound).toBe(false);
    expect(bad.danglingRequires).toEqual([{pass: 'rewrites', token: 'ghost', line: 5}]);
    expect(bad.consumedAfterInvalidation).toEqual([{pass: 'lowering', token: 'admitted', line: 7}]);
  });

  test('detects general compiler static-gate violations (with-debug admission leak, silent with-catch, broken pass-DAG) without PR-specific hardcoding', () => {
    const report = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/compiler/ir-optimize.ss',
        source: `
          (ir-pass-sequence ()
            ((admission requires: () produces: (admitted) invalidates: ()) (ok))
            ((lowering requires: (admitted missing-proof) produces: (ready) invalidates: ()) (bad)))
        `,
      },
      {
        file: 'src/gerbil/compiler/ir-verify.ss',
        source: `
          (def (bad-check node)
            (with-debug
              (when (not valid?)
                (raise-compile-error "invalid user source" node))))
          (def (bad-swallow thunk)
            (with-catch (lambda (e) #f) thunk))
        `,
      },
    ]);

    const ruleIds = new Set(report.findings.map(f => f.ruleId));
    expect(ruleIds.has('COMP-P2-GERBIL-SSXI-EPOCH-DRIFT')).toBe(true);
    expect(ruleIds.has('COMP-P1-DEBUG-ONLY-ADMISSION-MASK')).toBe(true);
    expect(ruleIds.has('COMP-P4-COMPILER-ESCAPE-HATCH')).toBe(true);
  });

  test('detects intrinsic bare-name confusion, reflective #f-offset/field-slot mismatch, and unguarded make-object', () => {
    const buggy = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/compiler/sample-intrinsic.ss',
        source: `
          (def (ir-runtime-ref? node state name)
            (and (IRRef? node)
                 (eq? (ir-state-runtime-name state node.binding) name)))
        `,
      },
      {
        file: 'src/gerbil/runtime/sample-mop.ss',
        source: `
          (def ((make-struct-subclass-slot-accessor klass slot field) obj)
            (if (class-instance? klass obj)
              (unchecked-slot-ref obj field)
              (not-an-instance obj klass slot)))
          (def (class-slot-ref klass obj slot)
            (if (class-instance? klass obj)
              (let (off (class-slot-offset (##structure-type obj) slot))
                (##unchecked-structure-ref obj off klass slot))
              (not-an-instance obj klass)))
          (def (make-object klass k)
            (let (obj (##make-structure klass k))
              (__object-fill! obj #f)))
          (def (slot-set! obj slot val)
            (__slot-e obj slot (lambda (off) (unchecked-field-set! obj off val)) __slot-error))
        `,
      },
    ]);

    const buggyRules = new Set(buggy.findings.map(f => f.ruleId));
    expect(buggyRules.has('COMP-P2-GERBIL-INTRINSIC-IDENTITY-CONFUSION')).toBe(true);
    expect(buggyRules.has('COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS')).toBe(true);
    expect(buggyRules.has('COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS')).toBe(true);
    expect(buggy.findings.filter(f => f.ruleId === 'COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS').length).toBe(3);

    const fixed = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/compiler/sample-intrinsic-fixed.ss',
        source: `
          (def (ir-runtime-ref? node state name)
            (and (IRRef? node)
                 (let (b node.binding)
                   (and (eq? (ir-state-runtime-name state b) name)
                        (or (IRRuntimeBinding? b) (extern-binding? b))))))
        `,
      },
      {
        file: 'src/gerbil/runtime/sample-mop-fixed.ss',
        source: `
          (def ((make-struct-subclass-slot-accessor klass slot field) obj)
            (if (class-instance? klass obj)
              (unchecked-field-ref obj field)
              (not-an-instance obj klass slot)))
          (def (class-slot-ref klass obj slot)
            (if (class-instance? klass obj)
              (let (off (class-slot-offset (##structure-type obj) slot))
                (if off
                  (##unchecked-structure-ref obj off klass slot)
                  (abort! (error "unknown slot" slot))))
              (not-an-instance obj klass)))
          (def (make-object klass k)
            (let (min-size (##vector-length (&class-type-slot-vector klass)))
              (when (##fx< k min-size)
                (abort! (error "too small" k)))
              (let (obj (##make-structure klass k))
                (__object-fill! obj #f))))
        `,
      },
    ]);
    expect(fixed.findings).toHaveLength(0);
  });

  test('detects custom-ctor @type escape, protected #f rebind, pre-check ir-spec write lowering, unsafe resize stall & bogus :fixnum casts', () => {
    const buggy = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/core/sample-contract.ss',
        source: `
          (def (expand-dotted type part expr)
            (if (!class-slot-nullable? type part)
              (list '@type (list ':? 'T) expr)
              (list '@type 'T expr)))
        `,
      },
      {
        file: 'src/gerbil/runtime/sample-mop-rebind.ss',
        source: `
          (def (bind-class-initializer! klass declaration original)
            (when (and (car declaration) (car original))
              (verify-identity declaration original)))
        `,
      },
      {
        file: 'src/gerbil/compiler/sample-ir-spec.ss',
        source: `
          (def (ir-object-operation name)
            (memq name '(call-method slot-ref unchecked-slot-ref slot-set! unchecked-slot-set!)))
          (def (emit-write) '%#struct-unchecked-set!)
        `,
      },
      {
        file: 'src/std/struct/sample-pqueue.ss',
        source: `
          (declare (not safe))
          (def (heap-size (e : :vector)) => :fixnum (:- (vector-ref e 0) :fixnum))
          (def (heap-top (e : :vector)) => :fixnum (:- (cdr (vector-ref e 1)) :fixnum))
          (def (heap-prio (e : :vector) (i : :fixnum)) => :fixnum (:- (car (vector-ref e i)) :fixnum))
          (def (heap-resize! (e : :vector) (sz+1 : :fixnum))
            (let (len (vector-length e))
              (let (new (make-vector (fxquotient (fx* 3 len) 2))) new)))
        `,
      },
    ]);

    const byRule = (r: string) => buggy.findings.filter(f => f.ruleId === r);
    expect(byRule('COMP-P2-GERBIL-INIT-ESCAPE')).toHaveLength(2);
    expect(byRule('COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS')).toHaveLength(1);
    expect(byRule('COMP-P2-GERBIL-UNCHECKED-LOWERING')).toHaveLength(3);

    const fixed = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/core/sample-contract-fixed.ss',
        source: `
          (def (expand-dotted type part expr)
            (if (or (!class-slot-nullable? type part)
                    (!class-type-constructor-method type)
                    (!class-type-metaclass type))
              (list '@type (list ':? 'T) expr)
              (list '@type 'T expr)))
        `,
      },
      {
        file: 'src/gerbil/runtime/sample-mop-rebind-fixed.ss',
        source: `
          (def (bind-class-initializer! klass declaration original)
            (when (and (car original) (not (car declaration)))
              (error "protected constructor cannot be rebound with #f"))
            (when (and (car declaration) (car original))
              (verify-identity declaration original)))
        `,
      },
      {
        file: 'src/gerbil/compiler/sample-ir-spec-fixed.ss',
        source: `
          (def (ir-object-operation name)
            (memq name '(call-method slot-ref unchecked-slot-ref)))
          (def (emit-write) '%#struct-unchecked-set!)
        `,
      },
      {
        file: 'src/std/struct/sample-pqueue-fixed.ss',
        source: `
          (declare (not safe))
          (def (heap-size (e : :vector)) => :fixnum (:- (vector-ref e 0) :fixnum))
          (def (heap-top (e : :vector)) (cdr (vector-ref e 1)))
          (def (heap-prio (e : :vector) (i : :fixnum)) => :real (:- (car (vector-ref e i)) :real))
          (def (heap-resize! (e : :vector) (sz+1 : :fixnum))
            (let (len (vector-length e))
              (let (new (make-vector (fxmax (fx+ sz+1 1) (fx+ len (fxquotient len 2))))) new)))
        `,
      },
    ]);
    expect(fixed.findings).toHaveLength(0);
  });

  test('detects API-P1-NEGATIVE-CACHE-DIAGNOSTIC-LOSS on opaque #!void prototype cache hit', () => {
    const buggy = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/runtime/sample-interface.ss',
        source: `
          (def (do-create-prototype tab descriptor fail! method-spec)
            (__prototype-table-set! tab descriptor #!void)
            (fail! method-spec))
          (def (cast-lookup tab descriptor klass obj-klass obj do-prototype do-instance)
            (cond
             ((__prototype-table-get tab descriptor)
              => (lambda (prototype)
                   (if (void? prototype)
                     (do-instance descriptor #f obj)
                     (do-instance descriptor prototype obj))))))
        `,
      },
    ]);
    expect(buggy.findings.filter(f => f.ruleId === 'API-P1-NEGATIVE-CACHE-DIAGNOSTIC-LOSS')).toHaveLength(1);

    const fixed = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/runtime/sample-interface-fixed.ss',
        source: `
          (def (do-create-prototype tab descriptor fail! method-spec)
            (__prototype-table-set! tab descriptor #!void)
            (fail! method-spec))
          (def (cast-lookup tab descriptor klass obj-klass obj do-prototype do-instance)
            (cond
             ((__prototype-table-get tab descriptor)
              => (lambda (prototype)
                   (if (void? prototype)
                     (let (fresh (do-prototype descriptor klass obj-klass))
                       (do-instance descriptor fresh obj))
                     (do-instance descriptor prototype obj))))))
        `,
      },
    ]);
    expect(fixed.findings).toHaveLength(0);
  });

  test('detects non-nullable SSXI sentinel returns and top-level-only ir-collect-module-methods', () => {
    const buggy = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/builtin.ssxi.ss',
        source: `
          (string->number [((string::t) number::t effect: (pure) unchecked:)
                           ((string::t fixnum::t) number::t effect: (pure) unchecked:)])
          (digit-value (char::t) fixnum::t unchecked:)
          (get-environment-variable (string::t) string::t)
          (read-bytevector [((fixnum::t) u8vector::t effect: (io))])
          (read-bytevector! [((u8vector::t) fixnum::t effect: (io mut))])
          (read-string [((fixnum::t) string::t effect: (io))])
        `,
      },
      {
        file: 'src/gerbil/compiler/sample-ir-top.ss',
        source: `
          (defir-visitor (ir-collect-module-methods node unit view (state : IRState))
            default: ignore
            ((IRBegin n) (descend n))
            ((IRCall n)
             (when (ir-runtime-ref? n.operator state 'bind-method!)
               (ir-env-declare-method! state.session.env 'C ':init! 'impl #f))))
        `,
      },
    ]);
    const r4 = buggy.findings.filter(f => f.ruleId === 'COMP-P2-GERBIL-UNCHECKED-LOWERING');
    expect(r4).toHaveLength(7);

    const fixed = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/builtin.ssxi.ss',
        source: `
          (string->number [((string::t) (nullable number::t) effect: (pure) unchecked:)
                           ((string::t fixnum::t) (nullable number::t) effect: (pure) unchecked:)])
          (digit-value (char::t) (nullable fixnum::t) unchecked:)
          (get-environment-variable (string::t) (nullable string::t))
          (read-bytevector [((fixnum::t) t::t effect: (io))])
          (read-bytevector! [((u8vector::t) t::t effect: (io mut))])
          (read-string [((fixnum::t) t::t effect: (io))])
        `,
      },
      {
        file: 'src/gerbil/compiler/sample-ir-top-fixed.ss',
        source: `
          (defir-visitor (ir-collect-module-methods node unit view (state : IRState))
            default: (ir-invalidate-nested-methods node unit view state)
            ((IRBegin n) (descend n))
            ((IRCall n)
             (ir-record-module-method! n state #f)))
        `,
      },
    ]);
    expect(fixed.findings).toHaveLength(0);
  });

  test('detects split-brain system class catalog predicates (defsystem-class-info vs system-class-catalog)', () => {
    const buggy = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/core/mop.ss',
        source: `
          (defsystem-class-info :sequence sequence::t (:subtyped) sequence?)
          (defsystem-class-info :dssl-token dssl-token::t (:atom) dssl-token?)
          (defsystem-class-info :fixnum fixnum::t (:integer :immediate) fixnum?)
        `,
      },
      {
        file: 'src/gerbil/core/system.ss',
        source: `
          (defsystem-types system-class-catalog
            (:sequence sequence::t sequence-instance? (:subtyped))
            (:dssl-token dssl-token::t dssl-object? (:atom))
            (:fixnum fixnum::t fixnum? (:integer :immediate)))
        `,
      },
    ]);
    const hits = buggy.findings.filter(f => f.ruleId === 'COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS');
    expect(hits).toHaveLength(2);

    const fixed = auditGerbilCompilerSources([
      {
        file: 'src/gerbil/core/mop.ss',
        source: `
          (defsystem-class-info :sequence sequence::t (:subtyped) sequence-instance?)
          (defsystem-class-info :dssl-token dssl-token::t (:atom) dssl-object?)
        `,
      },
      {
        file: 'src/gerbil/core/system.ss',
        source: `
          (defsystem-types system-class-catalog
            (:sequence sequence::t sequence-instance? (:subtyped))
            (:dssl-token dssl-token::t dssl-object? (:atom)))
        `,
      },
    ]);
    expect(fixed.findings).toHaveLength(0);
  });
});
