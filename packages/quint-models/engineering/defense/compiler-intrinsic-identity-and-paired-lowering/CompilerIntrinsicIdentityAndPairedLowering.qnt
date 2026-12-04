// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/// Compiler Intrinsic Identity, Paired Runtime-Optimizer Lowering Coherence,
/// Reflective MOP Slot Safety, and Binding-Form Lazy Flow Ordering.
///
/// Captures four orthogonal bounded-state counterexample families generalized
/// from real compiler & runtime soundness audits:
///   1. Emitted-symbol vs. admitted-descriptor confused deputy across N compiler
///      passes (un-namespaced user definitions hijacked as runtime builtins).
///   2. Two-layer guard coherence: runtime allocator bounds vs. -O1 unchecked
///      lowering bypassing the runtime contract.
///   3. Reflective slot access/mutation bypassing slot existence (`#f` offset)
///      or typed `const:`/type contracts into unchecked VM primitives.
///   4. Mutual `letrec` post-group binding reset clobbering write-once lazy
///      facts back to `Empty`, deleting runtime write-once guards.
module CompilerIntrinsicIdentityAndPairedLowering {
  type BindingOrigin =
    | RuntimeIntrinsic
    | ExternalModuleMatch
    | LocalUnnamespacedUser

  type LazyFlowFact =
    | LazyEmpty
    | LazyInitialized
    | LazyUnknown

  type LoweringDecision =
    | Pending
    | CallUserSafe
    | LowerBuiltinSafe
    | RejectSafely
    | HijackedUserCall
    | UncheckedOobAlloc
    | UncheckedOobSlotAccess
    | TypedSlotSmashed
    | LazyWriteOnceClobbered
    | PreCheckSpecializerErasure
    | ResizeFixedPointOob
    | BogusNarrowingCastFlip
    | NegativeCacheDiagnosticErased
    | UnsoundNonNullableReturnFold
    | StaleNestedMethodDevirt
    | SplitBrainCatalogFold

  var origin: BindingOrigin
  var emittedNameCollides: bool
  var layerInlineGuard: bool
  var layerRuntimeRefGuard: bool
  var layerEffectGuard: bool
  var runtimeMinLayoutChecked: bool
  var optimizerMinLayoutChecked: bool
  var requestedWords: int
  var minLayoutWords: int
  var slotOffsetFound: bool
  var reflectiveTargetIsTypedConst: bool
  var lazyFact: LazyFlowFact
  var letrecPreBound: bool
  var decision: LoweringDecision

  // Safety invariants (all MUST hold on the defended machine)
  val NoUserProcedureHijack: bool =
    decision != HijackedUserCall

  val NoPairedLoweringBypass: bool =
    decision != UncheckedOobAlloc

  val NoReflectiveSlotOobOrSmash: bool =
    decision != UncheckedOobSlotAccess and decision != TypedSlotSmashed

  val NoLazyWriteOnceClobber: bool =
    decision != LazyWriteOnceClobbered

  val NoPreCheckSpecializerWriteErasure: bool =
    decision != PreCheckSpecializerErasure

  val NoUnsafeResizeStallOrBogusCast: bool =
    decision != ResizeFixedPointOob and decision != BogusNarrowingCastFlip

  val NoNegativeCacheDiagnosticLoss: bool =
    decision != NegativeCacheDiagnosticErased

  val NoUnsoundNonNullableReturnFold: bool =
    decision != UnsoundNonNullableReturnFold

  val NoStaleNestedMethodDevirt: bool =
    decision != StaleNestedMethodDevirt

  val NoSplitBrainCatalogPredicate: bool =
    decision != SplitBrainCatalogFold

  val AllCompilerCoherenceInvariants: bool =
    and {
      NoUserProcedureHijack,
      NoPairedLoweringBypass,
      NoReflectiveSlotOobOrSmash,
      NoLazyWriteOnceClobber,
      NoPreCheckSpecializerWriteErasure,
      NoUnsafeResizeStallOrBogusCast,
      NoNegativeCacheDiagnosticLoss,
      NoUnsoundNonNullableReturnFold,
      NoStaleNestedMethodDevirt,
      NoSplitBrainCatalogPredicate,
    }

  action init = all {
    origin' = LocalUnnamespacedUser,
    emittedNameCollides' = true,
    layerInlineGuard' = true,
    layerRuntimeRefGuard' = true,
    layerEffectGuard' = true,
    runtimeMinLayoutChecked' = true,
    optimizerMinLayoutChecked' = true,
    requestedWords' = 1,
    minLayoutWords' = 4,
    slotOffsetFound' = false,
    reflectiveTargetIsTypedConst' = true,
    lazyFact' = LazyEmpty,
    letrecPreBound' = true,
    decision' = Pending,
  }

  // Action 1: Compiler intrinsic recognition across all 3 pass layers
  action resolveIntrinsicCall(o: BindingOrigin, collides: bool): bool = all {
    origin' = o,
    emittedNameCollides' = collides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (o == LocalUnnamespacedUser and collides) {
        if (layerInlineGuard and layerRuntimeRefGuard and layerEffectGuard) {
          CallUserSafe
        } else {
          HijackedUserCall
        }
      } else {
        LowerBuiltinSafe
      },
  }

  // Action 2: Paired runtime + -O1 optimizer allocation lowering
  action lowerObjectAllocation(words: int, minWords: int): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = words,
    minLayoutWords' = minWords,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (words < minWords) {
        if (runtimeMinLayoutChecked and optimizerMinLayoutChecked) {
          RejectSafely
        } else {
          UncheckedOobAlloc
        }
      } else {
        LowerBuiltinSafe
      },
  }

  // Action 3: Reflective MOP slot access / mutation (`class-slot-ref/set!`, `slot-set!`, `object-fill!`)
  action reflectiveSlotOp(offsetPresent: bool, isTypedConst: bool, guardOffset: bool, guardContract: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = offsetPresent,
    reflectiveTargetIsTypedConst' = isTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (not(offsetPresent)) {
        if (guardOffset) { RejectSafely } else { UncheckedOobSlotAccess }
      } else if (isTypedConst) {
        if (guardContract) { RejectSafely } else { TypedSlotSmashed }
      } else {
        LowerBuiltinSafe
      },
  }

  // Action 4: Mutual `letrec` sibling initializer write followed by body write on `lazy: const:` slot
  action letrecLazySiblingAndBodyWrite(conditional: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    letrecPreBound' = letrecPreBound,
    lazyFact' =
      if (letrecPreBound) {
        if (conditional) { LazyUnknown } else { LazyInitialized }
      } else {
        LazyEmpty
      },
    decision' =
      if (letrecPreBound) { RejectSafely } else { LazyWriteOnceClobbered },
  }

  // Defended step: all 4 guard layers active
  action step = any {
    nondet o = oneOf(Set(RuntimeIntrinsic, ExternalModuleMatch, LocalUnnamespacedUser))
    nondet c = oneOf(Set(true, false))
    resolveIntrinsicCall(o, c),

    nondet w = oneOf(Set(-5, 0, 1, 4, 70))
    lowerObjectAllocation(w, 4),

    nondet off = oneOf(Set(true, false))
    nondet tc = oneOf(Set(true, false))
    reflectiveSlotOp(off, tc, true, true),

    nondet cond = oneOf(Set(true, false))
    letrecLazySiblingAndBodyWrite(cond),
  }

  // =========================================================================
  // MR05 Dropped-Guard Countermodels (each MUST fail its invariant -> RED)
  // =========================================================================

  action initPartialIntrinsicGuard = all {
    origin' = LocalUnnamespacedUser,
    emittedNameCollides' = true,
    layerInlineGuard' = true,
    layerRuntimeRefGuard' = false,
    layerEffectGuard' = true,
    runtimeMinLayoutChecked' = true,
    optimizerMinLayoutChecked' = true,
    requestedWords' = 1,
    minLayoutWords' = 4,
    slotOffsetFound' = false,
    reflectiveTargetIsTypedConst' = true,
    lazyFact' = LazyEmpty,
    letrecPreBound' = true,
    decision' = Pending,
  }
  action stepPartialIntrinsicGuard =
    resolveIntrinsicCall(LocalUnnamespacedUser, true)

  action initBypassedOptimizerLowering = all {
    origin' = LocalUnnamespacedUser,
    emittedNameCollides' = true,
    layerInlineGuard' = true,
    layerRuntimeRefGuard' = true,
    layerEffectGuard' = true,
    runtimeMinLayoutChecked' = true,
    optimizerMinLayoutChecked' = false,
    requestedWords' = 1,
    minLayoutWords' = 4,
    slotOffsetFound' = false,
    reflectiveTargetIsTypedConst' = true,
    lazyFact' = LazyEmpty,
    letrecPreBound' = true,
    decision' = Pending,
  }
  action stepBypassedOptimizerLowering =
    lowerObjectAllocation(1, 4)

  action stepUnguardedReflectiveSlot = any {
    reflectiveSlotOp(false, false, false, true),
    reflectiveSlotOp(true, true, true, false),
  }

  action initPostBindLetrecBug = all {
    origin' = LocalUnnamespacedUser,
    emittedNameCollides' = true,
    layerInlineGuard' = true,
    layerRuntimeRefGuard' = true,
    layerEffectGuard' = true,
    runtimeMinLayoutChecked' = true,
    optimizerMinLayoutChecked' = true,
    requestedWords' = 1,
    minLayoutWords' = 4,
    slotOffsetFound' = false,
    reflectiveTargetIsTypedConst' = true,
    lazyFact' = LazyEmpty,
    letrecPreBound' = false,
    decision' = Pending,
  }
  action stepPostBindLetrecBug =
    letrecLazySiblingAndBodyWrite(true)

  // Action 5 (Family 5 — Pre-check specializer write erasure): early method specializer pass
  // running before reference-access checking rewrites reflective slot writes to raw unchecked stores.
  action specializeMethodReflectiveWrite(earlyPassBlocksWrites: bool, downstreamCheckerActive: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = true,
    reflectiveTargetIsTypedConst' = true,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (earlyPassBlocksWrites) {
        if (downstreamCheckerActive) RejectSafely else CallUserSafe
      } else {
        // Early pass erased `slot-set!` before downstream checker ran!
        PreCheckSpecializerErasure
      },
  }

  // Action 6 (Family 6 — Unsafe container resize stall & bogus narrowing cast): unchecked
  // `(declare (not safe))` fixed-point stall (`(3 * 1) / 2 = 1 <= 1`) and bogus `:fixnum` cast on reals.
  action unsafeContainerResizeAndCast(len: int, reqIdx: int, useStrictGrowth: bool, bogusFixnumCast: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = reqIdx,
    minLayoutWords' = len,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (bogusFixnumCast) {
        BogusNarrowingCastFlip
      } else {
        val newCap = if (useStrictGrowth) (if (reqIdx + 1 > len + len / 2) reqIdx + 1 else len + len / 2)
                     else (3 * len) / 2
        if (newCap <= reqIdx) ResizeFixedPointOob else LowerBuiltinSafe
      },
  }

  // MR05 Countermodels for Families 5 & 6
  action stepPreCheckSpecializerErasure =
    specializeMethodReflectiveWrite(false, true)

  action stepUnsafeResizeFixedPointStall =
    unsafeContainerResizeAndCast(1, 1, false, false)

  action stepBogusFixnumCastFlip =
    unsafeContainerResizeAndCast(2, 1, true, true)

  run defendedSpecializerWriteTest =
    init.then(specializeMethodReflectiveWrite(true, true)).expect(AllCompilerCoherenceInvariants)

  run preCheckSpecializerErasureViolatesSafetyTest =
    init.then(stepPreCheckSpecializerErasure).expect(not(NoPreCheckSpecializerWriteErasure))

  run defendedStrictResizeTest =
    init.then(unsafeContainerResizeAndCast(1, 1, true, false)).expect(AllCompilerCoherenceInvariants)

  run unsafeResizeStallViolatesSafetyTest =
    init.then(stepUnsafeResizeFixedPointStall).expect(not(NoUnsafeResizeStallOrBogusCast))

  run bogusFixnumCastViolatesSafetyTest =
    init.then(stepBogusFixnumCastFlip).expect(not(NoUnsafeResizeStallOrBogusCast))

  // Action 7 (Family 7 — Negative-cache diagnostic erasure): opaque `#!void` negative prototype
  // cache hit collapsing repeated strict `cast` failures to a generic error without missing-method diagnostic.
  action lookupNegativeCacheDiagnostic(isStrictCast: bool, cacheStoresReason: bool, recomputeOnStrictHit: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (not(isStrictCast)) {
        // Non-strict `try-cast` returns `#f` in O(1) without raising a diagnostic.
        RejectSafely
      } else if (cacheStoresReason or recomputeOnStrictHit) {
        RejectSafely
      } else {
        NegativeCacheDiagnosticErased
      },
  }

  action stepNegativeCacheDiagnosticLoss =
    lookupNegativeCacheDiagnostic(true, false, false)

  run defendedNegativeCacheDiagnosticTest =
    init
      .then(lookupNegativeCacheDiagnostic(false, false, false))
      .then(lookupNegativeCacheDiagnostic(true, true, false))
      .then(lookupNegativeCacheDiagnostic(true, false, true))
      .expect(AllCompilerCoherenceInvariants)

  run negativeCacheDiagnosticLossViolatesSafetyTest =
    init.then(stepNegativeCacheDiagnosticLoss).expect(not(NoNegativeCacheDiagnosticLoss))

  // Action 8 (Family 8 — Non-nullable sentinel return metadata): builtin SSXI return-type declaration
  // omitting `#f`/`#!eof` sentinel on fallible R5RS/R7RS primitives,
  // causing `-O1` predicate constant-folding divergence.
  action checkSsxiReturnMetadata(runtimeCanReturnSentinel: bool, ssxiDeclaresNullableOrTop: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (runtimeCanReturnSentinel and not(ssxiDeclaresNullableOrTop)) {
        UnsoundNonNullableReturnFold
      } else {
        LowerBuiltinSafe
      },
  }

  action stepUnsoundNonNullableSsxiReturn =
    checkSsxiReturnMetadata(true, false)

  run defendedSsxiReturnMetadataTest =
    init
      .then(checkSsxiReturnMetadata(false, false))
      .then(checkSsxiReturnMetadata(true, true))
      .expect(AllCompilerCoherenceInvariants)

  run unsoundNonNullableSsxiReturnViolatesSafetyTest =
    init.then(stepUnsoundNonNullableSsxiReturn).expect(not(NoUnsoundNonNullableReturnFold))

  // Action 9 (Family 9 — Unsound top-level-only method registration collection):
  // skipping nested `bind-method!`/`bind-class-initializer!` inside `let`/`when`/`def`,
  // leaving bare symbols that `-O1` devirtualizes to stale initializers.
  action collectModuleMethodRegistration(hasNestedBindMethod: bool, nestedInvalidatesAsRebindable: bool, preservesNameOnRebind: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (hasNestedBindMethod and not(nestedInvalidatesAsRebindable)) {
        StaleNestedMethodDevirt
      } else if (hasNestedBindMethod and not(preservesNameOnRebind)) {
        RejectSafely
      } else {
        LowerBuiltinSafe
      },
  }

  action stepStaleNestedMethodDevirt =
    collectModuleMethodRegistration(true, false, true)

  run defendedNestedMethodInvalidationTest =
    init
      .then(collectModuleMethodRegistration(false, false, true))
      .then(collectModuleMethodRegistration(true, true, true))
      .expect(AllCompilerCoherenceInvariants)

  run staleNestedMethodDevirtViolatesSafetyTest =
    init.then(stepStaleNestedMethodDevirt).expect(not(NoStaleNestedMethodDevirt))

  // Action 10 (Family 10 — Split-brain system class catalog predicates):
  // dual type catalogs admitting a value via a broader expander predicate while `-O1`
  // folds a narrower optimizer predicate to `#t` (or calls an unbound predicate).
  action checkDualCatalogPredicate(expanderAdmitsValue: bool, optimizerPredicateHolds: bool, predicateBound: bool): bool = all {
    origin' = origin,
    emittedNameCollides' = emittedNameCollides,
    layerInlineGuard' = layerInlineGuard,
    layerRuntimeRefGuard' = layerRuntimeRefGuard,
    layerEffectGuard' = layerEffectGuard,
    runtimeMinLayoutChecked' = runtimeMinLayoutChecked,
    optimizerMinLayoutChecked' = optimizerMinLayoutChecked,
    requestedWords' = requestedWords,
    minLayoutWords' = minLayoutWords,
    slotOffsetFound' = slotOffsetFound,
    reflectiveTargetIsTypedConst' = reflectiveTargetIsTypedConst,
    lazyFact' = lazyFact,
    letrecPreBound' = letrecPreBound,
    decision' =
      if (not(predicateBound) or (expanderAdmitsValue and not(optimizerPredicateHolds))) {
        SplitBrainCatalogFold
      } else if (expanderAdmitsValue) {
        LowerBuiltinSafe
      } else {
        RejectSafely
      },
  }

  action stepSplitBrainSequenceBoxFold =
    checkDualCatalogPredicate(true, false, true)

  run defendedDualCatalogPredicateTest =
    init
      .then(checkDualCatalogPredicate(false, false, true))
      .then(checkDualCatalogPredicate(true, true, true))
      .expect(AllCompilerCoherenceInvariants)

  run splitBrainSequenceBoxFoldViolatesSafetyTest =
    init.then(stepSplitBrainSequenceBoxFold).expect(not(NoSplitBrainCatalogPredicate))
}
