// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.typed-compiler-construction-escape
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-unsealed-escape-unchecked-read step=stepUnsealedEscapeUncheckedRead max-steps=6 itf="h.uncheckedLowered and h.uncheckedTargetKind == 1 and (not(h.sealed) or not(h.slotWritten))"
// @countermodel forbid-stale-parent-slot-offset step=stepStaleParentOffset max-steps=6 itf="h.uncheckedLowered and not(h.childLayoutOffsetValid)"
// @countermodel forbid-lazy-uninit-unchecked-deref step=stepLazyUninitDeref max-steps=6 itf="h.uncheckedLowered and h.uncheckedTargetKind == 2 and not(h.lazySlotInitialized)"
// @countermodel forbid-rebind-static-inlining step=stepRebindStaticInline max-steps=6 itf="h.uncheckedLowered and h.uncheckedTargetKind == 3 and h.initializerRebindable"
// @countermodel forbid-unproved-custom-ctor-annotation step=stepUnprovedCustomCtorAnnotation max-steps=6 itf="h.uncheckedLowered and h.hasCustomCtorOrMetaclass and not(h.hasVerifiedSlotObligations) and not(h.slotAnnotationWidenedNullable)"
// @countermodel forbid-unverified-protected-rebind step=stepUnverifiedProtectedRebind max-steps=6 itf="h.protectedRebindBypassed"
// Limits: Finite bounded single-object typed compiler construction and unchecked Gambit lowering automaton (MAX_STEPS=10; uncheckedTargetKind: 0=none, 1=ordinarySlot, 2=lazySlot, 3=inheritedInitSpec); formalizes PR #1507 IRConstruction sealing, lazy presence flow, C3 child offset specialization, rebind:#t dynamic dispatch, unproved custom-ctor/metaclass (@type T) widening, and protected bind-class-initializer! identity checks without modeling full Gambit C heap graphs or multi-thread GC races.
module typed_compiler_construction_escape {
  pure val MAX_STEPS = 10
  type State = {
    allocated: bool,
    slotWritten: bool,
    lazySlotInitialized: bool,
    receiverEscaped: bool,
    sealed: bool,
    childLayoutOffsetValid: bool,
    initializerRebindable: bool,
    hasCustomCtorOrMetaclass: bool,
    hasVerifiedSlotObligations: bool,
    slotAnnotationWidenedNullable: bool,
    protectedInitializerInstalled: bool,
    protectedRebindBypassed: bool,
    uncheckedLowered: bool,
    uncheckedTargetKind: int,
    stepCount: int
  }
  var h: State

  action init = h' = {
    allocated: false,
    slotWritten: false,
    lazySlotInitialized: false,
    receiverEscaped: false,
    sealed: false,
    childLayoutOffsetValid: true,
    initializerRebindable: false,
    hasCustomCtorOrMetaclass: false,
    hasVerifiedSlotObligations: true,
    slotAnnotationWidenedNullable: false,
    protectedInitializerInstalled: false,
    protectedRebindBypassed: false,
    uncheckedLowered: false,
    uncheckedTargetKind: 0,
    stepCount: 0
  }

  action allocateObject = all {
    h.stepCount < MAX_STEPS,
    not(h.allocated),
    h' = h.with("allocated", true).with("stepCount", (h.stepCount + 1))
  }

  action writeProtectedSlot = all {
    h.stepCount < MAX_STEPS,
    h.allocated,
    not(h.slotWritten),
    h' = h.with("slotWritten", true).with("stepCount", (h.stepCount + 1))
  }

  action sealConstructedObject = all {
    h.stepCount < MAX_STEPS,
    h.allocated,
    h.slotWritten,
    not(h.sealed),
    h' = h.with("sealed", true).with("stepCount", (h.stepCount + 1))
  }

  action publishSealedReceiver = all {
    h.stepCount < MAX_STEPS,
    h.sealed,
    not(h.receiverEscaped),
    h' = h.with("receiverEscaped", true).with("stepCount", (h.stepCount + 1))
  }

  action initializeLazySlot = all {
    h.stepCount < MAX_STEPS,
    h.allocated,
    not(h.lazySlotInitialized),
    h' = h.with("lazySlotInitialized", true).with("stepCount", (h.stepCount + 1))
  }

  action shiftChildMixinLayout = all {
    h.stepCount < MAX_STEPS,
    h.childLayoutOffsetValid,
    not(h.uncheckedLowered),
    h' = h.with("childLayoutOffsetValid", false).with("stepCount", (h.stepCount + 1))
  }

  action verifyChildMixinOffset = all {
    h.stepCount < MAX_STEPS,
    not(h.childLayoutOffsetValid),
    h' = h.with("childLayoutOffsetValid", true).with("stepCount", (h.stepCount + 1))
  }

  action markInitializerRebindable = all {
    h.stepCount < MAX_STEPS,
    not(h.initializerRebindable),
    not(h.uncheckedLowered),
    h' = h.with("initializerRebindable", true).with("stepCount", (h.stepCount + 1))
  }

  action declareUnprovedCustomCtorClass = all {
    h.stepCount < MAX_STEPS,
    not(h.hasCustomCtorOrMetaclass),
    not(h.uncheckedLowered),
    h' = h.with("hasCustomCtorOrMetaclass", true)
          .with("hasVerifiedSlotObligations", false)
          .with("slotAnnotationWidenedNullable", true)
          .with("stepCount", (h.stepCount + 1))
  }

  action installProtectedInitializer = all {
    h.stepCount < MAX_STEPS,
    not(h.protectedInitializerInstalled),
    h' = h.with("protectedInitializerInstalled", true)
          .with("initializerRebindable", true)
          .with("stepCount", (h.stepCount + 1))
  }

  action lowerUncheckedOrdinarySlot = if (
    h.stepCount < MAX_STEPS and h.allocated and h.sealed and h.slotWritten and h.childLayoutOffsetValid
      and (not(h.hasCustomCtorOrMetaclass) or h.hasVerifiedSlotObligations)
  ) h' = h.with("uncheckedLowered", true).with("uncheckedTargetKind", 1).with("stepCount", (h.stepCount + 1))
  else h' = h

  action lowerUncheckedLazySlot = if (
    h.stepCount < MAX_STEPS and h.allocated and h.lazySlotInitialized and h.childLayoutOffsetValid
  ) h' = h.with("uncheckedLowered", true).with("uncheckedTargetKind", 2).with("stepCount", (h.stepCount + 1))
  else h' = h

  action specializeInheritedInitializer = if (
    h.stepCount < MAX_STEPS and h.allocated and not(h.initializerRebindable) and h.childLayoutOffsetValid
  ) h' = h.with("uncheckedLowered", true).with("uncheckedTargetKind", 3).with("stepCount", (h.stepCount + 1))
  else h' = h

  action step = any {
    allocateObject,
    writeProtectedSlot,
    sealConstructedObject,
    publishSealedReceiver,
    initializeLazySlot,
    shiftChildMixinLayout,
    verifyChildMixinOffset,
    markInitializerRebindable,
    declareUnprovedCustomCtorClass,
    installProtectedInitializer,
    lowerUncheckedOrdinarySlot,
    lowerUncheckedLazySlot,
    specializeInheritedInitializer
  }

  val safety = (
    h.stepCount <= MAX_STEPS
    and not(h.protectedRebindBypassed)
    and (not(h.receiverEscaped) or h.sealed)
    and (not(h.uncheckedLowered) or (
      h.allocated
      and h.childLayoutOffsetValid
      and (not(h.hasCustomCtorOrMetaclass) or h.hasVerifiedSlotObligations or h.slotAnnotationWidenedNullable)
      and (h.uncheckedTargetKind != 1 or (h.sealed and h.slotWritten))
      and (h.uncheckedTargetKind != 2 or h.lazySlotInitialized)
      and (h.uncheckedTargetKind != 3 or not(h.initializerRebindable))
    ))
  )

  // Countermodel engineering.defense.typed-compiler-construction-escape.unsealed-escape-unchecked-read (dropped guard: forbid-unsealed-escape-unchecked-read)
  action emitUncheckedReadBeforeSeal = if (
    h.stepCount < MAX_STEPS and h.allocated and not(h.sealed)
  ) h' = h.with("receiverEscaped", true).with("uncheckedLowered", true).with("uncheckedTargetKind", 1).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepUnsealedEscapeUncheckedRead = any { step, emitUncheckedReadBeforeSeal }

  // Countermodel engineering.defense.typed-compiler-construction-escape.stale-parent-slot-offset (dropped guard: forbid-stale-parent-slot-offset)
  action emitUncheckedWithStaleParentOffset = if (
    h.stepCount < MAX_STEPS and h.allocated and h.sealed and h.slotWritten and not(h.childLayoutOffsetValid)
  ) h' = h.with("uncheckedLowered", true).with("uncheckedTargetKind", 1).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepStaleParentOffset = any { step, emitUncheckedWithStaleParentOffset }

  // Countermodel engineering.defense.typed-compiler-construction-escape.lazy-uninit-unchecked-deref (dropped guard: forbid-lazy-uninit-unchecked-deref)
  action emitUncheckedLazyBeforeInit = if (
    h.stepCount < MAX_STEPS and h.allocated and not(h.lazySlotInitialized) and h.childLayoutOffsetValid
  ) h' = h.with("uncheckedLowered", true).with("uncheckedTargetKind", 2).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepLazyUninitDeref = any { step, emitUncheckedLazyBeforeInit }

  // Countermodel engineering.defense.typed-compiler-construction-escape.rebind-static-inlining (dropped guard: forbid-rebind-static-inlining)
  action inlineRebindableInitializer = if (
    h.stepCount < MAX_STEPS and h.allocated and h.initializerRebindable and h.childLayoutOffsetValid
  ) h' = h.with("uncheckedLowered", true).with("uncheckedTargetKind", 3).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepRebindStaticInline = any { step, inlineRebindableInitializer }

  // Countermodel (unproved custom-constructor annotation): trusts non-nullable (@type T)
  // on custom-constructor / metaclass slot read despite empty value-contract-obligations.
  action emitUnprovedCustomCtorNonNullableRead = if (
    h.stepCount < MAX_STEPS and h.allocated
  ) h' = h.with("hasCustomCtorOrMetaclass", true)
          .with("hasVerifiedSlotObligations", false)
          .with("slotAnnotationWidenedNullable", false)
          .with("uncheckedLowered", true)
          .with("uncheckedTargetKind", 1)
          .with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepUnprovedCustomCtorAnnotation = any { step, emitUnprovedCustomCtorNonNullableRead }

  // Countermodel (unverified protected initializer rebind): bind-class-initializer! accepts
  // null declaration identity, replacing a compiled protected initializer with an unverified lambda.
  action bypassProtectedRebindWithNullIdentity = if (
    h.stepCount < MAX_STEPS and h.protectedInitializerInstalled
  ) h' = h.with("protectedRebindBypassed", true).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepUnverifiedProtectedRebind = any { step, bypassProtectedRebindWithNullIdentity }

  run sealedOrdinaryLoweringSafeTest = init.then(allocateObject).then(writeProtectedSlot).then(sealConstructedObject).then(publishSealedReceiver).then(lowerUncheckedOrdinarySlot).then(all { assert(safety), assert(h.uncheckedLowered), assert(h.uncheckedTargetKind == 1), h' = h })
  run lazyInitLoweringSafeTest = init.then(allocateObject).then(initializeLazySlot).then(lowerUncheckedLazySlot).then(all { assert(safety), assert(h.uncheckedLowered), assert(h.uncheckedTargetKind == 2), h' = h })
  run unsealedEscapeViolatesSafetyTest = init.then(allocateObject).then(emitUncheckedReadBeforeSeal).then(all { assert(not(safety)), assert(h.uncheckedLowered), assert(not(h.sealed)), h' = h })
  run staleParentOffsetViolatesSafetyTest = init.then(allocateObject).then(writeProtectedSlot).then(sealConstructedObject).then(shiftChildMixinLayout).then(emitUncheckedWithStaleParentOffset).then(all { assert(not(safety)), assert(h.uncheckedLowered), assert(not(h.childLayoutOffsetValid)), h' = h })
  run lazyUninitViolatesSafetyTest = init.then(allocateObject).then(emitUncheckedLazyBeforeInit).then(all { assert(not(safety)), assert(h.uncheckedLowered), assert(not(h.lazySlotInitialized)), h' = h })
  run rebindStaticInlineViolatesSafetyTest = init.then(allocateObject).then(markInitializerRebindable).then(inlineRebindableInitializer).then(all { assert(not(safety)), assert(h.uncheckedLowered), assert(h.initializerRebindable), h' = h })
  run unprovedCustomCtorAnnotationViolatesSafetyTest = init.then(allocateObject).then(emitUnprovedCustomCtorNonNullableRead).then(all { assert(not(safety)), assert(h.hasCustomCtorOrMetaclass), assert(not(h.hasVerifiedSlotObligations)), h' = h })
  run unverifiedProtectedRebindViolatesSafetyTest = init.then(installProtectedInitializer).then(bypassProtectedRebindWithNullIdentity).then(all { assert(not(safety)), assert(h.protectedRebindBypassed), h' = h })
}
