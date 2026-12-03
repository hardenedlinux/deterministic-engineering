// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.compiler-guard-hoist-alias-invalidation
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-alias-write-stale-guard step=stepAliasWriteStaleGuard max-steps=6 itf="h.uncheckedCallEmitted and (h.aliasMutated or not(h.footprintDisjoint))"
// @countermodel forbid-zero-trip-side-effect-hoist step=stepZeroTripUnsafeHoist max-steps=6 itf="h.uncheckedCallEmitted and not(h.loopZeroTripSafe)"
// @countermodel forbid-stale-ssxi-unchecked-call step=stepStaleSsxiUncheckedCall max-steps=6 itf="h.uncheckedCallEmitted and not(h.ssxiEpochFresh)"
// @countermodel forbid-continuation-reentry-or-dirty-worker step=stepContinuationOrDirtyWorker max-steps=6 itf="h.uncheckedCallEmitted and (h.continuationReentered or not(h.workerSessionClean) or not(h.hostOracleIsolated))"
// Limits: Finite bounded single-site O1 guard-hoisting, footprint disjointness, continuation reentry, SSXI epoch fencing, and compiler worker/oracle isolation automaton (MAX_STEPS=10); formalizes PR #1507 T3/T4/T6 and M3 host-vs-SUT separation without modeling multi-module dependency graphs or full Scheme call/cc stack frames.
module compiler_guard_hoist_alias_invalidation {
  pure val MAX_STEPS = 10
  type State = {
    guardChecked: bool,
    loopZeroTripSafe: bool,
    footprintDisjoint: bool,
    aliasMutated: bool,
    continuationReentered: bool,
    ssxiEpochFresh: bool,
    workerSessionClean: bool,
    hostOracleIsolated: bool,
    uncheckedCallEmitted: bool,
    stepCount: int
  }
  var h: State

  action init = h' = {
    guardChecked: false,
    loopZeroTripSafe: true,
    footprintDisjoint: true,
    aliasMutated: false,
    continuationReentered: false,
    ssxiEpochFresh: true,
    workerSessionClean: true,
    hostOracleIsolated: true,
    uncheckedCallEmitted: false,
    stepCount: 0
  }

  action proveGuardWitness = all {
    h.stepCount < MAX_STEPS,
    not(h.guardChecked),
    h.workerSessionClean,
    h.hostOracleIsolated,
    h' = h.with("guardChecked", true).with("aliasMutated", false).with("continuationReentered", false).with("stepCount", (h.stepCount + 1))
  }

  action triggerAliasWrite = all {
    h.stepCount < MAX_STEPS,
    not(h.aliasMutated),
    not(h.uncheckedCallEmitted),
    h' = h.with("aliasMutated", true).with("footprintDisjoint", false).with("guardChecked", false).with("stepCount", (h.stepCount + 1))
  }

  action markNonPrimitiveZeroTripGuard = all {
    h.stepCount < MAX_STEPS,
    h.loopZeroTripSafe,
    not(h.uncheckedCallEmitted),
    h' = h.with("loopZeroTripSafe", false).with("stepCount", (h.stepCount + 1))
  }

  action driftUpstreamSsxiEpoch = all {
    h.stepCount < MAX_STEPS,
    h.ssxiEpochFresh,
    not(h.uncheckedCallEmitted),
    h' = h.with("ssxiEpochFresh", false).with("guardChecked", false).with("stepCount", (h.stepCount + 1))
  }

  action recompileFreshSsxi = all {
    h.stepCount < MAX_STEPS,
    not(h.ssxiEpochFresh),
    h' = h.with("ssxiEpochFresh", true).with("stepCount", (h.stepCount + 1))
  }

  action captureAndReenterContinuation = all {
    h.stepCount < MAX_STEPS,
    not(h.continuationReentered),
    not(h.uncheckedCallEmitted),
    h' = h.with("continuationReentered", true).with("guardChecked", false).with("stepCount", (h.stepCount + 1))
  }

  action poisonWorkerSession = all {
    h.stepCount < MAX_STEPS,
    h.workerSessionClean,
    not(h.uncheckedCallEmitted),
    h' = h.with("workerSessionClean", false).with("guardChecked", false).with("stepCount", (h.stepCount + 1))
  }

  action discardAndRecreateWorkerSession = all {
    h.stepCount < MAX_STEPS,
    not(h.workerSessionClean),
    h' = h.with("workerSessionClean", true).with("stepCount", (h.stepCount + 1))
  }

  action emitSafeUncheckedCall = if (
    h.stepCount < MAX_STEPS
    and h.guardChecked
    and h.loopZeroTripSafe
    and h.footprintDisjoint
    and not(h.aliasMutated)
    and not(h.continuationReentered)
    and h.ssxiEpochFresh
    and h.workerSessionClean
    and h.hostOracleIsolated
  ) h' = h.with("uncheckedCallEmitted", true).with("stepCount", (h.stepCount + 1))
  else h' = h

  action step = any {
    proveGuardWitness,
    triggerAliasWrite,
    markNonPrimitiveZeroTripGuard,
    driftUpstreamSsxiEpoch,
    recompileFreshSsxi,
    captureAndReenterContinuation,
    poisonWorkerSession,
    discardAndRecreateWorkerSession,
    emitSafeUncheckedCall
  }

  val safety = (
    h.stepCount <= MAX_STEPS
    and (not(h.uncheckedCallEmitted) or (
      h.guardChecked
      and h.loopZeroTripSafe
      and h.footprintDisjoint
      and not(h.aliasMutated)
      and not(h.continuationReentered)
      and h.ssxiEpochFresh
      and h.workerSessionClean
      and h.hostOracleIsolated
    ))
  )

  // Countermodel engineering.defense.compiler-guard-hoist-alias-invalidation.alias-write-stale-guard (dropped guard: forbid-alias-write-stale-guard)
  action emitAfterAliasWriteWithoutInvalidation = if (
    h.stepCount < MAX_STEPS and (h.aliasMutated or not(h.footprintDisjoint)) and h.loopZeroTripSafe and h.ssxiEpochFresh and h.workerSessionClean and h.hostOracleIsolated
  ) h' = h.with("uncheckedCallEmitted", true).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepAliasWriteStaleGuard = any { step, emitAfterAliasWriteWithoutInvalidation }

  // Countermodel engineering.defense.compiler-guard-hoist-alias-invalidation.zero-trip-side-effect-hoist (dropped guard: forbid-zero-trip-side-effect-hoist)
  action hoistUnsafeZeroTripGuard = if (
    h.stepCount < MAX_STEPS and h.guardChecked and not(h.loopZeroTripSafe) and h.footprintDisjoint and not(h.aliasMutated) and h.ssxiEpochFresh
  ) h' = h.with("uncheckedCallEmitted", true).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepZeroTripUnsafeHoist = any { step, hoistUnsafeZeroTripGuard }

  // Countermodel engineering.defense.compiler-guard-hoist-alias-invalidation.stale-ssxi-unchecked-call (dropped guard: forbid-stale-ssxi-unchecked-call)
  action emitWithStaleSsxiMetadata = if (
    h.stepCount < MAX_STEPS and not(h.ssxiEpochFresh) and h.loopZeroTripSafe and h.footprintDisjoint and not(h.aliasMutated)
  ) h' = h.with("uncheckedCallEmitted", true).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepStaleSsxiUncheckedCall = any { step, emitWithStaleSsxiMetadata }

  // Countermodel engineering.defense.compiler-guard-hoist-alias-invalidation.continuation-reentry-or-dirty-worker (dropped guard: forbid-continuation-reentry-or-dirty-worker)
  action emitAcrossContinuationOrDirtyWorker = if (
    h.stepCount < MAX_STEPS and (h.continuationReentered or not(h.workerSessionClean) or not(h.hostOracleIsolated))
  ) h' = h.with("uncheckedCallEmitted", true).with("stepCount", (h.stepCount + 1))
  else h' = h
  action stepContinuationOrDirtyWorker = any { step, emitAcrossContinuationOrDirtyWorker }

  run safeHoistedUncheckedCallTest = init.then(proveGuardWitness).then(emitSafeUncheckedCall).then(all { assert(safety), assert(h.uncheckedCallEmitted), h' = h })
  run recoveredWorkerAndSsxiSafeTest = init.then(driftUpstreamSsxiEpoch).then(recompileFreshSsxi).then(poisonWorkerSession).then(discardAndRecreateWorkerSession).then(proveGuardWitness).then(emitSafeUncheckedCall).then(all { assert(safety), assert(h.uncheckedCallEmitted), h' = h })
  run aliasWriteStaleGuardViolatesTest = init.then(proveGuardWitness).then(triggerAliasWrite).then(emitAfterAliasWriteWithoutInvalidation).then(all { assert(not(safety)), assert(h.uncheckedCallEmitted), assert(h.aliasMutated), h' = h })
  run zeroTripUnsafeHoistViolatesTest = init.then(proveGuardWitness).then(markNonPrimitiveZeroTripGuard).then(hoistUnsafeZeroTripGuard).then(all { assert(not(safety)), assert(h.uncheckedCallEmitted), assert(not(h.loopZeroTripSafe)), h' = h })
  run staleSsxiViolatesTest = init.then(proveGuardWitness).then(driftUpstreamSsxiEpoch).then(emitWithStaleSsxiMetadata).then(all { assert(not(safety)), assert(h.uncheckedCallEmitted), assert(not(h.ssxiEpochFresh)), h' = h })
  run continuationReentryViolatesTest = init.then(proveGuardWitness).then(captureAndReenterContinuation).then(emitAcrossContinuationOrDirtyWorker).then(all { assert(not(safety)), assert(h.uncheckedCallEmitted), assert(h.continuationReentered), h' = h })
}
