// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model threat.execution.scheme-bridge-writeback-actor-aot-confinement
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=12
// @countermodel forbid-scheme-bridge-read-command-or-org-bundle-escape step=stepSchemeBridgeReadOrBundleEscape max-steps=6 itf="h.schemeReadBundleBreaches > 0"
// @countermodel forbid-precheck-mkdir-shared-tmp-writeback-or-unbounded-swr step=stepPrecheckMkdirOrSwrBloat max-steps=6 itf="h.writebackOrSwrBreaches > 0"
// @countermodel forbid-unbounded-actor-mailbox-or-untrusted-cwd-scheme-hijack step=stepActorFloodOrUntrustedSchemeBoot max-steps=6 itf="h.actorOrBootHijackBreaches > 0"
// @countermodel forbid-unbounded-aot-capture-or-symlink-object-audit step=stepAotCaptureOrSymlinkObjectAudit max-steps=6 itf="h.aotSubprocessOrSymlinkBreaches > 0"
// Limits: Finite bounded UnifiedSchemeBridge workspace read/bundle confinement, pre-mkdir atomic write-back and SwrCache eviction bounding, bounded SchemeBridgeActor sync_channel mailbox with trusted binary-first non-symlink Scheme bootstrap, and bounded AOT compiler subprocess capture with non-symlink object symbol auditing (swrCacheEntries <= 12, pendingActorReqs <= 12, stepCount <= 12); models workspace confinement, atomic create_new+fsync staging, bounded mailbox backpressure, trusted package-root precedence, and bounded pipe/object reads, without modeling Gambit GC or OS scheduler internals.
module execution_scheme_bridge_writeback_actor_aot_confinement {
  type State = { swrCacheEntries: int, pendingActorReqs: int, schemeReadBundleConfined: bool, atomicWritebackAndSwrBounded: bool, actorQueueAndTrustedBootEnforced: bool, aotSubprocessAndObjectSafeEnforced: bool, schemeReadBundleBreaches: int, writebackOrSwrBreaches: int, actorOrBootHijackBreaches: int, aotSubprocessOrSymlinkBreaches: int, cleanVerifiedOps: int, stepCount: int }
  var h: State
  action init = h' = { swrCacheEntries: 0, pendingActorReqs: 0, schemeReadBundleConfined: true, atomicWritebackAndSwrBounded: true, actorQueueAndTrustedBootEnforced: true, aotSubprocessAndObjectSafeEnforced: true, schemeReadBundleBreaches: 0, writebackOrSwrBreaches: 0, actorOrBootHijackBreaches: 0, aotSubprocessOrSymlinkBreaches: 0, cleanVerifiedOps: 0, stepCount: 0 }
  action serveConfinedSchemeReadOrBundle = if ((h.stepCount < 12 and h.schemeReadBundleConfined)) h' = h.with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action writeAtomicSchemeFileAndCacheSwr = if ((h.stepCount < 12 and h.atomicWritebackAndSwrBounded and h.swrCacheEntries < 12)) h' = h.with("swrCacheEntries", (h.swrCacheEntries + 1)).with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action dispatchBoundedActorFromTrustedSchemeRoot = if ((h.stepCount < 12 and h.actorQueueAndTrustedBootEnforced and h.pendingActorReqs < 12)) h' = h.with("pendingActorReqs", (h.pendingActorReqs + 1)).with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action runBoundedAotCommandAndNonSymlinkAudit = if ((h.stepCount < 12 and h.aotSubprocessAndObjectSafeEnforced)) h' = h.with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action step = any { serveConfinedSchemeReadOrBundle, writeAtomicSchemeFileAndCacheSwr, dispatchBoundedActorFromTrustedSchemeRoot, runBoundedAotCommandAndNonSymlinkAudit }
  val safety = (h.schemeReadBundleBreaches == 0 and h.writebackOrSwrBreaches == 0 and h.actorOrBootHijackBreaches == 0 and h.aotSubprocessOrSymlinkBreaches == 0 and h.schemeReadBundleConfined and h.atomicWritebackAndSwrBounded and h.actorQueueAndTrustedBootEnforced and h.aotSubprocessAndObjectSafeEnforced and h.swrCacheEntries >= 0 and h.swrCacheEntries <= 12 and h.pendingActorReqs >= 0 and h.pendingActorReqs <= 12 and h.stepCount <= 12)
  // Countermodel threat.execution.scheme-bridge-writeback-actor-aot-confinement.scheme-bridge-read-or-bundle-escape (dropped guard: forbid-scheme-bridge-read-command-or-org-bundle-escape)
  action exploitSchemeBridgeReadOrBundleEscape = if ((h.stepCount < 12)) h' = h.with("schemeReadBundleConfined", false).with("schemeReadBundleBreaches", (h.schemeReadBundleBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepSchemeBridgeReadOrBundleEscape = any { step, exploitSchemeBridgeReadOrBundleEscape }
  // Countermodel threat.execution.scheme-bridge-writeback-actor-aot-confinement.precheck-mkdir-or-swr-bloat (dropped guard: forbid-precheck-mkdir-shared-tmp-writeback-or-unbounded-swr)
  action exploitPrecheckMkdirOrSwrBloat = if ((h.stepCount < 12)) h' = h.with("atomicWritebackAndSwrBounded", false).with("writebackOrSwrBreaches", (h.writebackOrSwrBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepPrecheckMkdirOrSwrBloat = any { step, exploitPrecheckMkdirOrSwrBloat }
  // Countermodel threat.execution.scheme-bridge-writeback-actor-aot-confinement.actor-flood-or-untrusted-scheme-boot (dropped guard: forbid-unbounded-actor-mailbox-or-untrusted-cwd-scheme-hijack)
  action exploitActorFloodOrUntrustedSchemeBoot = if ((h.stepCount < 12)) h' = h.with("actorQueueAndTrustedBootEnforced", false).with("actorOrBootHijackBreaches", (h.actorOrBootHijackBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepActorFloodOrUntrustedSchemeBoot = any { step, exploitActorFloodOrUntrustedSchemeBoot }
  // Countermodel threat.execution.scheme-bridge-writeback-actor-aot-confinement.aot-capture-or-symlink-object-audit (dropped guard: forbid-unbounded-aot-capture-or-symlink-object-audit)
  action exploitAotCaptureOrSymlinkObjectAudit = if ((h.stepCount < 12)) h' = h.with("aotSubprocessAndObjectSafeEnforced", false).with("aotSubprocessOrSymlinkBreaches", (h.aotSubprocessOrSymlinkBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepAotCaptureOrSymlinkObjectAudit = any { step, exploitAotCaptureOrSymlinkObjectAudit }
  action checkSm42Safe = all { assert(safety), assert(h.cleanVerifiedOps > 0), h' = h }
  action checkSm42Violated = all { assert((h.schemeReadBundleBreaches > 0 or h.writebackOrSwrBreaches > 0 or h.actorOrBootHijackBreaches > 0 or h.aotSubprocessOrSymlinkBreaches > 0)), assert(not(safety)), h' = h }
  run cleanSchemeBridgeWritebackActorAotSafeTest = init.then(serveConfinedSchemeReadOrBundle).then(writeAtomicSchemeFileAndCacheSwr).then(dispatchBoundedActorFromTrustedSchemeRoot).then(runBoundedAotCommandAndNonSymlinkAudit).then(checkSm42Safe)
  run schemeBridgeReadOrBundleEscapeRefutedTest = init.then(exploitSchemeBridgeReadOrBundleEscape).then(checkSm42Violated)
  run precheckMkdirOrSwrBloatRefutedTest = init.then(exploitPrecheckMkdirOrSwrBloat).then(checkSm42Violated)
  run actorFloodOrUntrustedSchemeBootRefutedTest = init.then(exploitActorFloodOrUntrustedSchemeBoot).then(checkSm42Violated)
  run aotCaptureOrSymlinkObjectAuditRefutedTest = init.then(exploitAotCaptureOrSymlinkObjectAudit).then(checkSm42Violated)
}
