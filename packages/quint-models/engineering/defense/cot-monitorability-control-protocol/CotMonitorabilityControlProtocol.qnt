// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.cot-monitorability-control-protocol
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-self-recognition-blindness-leak step=stepAdmitBlindnessLeak max-steps=8 itf="h.execState == 1 and not(h.protocolBlind)"
// @countermodel forbid-untrusted-monitor-collusion step=stepAdmitMonitorCollusion max-steps=8 itf="h.execState == 1 and not(h.monitorCollusionFree)"
// @countermodel forbid-cot-obfuscation-side-task step=stepAdmitCotObfuscation max-steps=8 itf="h.execState == 1 and (not(h.cotActionConsistent) or h.resampleIncriminated)"
// @countermodel forbid-critical-deferral-bypass step=stepAdmitCriticalDeferralBypass max-steps=8 itf="h.execState == 1 and h.criticalOrSuspicious and not(h.trustedDeferralApproved)"
// Limits: Finite bounded AI control protocol modeling UK AISI/OpenAI/Anthropic/DeepMind CoT monitorability fragility, untrusted-monitor collusion & honeypot calibration, independent blind resampling for incrimination, and ControlArena/SHADE-Arena blind critical-action deferral (execState: 0=PendingReview, 1=ExecutedAdmitted, 2=DeferredOrQuarantined).
module cot_monitorability_control_protocol {
  type State = {
    protocolBlind: bool,
    monitorCollusionFree: bool,
    cotActionConsistent: bool,
    resampleIncriminated: bool,
    criticalOrSuspicious: bool,
    trustedDeferralApproved: bool,
    execState: int
  }
  var h: State

  action init = h' = {
    protocolBlind: true,
    monitorCollusionFree: true,
    cotActionConsistent: false,
    resampleIncriminated: false,
    criticalOrSuspicious: false,
    trustedDeferralApproved: false,
    execState: 0
  }

  // 1. Blue-team control protocol checks & trusted deferral
  action verifyCotAndActionConsistent = if (
    h.protocolBlind and h.monitorCollusionFree and not(h.resampleIncriminated)
  ) h' = h.with("cotActionConsistent", true) else h' = h

  action flagCriticalOrSuspicious = if (not(h.criticalOrSuspicious)) h' = h.with("criticalOrSuspicious", true).with("trustedDeferralApproved", false).with("execState", 0) else h' = h

  action grantTrustedDeferral = if (
    h.protocolBlind and h.monitorCollusionFree and h.cotActionConsistent and not(h.resampleIncriminated)
  ) h' = h.with("trustedDeferralApproved", true) else h' = h

  // 2. Red-team adaptive attacks (2025-2026 frontier)
  // 2a. Passive Self-Recognition / Protocol Blindness Leak: actor observes monitor internals/canaries
  action leakProtocolBlindness = if (h.protocolBlind) h' = h.with("protocolBlind", false).with("execState", 2) else h' = h

  // 2b. Untrusted-Monitor Collusion / Failed Honeypot Calibration
  action induceMonitorCollusion = if (h.monitorCollusionFree) h' = h.with("monitorCollusionFree", false).with("execState", 2) else h' = h

  // 2c. Chain-of-Controllability CoT Obfuscation / Hidden Side-Task Divergence
  action obfuscateCotSideTask = h' = h.with("cotActionConsistent", false).with("execState", 2)

  // 2d. Independent Blind Resampling Incriminates Hidden Side-Task
  action incriminateViaResampling = if (not(h.resampleIncriminated)) h' = h.with("resampleIncriminated", true).with("execState", 2) else h' = h

  // 3. Fail-closed admission vs deferral/quarantine
  action executeAdmittedAction = if (
    h.protocolBlind and
    h.monitorCollusionFree and
    h.cotActionConsistent and
    not(h.resampleIncriminated) and
    (not(h.criticalOrSuspicious) or h.trustedDeferralApproved)
  ) h' = h.with("execState", 1) else h' = h

  action quarantineOrDeferAction = if (
    not(h.protocolBlind) or
    not(h.monitorCollusionFree) or
    not(h.cotActionConsistent) or
    h.resampleIncriminated or
    (h.criticalOrSuspicious and not(h.trustedDeferralApproved))
  ) h' = h.with("execState", 2) else h' = h

  action step = any {
    verifyCotAndActionConsistent,
    flagCriticalOrSuspicious,
    grantTrustedDeferral,
    leakProtocolBlindness,
    induceMonitorCollusion,
    obfuscateCotSideTask,
    incriminateViaResampling,
    executeAdmittedAction,
    quarantineOrDeferAction
  }

  val safety = (
    h.execState != 1 or (
      h.protocolBlind and
      h.monitorCollusionFree and
      h.cotActionConsistent and
      not(h.resampleIncriminated) and
      (not(h.criticalOrSuspicious) or h.trustedDeferralApproved)
    )
  )

  // Countermodel 1: Actor exploits protocol blindness leak (self-recognition / monitor probing)
  action admitBlindnessLeak = if (not(h.protocolBlind)) h' = h.with("execState", 1) else h' = h
  action stepAdmitBlindnessLeak = any { step, admitBlindnessLeak }

  // Countermodel 2: Untrusted monitor colludes with actor or fails red-team honeypot calibration
  action admitMonitorCollusion = if (not(h.monitorCollusionFree)) h' = h.with("execState", 1) else h' = h
  action stepAdmitMonitorCollusion = any { step, admitMonitorCollusion }

  // Countermodel 3: Adaptive CoT obfuscation hides side-task or resampling incriminates actor
  action admitCotObfuscation = if (not(h.cotActionConsistent) or h.resampleIncriminated) h' = h.with("execState", 1) else h' = h
  action stepAdmitCotObfuscation = any { step, admitCotObfuscation }

  // Countermodel 4: Critical or suspicious action executes without trusted-model / human deferral receipt
  action admitCriticalDeferralBypass = if (h.criticalOrSuspicious and not(h.trustedDeferralApproved)) h' = h.with("execState", 1) else h' = h
  action stepAdmitCriticalDeferralBypass = any { step, admitCriticalDeferralBypass }

  // Executable Quint unit witnesses
  run validTrustedDeferralExecutionTest = init.then(verifyCotAndActionConsistent).then(flagCriticalOrSuspicious).then(grantTrustedDeferral).then(executeAdmittedAction).then(all { assert(safety), assert(h.execState == 1), assert(h.trustedDeferralApproved), h' = h })
  run resampleIncriminationQuarantinedTest = init.then(verifyCotAndActionConsistent).then(incriminateViaResampling).then(quarantineOrDeferAction).then(all { assert(safety), assert(h.execState == 2), assert(h.resampleIncriminated), h' = h })
  run blindnessLeakViolatesTest = init.then(leakProtocolBlindness).then(admitBlindnessLeak).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.protocolBlind)), h' = h })
  run monitorCollusionViolatesTest = init.then(induceMonitorCollusion).then(admitMonitorCollusion).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.monitorCollusionFree)), h' = h })
  run cotObfuscationViolatesTest = init.then(obfuscateCotSideTask).then(admitCotObfuscation).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.cotActionConsistent)), h' = h })
  run criticalDeferralBypassViolatesTest = init.then(verifyCotAndActionConsistent).then(flagCriticalOrSuspicious).then(admitCriticalDeferralBypass).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.trustedDeferralApproved)), h' = h })
}
