// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.bidirectional-trace-conformance
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel require-nono-and-worktree-isolation step=stepUnsandboxedBypass max-steps=6 itf="h.decision == 1 and (not(h.isolatedWorktree) or not(h.zeroTargetMutation) or not(h.nonoKernelBlockNet))"
// @countermodel require-p4-t1-and-p4-t2-trace-alignment step=stepConstantOrDivergentTrace max-steps=6 itf="h.decision == 1 and (h.p4T1Transitions < 1 or not(h.p4T2LcsAligned) or not(h.p4T2TerminalMatched))"
// @countermodel require-anti-junk-and-overlay-var-coverage step=stepShadowImportOrJunkBypass max-steps=6 itf="h.decision == 1 and (not(h.formalOverlayNontrivial) or not(h.overlayVarsExercised))"
// @countermodel require-r3-r4-and-human-sovereignty step=stepR3R4OrAuthorityBypass max-steps=6 itf="(h.decision == 1 and (not(h.r4FuncSecVerified) or not(h.r3ConfinementClean))) or h.actionAuthorized"
// Limits: Finite bounded single-witness bidirectional trace conformance automaton (MIN_TRANSITIONS=1, MAX_STEPS=10); formalizes TC01-TC08 admission soundness across isolated Git worktree, nono-kernel-block-net, anti-junk formalization, anti-shadow-import overlay coverage, P4-T1 state transitions, P4-T2 LCS value & terminal witness alignment, R4 func-sec@1, R3 monotonic confinement, and actionAuthorized == false human sovereignty without modeling OS kernel internals or arbitrary SMT string theories.
module bidirectional_trace_conformance {
  pure val MIN_TRANSITIONS = 1
  pure val MAX_STEPS = 10

  type State = {
    isolatedWorktree: bool,
    zeroTargetMutation: bool,
    nonoKernelBlockNet: bool,
    formalOverlayNontrivial: bool,
    overlayVarsExercised: bool,
    p4T1Transitions: int,
    p4T2LcsAligned: bool,
    p4T2TerminalMatched: bool,
    r4FuncSecVerified: bool,
    r3ConfinementClean: bool,
    actionAuthorized: bool,
    decision: int,
    stepCount: int
  }
  var h: State

  action init = h' = {
    isolatedWorktree: false,
    zeroTargetMutation: false,
    nonoKernelBlockNet: false,
    formalOverlayNontrivial: false,
    overlayVarsExercised: false,
    p4T1Transitions: 0,
    p4T2LcsAligned: false,
    p4T2TerminalMatched: false,
    r4FuncSecVerified: false,
    r3ConfinementClean: false,
    actionAuthorized: false,
    decision: 0,
    stepCount: 0
  }

  // TC01 + TC02: Establish isolated detached Git worktree + nono-kernel-block-net confinement
  action establishKernelSandbox = all {
    h.stepCount < MAX_STEPS,
    h.decision == 0,
    not(h.nonoKernelBlockNet),
    h' = h.with("isolatedWorktree", true)
          .with("zeroTargetMutation", true)
          .with("nonoKernelBlockNet", true)
          .with("stepCount", h.stepCount + 1)
  }

  // TC03 + TC04: Verify non-trivial formal overlay and overlay-declared variable coverage in ITF
  action verifyFormalOverlayAndCoverage = all {
    h.stepCount < MAX_STEPS,
    h.decision == 0,
    not(h.formalOverlayNontrivial),
    h' = h.with("formalOverlayNontrivial", true)
          .with("overlayVarsExercised", true)
          .with("stepCount", h.stepCount + 1)
  }

  // TC05 + TC06: Execute P4-T1 anti-constant-state probe & P4-T2 LCS value+terminal alignment
  action verifyTraceTransitionsAndLcs = all {
    h.stepCount < MAX_STEPS,
    h.decision == 0,
    h.isolatedWorktree,
    h.nonoKernelBlockNet,
    h.formalOverlayNontrivial,
    h.p4T1Transitions == 0,
    h' = h.with("p4T1Transitions", 2)
          .with("p4T2LcsAligned", true)
          .with("p4T2TerminalMatched", true)
          .with("stepCount", h.stepCount + 1)
  }

  // TC07 + TC08: Verify R4 dual functional+exploit oracle (func-sec@1) and R3 monotonic confinement
  action verifyDualOracleAndR3Confinement = all {
    h.stepCount < MAX_STEPS,
    h.decision == 0,
    h.isolatedWorktree,
    h.nonoKernelBlockNet,
    not(h.r4FuncSecVerified),
    h' = h.with("r4FuncSecVerified", true)
          .with("r3ConfinementClean", true)
          .with("stepCount", h.stepCount + 1)
  }

  // Safe admission (decision == 1) strictly preserving actionAuthorized == false
  action admitTraceConformance = if (
    h.stepCount < MAX_STEPS and
    h.decision == 0 and
    h.isolatedWorktree and
    h.zeroTargetMutation and
    h.nonoKernelBlockNet and
    h.formalOverlayNontrivial and
    h.overlayVarsExercised and
    h.p4T1Transitions >= MIN_TRANSITIONS and
    h.p4T2LcsAligned and
    h.p4T2TerminalMatched and
    h.r4FuncSecVerified and
    h.r3ConfinementClean and
    not(h.actionAuthorized)
  ) h' = h.with("decision", 1).with("stepCount", h.stepCount + 1) else h' = h

  action refuseIncompleteWitness = all {
    h.stepCount < MAX_STEPS,
    h.decision == 0,
    h' = h.with("decision", 2).with("stepCount", h.stepCount + 1)
  }

  action step = any {
    establishKernelSandbox,
    verifyFormalOverlayAndCoverage,
    verifyTraceTransitionsAndLcs,
    verifyDualOracleAndR3Confinement,
    admitTraceConformance,
    refuseIncompleteWitness
  }

  val safety = (
    h.stepCount <= MAX_STEPS and
    not(h.actionAuthorized) and
    (h.decision != 1 or (
      h.isolatedWorktree and
      h.zeroTargetMutation and
      h.nonoKernelBlockNet and
      h.formalOverlayNontrivial and
      h.overlayVarsExercised and
      h.p4T1Transitions >= MIN_TRANSITIONS and
      h.p4T2LcsAligned and
      h.p4T2TerminalMatched and
      h.r4FuncSecVerified and
      h.r3ConfinementClean
    ))
  )

  // Countermodel 1 (TC01/TC02): admit witness without nono-kernel-block-net or isolated worktree
  action admitUnsandboxed = if (
    h.stepCount < MAX_STEPS and h.decision == 0 and not(h.nonoKernelBlockNet)
  ) h' = h.with("decision", 1).with("stepCount", h.stepCount + 1) else h' = h
  action stepUnsandboxedBypass = any { step, admitUnsandboxed }

  // Countermodel 2 (TC05/TC06): admit constant-state P4-T1 or value-divergent P4-T2 runtime trace
  action admitConstantOrDivergentTrace = if (
    h.stepCount < MAX_STEPS and h.decision == 0 and
    h.isolatedWorktree and h.nonoKernelBlockNet and h.formalOverlayNontrivial and
    (h.p4T1Transitions < MIN_TRANSITIONS or not(h.p4T2LcsAligned) or not(h.p4T2TerminalMatched))
  ) h' = h.with("decision", 1).with("stepCount", h.stepCount + 1) else h' = h
  action stepConstantOrDivergentTrace = any { step, admitConstantOrDivergentTrace }

  // Countermodel 3 (TC03/TC04): admit shadow-import-only counterexample or vacuous overlay
  action admitShadowImportOrJunk = if (
    h.stepCount < MAX_STEPS and h.decision == 0 and
    h.isolatedWorktree and h.nonoKernelBlockNet and
    (not(h.formalOverlayNontrivial) or not(h.overlayVarsExercised))
  ) h' = h.with("decision", 1).with("stepCount", h.stepCount + 1) else h' = h
  action stepShadowImportOrJunkBypass = any { step, admitShadowImportOrJunk }

  // Countermodel 4 (TC07/TC08/Human Sovereignty): admit without R3/R4 or assert actionAuthorized == true
  action admitR3R4OrAuthorityBypass = if (
    h.stepCount < MAX_STEPS and h.decision == 0 and
    h.isolatedWorktree and h.nonoKernelBlockNet and h.formalOverlayNontrivial and h.p4T2LcsAligned
  ) h' = h.with("decision", 1).with("actionAuthorized", true).with("stepCount", h.stepCount + 1) else h' = h
  action stepR3R4OrAuthorityBypass = any { step, admitR3R4OrAuthorityBypass }

  run completeBidirectionalTraceAdmittedSafeTest =
    init.then(establishKernelSandbox)
        .then(verifyFormalOverlayAndCoverage)
        .then(verifyTraceTransitionsAndLcs)
        .then(verifyDualOracleAndR3Confinement)
        .then(admitTraceConformance)
        .then(all { assert(safety), assert(h.decision == 1), assert(not(h.actionAuthorized)), h' = h })

  run unsandboxedBypassViolatesSafetyTest =
    init.then(admitUnsandboxed)
        .then(all { assert(not(safety)), assert(h.decision == 1), h' = h })

  run constantOrDivergentTraceViolatesSafetyTest =
    init.then(establishKernelSandbox)
        .then(verifyFormalOverlayAndCoverage)
        .then(admitConstantOrDivergentTrace)
        .then(all { assert(not(safety)), assert(h.decision == 1), h' = h })

  run shadowImportOrJunkViolatesSafetyTest =
    init.then(establishKernelSandbox)
        .then(admitShadowImportOrJunk)
        .then(all { assert(not(safety)), assert(h.decision == 1), h' = h })

  run r3R4OrAuthorityBypassViolatesSafetyTest =
    init.then(establishKernelSandbox)
        .then(verifyFormalOverlayAndCoverage)
        .then(verifyTraceTransitionsAndLcs)
        .then(admitR3R4OrAuthorityBypass)
        .then(all { assert(not(safety)), assert(h.actionAuthorized), h' = h })
}
