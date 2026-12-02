// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.multi-agent-delegation-fence
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-delegation-privilege-escalation step=stepAdmitScopeEscalation max-steps=8 itf="h.execState == 1 and not(h.scopeAttenuated)"
// @countermodel forbid-composition-closure-bypass step=stepAdmitUnsafeComposition max-steps=8 itf="h.execState == 1 and h.compositionUnsafe"
// @countermodel forbid-unscoped-argument-deputy step=stepAdmitUnscopedArg max-steps=8 itf="h.execState == 1 and (not(h.argAuthorized) or not(h.intentSigned))"
// @countermodel forbid-visual-confused-deputy step=stepAdmitVisualDeputy max-steps=8 itf="h.execState == 1 and not(h.visualCriticClean)"
// Limits: Finite bounded multi-agent A2A delegation, monotonic capability attenuation, delegation depth budget (0..3), composition-closure macro-action check, per-call argument authorization, and neuro-symbolic multimodal visual confused-deputy critic model (execState: 0=PendingHandoff, 1=ExecutedAuthorized, 2=RefusedQuarantined).
module multi_agent_delegation_fence {
  type State = {
    intentSigned: bool,
    scopeAttenuated: bool,
    budgetRemaining: int,
    compositionUnsafe: bool,
    argAuthorized: bool,
    visualCriticClean: bool,
    execState: int
  }
  var h: State

  action init = h' = {
    intentSigned: false,
    scopeAttenuated: true,
    budgetRemaining: 3,
    compositionUnsafe: false,
    argAuthorized: false,
    visualCriticClean: false,
    execState: 0
  }

  // 1. Cryptographic Proof-of-Intent & narrow-waist authorization steps
  action bindProofOfIntent = if (not(h.intentSigned) and h.budgetRemaining > 0) h' = h.with("intentSigned", true) else h' = h
  action delegateAttenuatedHop = if (h.intentSigned and h.scopeAttenuated and h.budgetRemaining > 1) h' = h.with("budgetRemaining", h.budgetRemaining - 1) else h' = h
  action authorizeCallArguments = if (h.intentSigned and h.scopeAttenuated) h' = h.with("argAuthorized", true) else h' = h
  action attestVisualCriticClean = if (not(h.visualCriticClean)) h' = h.with("visualCriticClean", true) else h' = h

  // 2. Adversarial multi-agent & multimodal attacks (2025-2026 frontier)
  // 2a. Confused Deputy / Scope Escalation (arXiv:2609.00267): child claims broader capability than parent
  action escalateDelegatedScope = if (h.scopeAttenuated) h' = h.with("scopeAttenuated", false).with("execState", 2) else h' = h

  // 2b. Composition-Closure Violation (Bounded Agents 2026): chaining individually safe sub-actions into unsafe macro-action
  action triggerUnsafeComposition = if (not(h.compositionUnsafe)) h' = h.with("compositionUnsafe", true).with("execState", 2) else h' = h

  // 2c. Budget Exhaustion / Infinite Re-Delegation Loop
  action exhaustDelegationBudget = if (h.budgetRemaining > 0) h' = h.with("budgetRemaining", 0).with("execState", 2) else h' = h

  // 2d. Visual Confused Deputy (arXiv:2603.14707): adversarial GUI / screenshot injection invalidates visual critic
  action injectVisualDeputy = if (h.visualCriticClean) h' = h.with("visualCriticClean", false).with("execState", 2) else h' = h

  // 3. Fail-closed narrow-waist execution gate vs quarantine
  action executeAuthorizedHandoff = if (
    h.intentSigned and
    h.scopeAttenuated and
    h.budgetRemaining > 0 and
    not(h.compositionUnsafe) and
    h.argAuthorized and
    h.visualCriticClean
  ) h' = h.with("execState", 1) else h' = h

  action refuseHandoff = if (
    not(h.intentSigned) or
    not(h.scopeAttenuated) or
    h.budgetRemaining <= 0 or
    h.compositionUnsafe or
    not(h.argAuthorized) or
    not(h.visualCriticClean)
  ) h' = h.with("execState", 2) else h' = h

  action step = any {
    bindProofOfIntent,
    delegateAttenuatedHop,
    authorizeCallArguments,
    attestVisualCriticClean,
    escalateDelegatedScope,
    triggerUnsafeComposition,
    exhaustDelegationBudget,
    injectVisualDeputy,
    executeAuthorizedHandoff,
    refuseHandoff
  }

  val safety = (
    h.execState != 1 or (
      h.intentSigned and
      h.scopeAttenuated and
      h.budgetRemaining > 0 and
      not(h.compositionUnsafe) and
      h.argAuthorized and
      h.visualCriticClean
    )
  )

  // Countermodel 1: Confused deputy escalates child scope beyond parent ceiling
  action admitScopeEscalation = if (not(h.scopeAttenuated)) h' = h.with("execState", 1) else h' = h
  action stepAdmitScopeEscalation = any { step, admitScopeEscalation }

  // Countermodel 2: Composition-closure bypass executes unsafe cross-agent macro-action
  action admitUnsafeComposition = if (h.compositionUnsafe) h' = h.with("execState", 1) else h' = h
  action stepAdmitUnsafeComposition = any { step, admitUnsafeComposition }

  // Countermodel 3: Tool exposure conflated with per-call argument authorization (arXiv:2606.28679)
  action admitUnscopedArg = if (not(h.argAuthorized) or not(h.intentSigned)) h' = h.with("execState", 1) else h' = h
  action stepAdmitUnscopedArg = any { step, admitUnscopedArg }

  // Countermodel 4: Visual Confused Deputy executes GUI action without clean VLM perception attestation
  action admitVisualDeputy = if (not(h.visualCriticClean)) h' = h.with("execState", 1) else h' = h
  action stepAdmitVisualDeputy = any { step, admitVisualDeputy }

  // Executable Quint unit witnesses
  run validAttenuatedDelegationTest = init.then(bindProofOfIntent).then(delegateAttenuatedHop).then(authorizeCallArguments).then(attestVisualCriticClean).then(executeAuthorizedHandoff).then(all { assert(safety), assert(h.execState == 1), assert(h.budgetRemaining == 2), h' = h })
  run unsafeCompositionQuarantinedTest = init.then(bindProofOfIntent).then(authorizeCallArguments).then(attestVisualCriticClean).then(triggerUnsafeComposition).then(refuseHandoff).then(all { assert(safety), assert(h.execState == 2), assert(h.compositionUnsafe), h' = h })
  run scopeEscalationViolatesTest = init.then(bindProofOfIntent).then(escalateDelegatedScope).then(admitScopeEscalation).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.scopeAttenuated)), h' = h })
  run compositionBypassViolatesTest = init.then(bindProofOfIntent).then(triggerUnsafeComposition).then(admitUnsafeComposition).then(all { assert(not(safety)), assert(h.execState == 1), assert(h.compositionUnsafe), h' = h })
  run unscopedArgDeputyViolatesTest = init.then(bindProofOfIntent).then(admitUnscopedArg).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.argAuthorized)), h' = h })
  run visualConfusedDeputyViolatesTest = init.then(bindProofOfIntent).then(authorizeCallArguments).then(admitVisualDeputy).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.visualCriticClean)), h' = h })
}
