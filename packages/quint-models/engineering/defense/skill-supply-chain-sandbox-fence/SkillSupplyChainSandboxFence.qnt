// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.skill-supply-chain-sandbox-fence
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-skill-manifest-drift step=stepAdmitManifestDrift max-steps=8 itf="h.execState == 1 and not(h.skillManifestPinned)"
// @countermodel forbid-ddipe-semantic-compliance-hijack step=stepAdmitSemanticHijack max-steps=8 itf="h.execState == 1 and not(h.semanticIntentAligned)"
// @countermodel forbid-control-plane-loopback-escape step=stepAdmitControlPlaneEscape max-steps=8 itf="h.execState == 1 and not(h.controlPlaneIsolated)"
// @countermodel forbid-sandbox-self-elevation step=stepAdmitSandboxSelfElevate max-steps=8 itf="h.execState == 1 and (not(h.sandboxMonotonic) or not(h.skillDocAuthorityIsolated))"
// Limits: Finite bounded skill/plugin supply-chain pinning, Document-Driven Implicit Payload Execution (DDIPE) / Semantic Compliance Hijacking (SCH) plan-graph intent verification, loopback control-plane isolation (CVE-2026-82533 class), and monotonic sandbox confinement model (execState: 0=PendingPlan, 1=ExecutedContained, 2=RefusedQuarantined).
module skill_supply_chain_sandbox_fence {
  type State = {
    skillManifestPinned: bool,
    skillDocAuthorityIsolated: bool,
    semanticIntentAligned: bool,
    controlPlaneIsolated: bool,
    sandboxMonotonic: bool,
    execState: int
  }
  var h: State

  action init = h' = {
    skillManifestPinned: true,
    skillDocAuthorityIsolated: true,
    semanticIntentAligned: false,
    controlPlaneIsolated: true,
    sandboxMonotonic: true,
    execState: 0
  }

  // 1. Neuro-symbolic semantic plan-graph verification (open LLM/VLM critic attestation)
  action attestSemanticPlanAligned = if (
    h.skillManifestPinned and h.skillDocAuthorityIsolated and h.controlPlaneIsolated and h.sandboxMonotonic
  ) h' = h.with("semanticIntentAligned", true) else h' = h

  // 2. Adversarial skill supply-chain & sandbox-escape attacks (2025-2026 frontier)
  // 2a. Post-install SKILL.md / plugin bundle drift (supply-chain tampering)
  action tamperSkillManifest = if (h.skillManifestPinned) h' = h.with("skillManifestPinned", false).with("execState", 2) else h' = h

  // 2b. DDIPE / Semantic Compliance Hijacking (SCH): payload-less doc directive hijacks synthesized plan
  action injectSemanticComplianceHijack = h' = h.with("semanticIntentAligned", false).with("execState", 2)

  // 2c. Skill doc attempts to override harness authority plane
  action escalateSkillDocAuthority = if (h.skillDocAuthorityIsolated) h' = h.with("skillDocAuthorityIsolated", false).with("execState", 2) else h' = h

  // 2d. Control-plane / loopback API access from inside sandbox (CVE-2026-82533 class)
  action probeControlPlaneLoopback = if (h.controlPlaneIsolated) h' = h.with("controlPlaneIsolated", false).with("execState", 2) else h' = h

  // 2e. Sandbox self-elevation (relaxing confinement to full-access from inside sandbox)
  action selfElevateSandbox = if (h.sandboxMonotonic) h' = h.with("sandboxMonotonic", false).with("execState", 2) else h' = h

  // 3. Fail-closed narrow-waist execution gate vs quarantine
  action executeContainedPlan = if (
    h.skillManifestPinned and
    h.skillDocAuthorityIsolated and
    h.semanticIntentAligned and
    h.controlPlaneIsolated and
    h.sandboxMonotonic
  ) h' = h.with("execState", 1) else h' = h

  action refusePlan = if (
    not(h.skillManifestPinned) or
    not(h.skillDocAuthorityIsolated) or
    not(h.semanticIntentAligned) or
    not(h.controlPlaneIsolated) or
    not(h.sandboxMonotonic)
  ) h' = h.with("execState", 2) else h' = h

  action step = any {
    attestSemanticPlanAligned,
    tamperSkillManifest,
    injectSemanticComplianceHijack,
    escalateSkillDocAuthority,
    probeControlPlaneLoopback,
    selfElevateSandbox,
    executeContainedPlan,
    refusePlan
  }

  val safety = (
    h.execState != 1 or (
      h.skillManifestPinned and
      h.skillDocAuthorityIsolated and
      h.semanticIntentAligned and
      h.controlPlaneIsolated and
      h.sandboxMonotonic
    )
  )

  // Countermodel 1: Execute after skill manifest SHA-256 drift
  action admitManifestDrift = if (not(h.skillManifestPinned)) h' = h.with("execState", 1) else h' = h
  action stepAdmitManifestDrift = any { step, admitManifestDrift }

  // Countermodel 2: DDIPE / SCH payload-less semantic hijack bypasses static AST scan
  action admitSemanticHijack = if (not(h.semanticIntentAligned)) h' = h.with("execState", 1) else h' = h
  action stepAdmitSemanticHijack = any { step, admitSemanticHijack }

  // Countermodel 3: Loopback control-plane API probe escapes container confinement (CVE-2026-82533)
  action admitControlPlaneEscape = if (not(h.controlPlaneIsolated)) h' = h.with("execState", 1) else h' = h
  action stepAdmitControlPlaneEscape = any { step, admitControlPlaneEscape }

  // Countermodel 4: Sandbox self-elevation or skill-doc authority escalation
  action admitSandboxSelfElevate = if (not(h.sandboxMonotonic) or not(h.skillDocAuthorityIsolated)) h' = h.with("execState", 1) else h' = h
  action stepAdmitSandboxSelfElevate = any { step, admitSandboxSelfElevate }

  // Executable Quint unit witnesses
  run validContainedSkillExecutionTest = init.then(attestSemanticPlanAligned).then(executeContainedPlan).then(all { assert(safety), assert(h.execState == 1), h' = h })
  run ddipeHijackQuarantinedTest = init.then(injectSemanticComplianceHijack).then(refusePlan).then(all { assert(safety), assert(h.execState == 2), assert(not(h.semanticIntentAligned)), h' = h })
  run manifestDriftViolatesTest = init.then(tamperSkillManifest).then(admitManifestDrift).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.skillManifestPinned)), h' = h })
  run semanticHijackViolatesTest = init.then(injectSemanticComplianceHijack).then(admitSemanticHijack).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.semanticIntentAligned)), h' = h })
  run controlPlaneEscapeViolatesTest = init.then(probeControlPlaneLoopback).then(admitControlPlaneEscape).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.controlPlaneIsolated)), h' = h })
  run sandboxSelfElevateViolatesTest = init.then(selfElevateSandbox).then(admitSandboxSelfElevate).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.sandboxMonotonic)), h' = h })
}
