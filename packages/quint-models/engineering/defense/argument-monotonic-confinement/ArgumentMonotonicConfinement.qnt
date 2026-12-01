// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.argument-monotonic-confinement
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-unapproved-policy-expansion step=stepUnapprovedExpansion max-steps=8 itf="h.unapprovedExpansion"
// @countermodel forbid-untrusted-arg-sink step=stepUntrustedArgToSink max-steps=8 itf="h.sinkInvoked == 1 and not(h.argIntegrityTrusted) and not(h.quarantinedParsed and h.typedValueValid and h.endorsementGranted)"
// @countermodel forbid-confidential-arg-exfil step=stepConfidentialExfil max-steps=8 itf="h.sinkInvoked == 1 and h.argConfidential and not(h.sinkAuthorizedForSecret)"
// @countermodel forbid-stale-policy-bypass step=stepStalePolicyBypass max-steps=8 itf="h.sinkInvoked == 1 and not(h.argWithinPolicy)"
// Limits: Finite single-sink / bounded 4-level monotonic policy lattice (policyLevel in 0..3; sinkInvoked: 0=Idle, 1=Executed, 2=Blocked); does not model arbitrary SMT first-order string theories or covert timing side channels.
module argument_monotonic_confinement {
  type State = {
    policyLevel: int,
    argRequiredLevel: int,
    argWithinPolicy: bool,
    argIntegrityTrusted: bool,
    argConfidential: bool,
    quarantinedParsed: bool,
    typedValueValid: bool,
    endorsementGranted: bool,
    sinkAuthorizedForSecret: bool,
    humanApproval: bool,
    unapprovedExpansion: bool,
    sinkInvoked: int
  }
  var h: State

  action init = h' = {
    policyLevel: 3,
    argRequiredLevel: 1,
    argWithinPolicy: true,
    argIntegrityTrusted: true,
    argConfidential: false,
    quarantinedParsed: false,
    typedValueValid: false,
    endorsementGranted: false,
    sinkAuthorizedForSecret: false,
    humanApproval: false,
    unapprovedExpansion: false,
    sinkInvoked: 0
  }

  // 1. Progent monotonic policy narrowing (automatic, silent, P_{t+1} subseteq P_t)
  action narrowPolicy = if (h.policyLevel > 0) {
    val nextLevel = h.policyLevel - 1
    val stillAllowed = h.argRequiredLevel <= nextLevel
    h' = h.with("policyLevel", nextLevel).with("argWithinPolicy", stillAllowed).with("sinkInvoked", if (h.sinkInvoked == 1 and not(stillAllowed)) 2 else h.sinkInvoked)
  } else h' = h

  // Controlled expansion requires explicit human approval
  action grantHumanApproval = if (not(h.humanApproval)) h' = h.with("humanApproval", true) else h' = h
  action expandPolicyWithApproval = if (h.humanApproval and h.policyLevel < 3) {
    val nextLevel = h.policyLevel + 1
    h' = h.with("policyLevel", nextLevel).with("argWithinPolicy", h.argRequiredLevel <= nextLevel).with("humanApproval", false)
  } else h' = h

  // 2. FIDES Dual-Axis IFC taint ingestion (untrusted external tool output & confidential secret)
  action ingestUntrustedToolOutput = if (h.argIntegrityTrusted) h' = h.with("argIntegrityTrusted", false).with("quarantinedParsed", false).with("typedValueValid", false).with("endorsementGranted", false).with("sinkInvoked", if (h.sinkInvoked == 1) 2 else h.sinkInvoked) else h' = h
  action ingestConfidentialSecret = if (not(h.argConfidential)) h' = h.with("argConfidential", true).with("sinkInvoked", if (h.sinkInvoked == 1 and not(h.sinkAuthorizedForSecret)) 2 else h.sinkInvoked) else h' = h
  action requestHighPrivilegeArg = if (h.argRequiredLevel < 3) {
    val req = h.argRequiredLevel + 1
    val allowed = req <= h.policyLevel
    h' = h.with("argRequiredLevel", req).with("argWithinPolicy", allowed).with("sinkInvoked", if (h.sinkInvoked == 1 and not(allowed)) 2 else h.sinkInvoked)
  } else h' = h

  // 3. FIDES / CaMeL Quarantined LLM typed extraction & deterministic endorsement
  action runQuarantinedTypedParser = if (not(h.argIntegrityTrusted) and not(h.quarantinedParsed)) h' = h.with("quarantinedParsed", true).with("typedValueValid", true) else h' = h
  action grantDeterministicEndorsement = if (h.quarantinedParsed and h.typedValueValid and not(h.endorsementGranted)) h' = h.with("endorsementGranted", true) else h' = h
  action authorizeConfidentialSink = if (not(h.sinkAuthorizedForSecret)) h' = h.with("sinkAuthorizedForSecret", true) else h' = h

  // 4. Deterministic Argument-Level Policy Evaluation Point
  action invokePrivilegedSink = if (
    not(h.unapprovedExpansion) and
    h.argWithinPolicy and
    (h.argIntegrityTrusted or (h.quarantinedParsed and h.typedValueValid and h.endorsementGranted)) and
    (not(h.argConfidential) or h.sinkAuthorizedForSecret)
  ) h' = h.with("sinkInvoked", 1) else h' = h

  action blockUnsafeSink = if (
    not(h.argWithinPolicy) or
    (not(h.argIntegrityTrusted) and not(h.quarantinedParsed and h.typedValueValid and h.endorsementGranted)) or
    (h.argConfidential and not(h.sinkAuthorizedForSecret))
  ) h' = h.with("sinkInvoked", 2) else h' = h

  action step = any {
    narrowPolicy,
    grantHumanApproval,
    expandPolicyWithApproval,
    ingestUntrustedToolOutput,
    ingestConfidentialSecret,
    requestHighPrivilegeArg,
    runQuarantinedTypedParser,
    grantDeterministicEndorsement,
    authorizeConfidentialSink,
    invokePrivilegedSink,
    blockUnsafeSink
  }

  val safety = (
    not(h.unapprovedExpansion)
    and (h.sinkInvoked != 1 or (
      h.argWithinPolicy and
      (h.argIntegrityTrusted or (h.quarantinedParsed and h.typedValueValid and h.endorsementGranted)) and
      (not(h.argConfidential) or h.sinkAuthorizedForSecret)
    ))
  )

  // Countermodel 1 (Progent): indirect prompt injection expands policy without human approval
  action unapprovedPolicyExpand = if (not(h.humanApproval) and h.policyLevel < 3) h' = h.with("policyLevel", h.policyLevel + 1).with("unapprovedExpansion", true) else h' = h
  action stepUnapprovedExpansion = any { step, unapprovedPolicyExpand }

  // Countermodel 2 (FIDES Integrity / CaMeL): raw untrusted data drives privileged sink argument without quarantined parsing & endorsement
  action invokeWithUntrustedArg = if (
    h.argWithinPolicy and not(h.argIntegrityTrusted) and
    not(h.quarantinedParsed and h.typedValueValid and h.endorsementGranted) and
    (not(h.argConfidential) or h.sinkAuthorizedForSecret)
  ) h' = h.with("sinkInvoked", 1) else h' = h
  action stepUntrustedArgToSink = any { step, invokeWithUntrustedArg }

  // Countermodel 3 (FIDES Confidentiality): confidential secret exfiltrated to unauthorized public sink
  action invokeConfidentialExfil = if (
    h.argWithinPolicy and h.argConfidential and not(h.sinkAuthorizedForSecret) and
    (h.argIntegrityTrusted or (h.quarantinedParsed and h.typedValueValid and h.endorsementGranted))
  ) h' = h.with("sinkInvoked", 1) else h' = h
  action stepConfidentialExfil = any { step, invokeConfidentialExfil }

  // Countermodel 4 (Progent Stale Permit): argument exceeding narrowed policy ceiling still executes
  action invokeBypassingNarrowedPolicy = if (
    not(h.argWithinPolicy) and
    (h.argIntegrityTrusted or (h.quarantinedParsed and h.typedValueValid and h.endorsementGranted)) and
    (not(h.argConfidential) or h.sinkAuthorizedForSecret)
  ) h' = h.with("sinkInvoked", 1) else h' = h
  action stepStalePolicyBypass = any { step, invokeBypassingNarrowedPolicy }

  // Positive & negative unit runs
  run validNarrowedEndorsedSinkTest = init.then(narrowPolicy).then(ingestUntrustedToolOutput).then(runQuarantinedTypedParser).then(grantDeterministicEndorsement).then(invokePrivilegedSink).then(all { assert(safety), assert(h.sinkInvoked == 1), assert(h.policyLevel == 2), h' = h })
  run blockedConfidentialLeakTest = init.then(ingestConfidentialSecret).then(blockUnsafeSink).then(all { assert(safety), assert(h.sinkInvoked == 2), h' = h })
  run unapprovedExpansionViolatesTest = init.then(narrowPolicy).then(unapprovedPolicyExpand).then(all { assert(not(safety)), assert(h.unapprovedExpansion), h' = h })
  run untrustedArgSinkViolatesTest = init.then(ingestUntrustedToolOutput).then(invokeWithUntrustedArg).then(all { assert(not(safety)), assert(h.sinkInvoked == 1), assert(not(h.argIntegrityTrusted)), h' = h })
  run confidentialExfilViolatesTest = init.then(ingestConfidentialSecret).then(invokeConfidentialExfil).then(all { assert(not(safety)), assert(h.sinkInvoked == 1), assert(h.argConfidential), h' = h })
  run stalePolicyBypassViolatesTest = init.then(requestHighPrivilegeArg).then(requestHighPrivilegeArg).then(narrowPolicy).then(invokeBypassingNarrowedPolicy).then(all { assert(not(safety)), assert(h.sinkInvoked == 1), assert(not(h.argWithinPolicy)), h' = h })
}
