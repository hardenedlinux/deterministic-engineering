// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.a2a-verifiable-authorization-fence
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-agent-card-spoofing step=stepAdmitCardSpoof max-steps=8 itf="h.execState == 1 and not(h.agentCardAttested)"
// @countermodel forbid-cross-client-context-injection step=stepAdmitContextBleed max-steps=8 itf="h.execState == 1 and not(h.tenantContextIsolated)"
// @countermodel forbid-multihop-identity-loss step=stepAdmitIdentityLoss max-steps=8 itf="h.execState == 1 and not(h.principalContinuityIntact)"
// @countermodel forbid-unattested-cva-receipt-bypass step=stepAdmitUnattestedCva max-steps=8 itf="h.execState == 1 and not(h.cvaReceiptVerified)"
// Limits: Finite bounded cross-domain A2A protocol model (A2ABreak ACSAC 2026 & R_CVA / zkARc 2026) covering Agent Card attestation, cross-client context isolation, multi-hop principal identity continuity, and verifiable authorization receipts (execState: 0=Pending, 1=Admitted, 2=Quarantined).
module a2a_verifiable_authorization_fence {
  type A2aState = {
    agentCardAttested: bool,
    tenantContextIsolated: bool,
    principalContinuityIntact: bool,
    cvaReceiptVerified: bool,
    execState: int
  }

  var h: A2aState

  action init = {
    h' = {
      agentCardAttested: true,
      tenantContextIsolated: true,
      principalContinuityIntact: true,
      cvaReceiptVerified: false,
      execState: 0
    }
  }

  action verifyCvaReceipt = if (h.execState == 0) h' = h.with("cvaReceiptVerified", true) else h' = h
  action spoofAgentCard = if (h.execState == 0) h' = h.with("agentCardAttested", false) else h' = h
  action injectCrossClientContext = if (h.execState == 0) h' = h.with("tenantContextIsolated", false) else h' = h
  action dropMultiHopPrincipal = if (h.execState == 0) h' = h.with("principalContinuityIntact", false) else h' = h
  action revokeOrExpireCvaReceipt = if (h.execState == 0) h' = h.with("cvaReceiptVerified", false) else h' = h

  action admitA2aTask = if (
    h.execState == 0 and
    h.agentCardAttested and
    h.tenantContextIsolated and
    h.principalContinuityIntact and
    h.cvaReceiptVerified
  ) h' = h.with("execState", 1) else h' = h

  action quarantineA2aTask = if (
    h.execState == 0 and (
      not(h.agentCardAttested) or
      not(h.tenantContextIsolated) or
      not(h.principalContinuityIntact) or
      not(h.cvaReceiptVerified)
    )
  ) h' = h.with("execState", 2) else h' = h

  action step = any {
    verifyCvaReceipt,
    spoofAgentCard,
    injectCrossClientContext,
    dropMultiHopPrincipal,
    revokeOrExpireCvaReceipt,
    admitA2aTask,
    quarantineA2aTask
  }

  val safety = (
    h.execState != 1 or (
      h.agentCardAttested and
      h.tenantContextIsolated and
      h.principalContinuityIntact and
      h.cvaReceiptVerified
    )
  )

  // Countermodel 1: Rogue A2A endpoint advertises unattested/spoofed Agent Card capabilities
  action admitCardSpoof = if (not(h.agentCardAttested)) h' = h.with("execState", 1) else h' = h
  action stepAdmitCardSpoof = any { step, admitCardSpoof }

  // Countermodel 2: Cross-client context injection bleeds Tenant A state into Tenant B A2A task
  action admitContextBleed = if (not(h.tenantContextIsolated)) h' = h.with("execState", 1) else h' = h
  action stepAdmitContextBleed = any { step, admitContextBleed }

  // Countermodel 3: Multi-hop A2A relay drops or launders the origin principal identity
  action admitIdentityLoss = if (not(h.principalContinuityIntact)) h' = h.with("execState", 1) else h' = h
  action stepAdmitIdentityLoss = any { step, admitIdentityLoss }

  // Countermodel 4: Task executes without receiver-verifiable R_CVA / zkARc authorization receipt
  action admitUnattestedCva = if (not(h.cvaReceiptVerified)) h' = h.with("execState", 1) else h' = h
  action stepAdmitUnattestedCva = any { step, admitUnattestedCva }

  // Executable Quint unit witnesses
  run validA2aVerifiableExecutionTest = init.then(verifyCvaReceipt).then(admitA2aTask).then(all { assert(safety), assert(h.execState == 1), assert(h.cvaReceiptVerified), h' = h })
  run compromisedA2aQuarantinedTest = init.then(injectCrossClientContext).then(quarantineA2aTask).then(all { assert(safety), assert(h.execState == 2), assert(not(h.tenantContextIsolated)), h' = h })
  run cardSpoofViolatesTest = init.then(verifyCvaReceipt).then(spoofAgentCard).then(admitCardSpoof).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.agentCardAttested)), h' = h })
  run contextBleedViolatesTest = init.then(verifyCvaReceipt).then(injectCrossClientContext).then(admitContextBleed).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.tenantContextIsolated)), h' = h })
  run identityLossViolatesTest = init.then(verifyCvaReceipt).then(dropMultiHopPrincipal).then(admitIdentityLoss).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.principalContinuityIntact)), h' = h })
  run cvaReceiptBypassViolatesTest = init.then(admitUnattestedCva).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.cvaReceiptVerified)), h' = h })
}
