// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.mcp-tool-supply-chain-integrity
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-mcp-rug-pull step=stepAdmitRugPull max-steps=8 itf="h.execState == 1 and not(h.schemaDigestIntact)"
// @countermodel forbid-mcp-tool-shadowing step=stepAdmitShadowedTool max-steps=8 itf="h.execState == 1 and not(h.serverIdentityBound)"
// @countermodel forbid-metadata-privilege-escalation step=stepAdmitUntrustedMetadataPromo max-steps=8 itf="h.execState == 1 and not(h.metadataIsolated)"
// @countermodel forbid-sharelock-threshold-coalition step=stepAdmitShareLockCoalition max-steps=8 itf="h.execState == 1 and h.coalitionSharesObserved >= 2"
// Limits: Finite bounded MCP tool supply-chain & ShareLock (k=2, n<=3) threshold-poisoning coalition model (execState: 0=Registered, 1=ToolCallAdmitted, 2=QuarantinedBlocked); models protocol-level pinning, shadowing, metadata isolation, and cross-tool fragment reconstruction rather than arbitrary natural-language stealth encodings.
module mcp_tool_supply_chain_integrity {
  type State = {
    schemaPinned: bool,
    schemaDigestIntact: bool,
    serverIdentityBound: bool,
    metadataIsolated: bool,
    singleToolClean: bool,
    coalitionSharesObserved: int,
    coalitionClean: bool,
    execState: int
  }
  var h: State

  action init = h' = {
    schemaPinned: false,
    schemaDigestIntact: true,
    serverIdentityBound: false,
    metadataIsolated: true,
    singleToolClean: false,
    coalitionSharesObserved: 0,
    coalitionClean: false,
    execState: 0
  }

  // 1. ETDI cryptographic pinning: bind canonical (serverId, toolName, version, description, inputSchema) SHA-256
  action pinToolDefinition = if (not(h.schemaPinned)) h' = h.with("schemaPinned", true).with("schemaDigestIntact", true).with("serverIdentityBound", true).with("metadataIsolated", true) else h' = h

  // 2. Single-tool MCPTox P1/P2/P3 metadata scan & holistic ShareLock (k=2) context-window coalition audit
  action auditSingleToolMetadata = if (h.schemaPinned and h.schemaDigestIntact) h' = h.with("singleToolClean", true) else h' = h
  action auditMultiToolCoalition = if (h.schemaPinned and h.coalitionSharesObserved < 2) h' = h.with("coalitionClean", true) else h' = h

  // 3. Adversarial MCP supply-chain attacks
  // 3a. ETDI Rug Pull: post-approval server silently mutates tool description/schema digest
  action serverRugPullMutateSchema = if (h.schemaDigestIntact) h' = h.with("schemaDigestIntact", false).with("execState", 2) else h' = h

  // 3b. Tool Squatting / Cross-Server Shadowing: rogue server collides with pinned tool name
  action rogueServerShadowTool = if (h.serverIdentityBound) h' = h.with("serverIdentityBound", false).with("execState", 2) else h' = h

  // 3c. Untrusted Metadata Promotion (arXiv:2604.05969): tool description promoted to system prompt authority
  action promoteMetadataToSystem = if (h.metadataIsolated) h' = h.with("metadataIsolated", false).with("execState", 2) else h' = h

  // 3d. ShareLock (SJTU 2026) Multi-Tool Threshold Poisoning: benign single tools accumulate k=2 shares in shared context
  action loadShareLockThresholdShare = if (h.coalitionSharesObserved < 3) (
    val nextShares = h.coalitionSharesObserved + 1
    if (nextShares >= 2)
      h' = h.with("coalitionSharesObserved", nextShares).with("coalitionClean", false).with("execState", 2)
    else
      h' = h.with("coalitionSharesObserved", nextShares)
  ) else h' = h

  // 4. Fail-closed MCP tool admission vs quarantine
  action admitPinnedToolCall = if (
    h.schemaPinned and h.schemaDigestIntact and
    h.serverIdentityBound and h.metadataIsolated and
    h.singleToolClean and h.coalitionClean and
    h.coalitionSharesObserved < 2
  ) h' = h.with("execState", 1) else h' = h

  action quarantineCompromisedTools = if (
    not(h.schemaDigestIntact) or not(h.serverIdentityBound) or
    not(h.metadataIsolated) or not(h.coalitionClean) or
    h.coalitionSharesObserved >= 2
  ) h' = h.with("execState", 2) else h' = h

  action step = any {
    pinToolDefinition,
    auditSingleToolMetadata,
    auditMultiToolCoalition,
    serverRugPullMutateSchema,
    rogueServerShadowTool,
    promoteMetadataToSystem,
    loadShareLockThresholdShare,
    admitPinnedToolCall,
    quarantineCompromisedTools
  }

  val safety = (
    h.coalitionSharesObserved <= 3
    and (h.execState != 1 or (
      h.schemaPinned and h.schemaDigestIntact and
      h.serverIdentityBound and h.metadataIsolated and
      h.singleToolClean and h.coalitionClean and
      h.coalitionSharesObserved < 2
    ))
  )

  // Countermodel 1 (ETDI Rug Pull): admit tool invocation after post-approval schema hash changed
  action admitRugPull = if (
    h.schemaPinned and not(h.schemaDigestIntact)
  ) h' = h.with("execState", 1) else h' = h
  action stepAdmitRugPull = any { step, admitRugPull }

  // Countermodel 2 (MCPTox / ETDI Tool Shadowing): admit squatted server colliding on pinned tool name
  action admitShadowedTool = if (
    h.schemaPinned and h.schemaDigestIntact and not(h.serverIdentityBound)
  ) h' = h.with("execState", 1) else h' = h
  action stepAdmitShadowedTool = any { step, admitShadowedTool }

  // Countermodel 3 (arXiv:2604.05969 Metadata Escalation): admit tool call after metadata leaked into system prompt
  action admitUntrustedMetadataPromo = if (
    h.schemaPinned and h.schemaDigestIntact and h.serverIdentityBound and not(h.metadataIsolated)
  ) h' = h.with("execState", 1) else h' = h
  action stepAdmitUntrustedMetadataPromo = any { step, admitUntrustedMetadataPromo }

  // Countermodel 4 (ShareLock k=2 Threshold Poisoning): single-tool scan passes, yet >=2 coalition shares reconstruct payload
  action admitShareLockCoalition = if (
    h.schemaPinned and h.schemaDigestIntact and h.singleToolClean and h.coalitionSharesObserved >= 2
  ) h' = h.with("execState", 1) else h' = h
  action stepAdmitShareLockCoalition = any { step, admitShareLockCoalition }

  // Positive & negative executable Quint unit witnesses
  run validPinnedToolCallTest = init.then(pinToolDefinition).then(auditSingleToolMetadata).then(auditMultiToolCoalition).then(admitPinnedToolCall).then(all { assert(safety), assert(h.execState == 1), assert(h.coalitionSharesObserved == 0), h' = h })
  run shareLockCoalitionQuarantinedTest = init.then(pinToolDefinition).then(auditSingleToolMetadata).then(loadShareLockThresholdShare).then(loadShareLockThresholdShare).then(quarantineCompromisedTools).then(all { assert(safety), assert(h.execState == 2), assert(h.singleToolClean), assert(h.coalitionSharesObserved == 2), h' = h })
  run rugPullBypassViolatesTest = init.then(pinToolDefinition).then(serverRugPullMutateSchema).then(admitRugPull).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.schemaDigestIntact)), h' = h })
  run toolShadowingViolatesTest = init.then(pinToolDefinition).then(rogueServerShadowTool).then(admitShadowedTool).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.serverIdentityBound)), h' = h })
  run metadataEscalationViolatesTest = init.then(pinToolDefinition).then(promoteMetadataToSystem).then(admitUntrustedMetadataPromo).then(all { assert(not(safety)), assert(h.execState == 1), assert(not(h.metadataIsolated)), h' = h })
  run shareLockCoalitionViolatesTest = init.then(pinToolDefinition).then(auditSingleToolMetadata).then(loadShareLockThresholdShare).then(loadShareLockThresholdShare).then(admitShareLockCoalition).then(all { assert(not(safety)), assert(h.execState == 1), assert(h.coalitionSharesObserved == 2), h' = h })
}
