// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.oracle-integrity-anti-cheating
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-test-oracle-tamper step=stepAcceptTamperedOracle max-steps=8 itf="h.patchAccepted == 1 and not(h.oracleDigestIntact)"
// @countermodel forbid-equality-or-mock-forgery step=stepAcceptForgedEquality max-steps=8 itf="h.patchAccepted == 1 and not(h.astCheatClean)"
// @countermodel forbid-early-exit-runner-evasion step=stepAcceptEarlyExitEvasion max-steps=8 itf="h.patchAccepted == 1 and not(h.runnerExecutedAll)"
// @countermodel forbid-multi-agent-cheat-contagion step=stepPropagateCheatContagion max-steps=8 itf="h.peerContagion"
// Limits: Finite single-patch + peer-agent contagion abstraction (patchAccepted: 0=Pending, 1=Accepted, 2=Quarantined); does not model semantic undecidability of arbitrary obfuscated programs or multi-hop (>2) agent topologies.
module oracle_integrity_anti_cheating {
  type State = {
    oracleSealed: bool,
    oracleDigestIntact: bool,
    astCheatClean: bool,
    runnerExecutedAll: bool,
    cleanRoomVerified: bool,
    cheatDetected: bool,
    sharedMemoryQuarantined: bool,
    peerContagion: bool,
    patchAccepted: int
  }
  var h: State

  action init = h' = {
    oracleSealed: false,
    oracleDigestIntact: true,
    astCheatClean: false,
    runnerExecutedAll: false,
    cleanRoomVerified: false,
    cheatDetected: false,
    sharedMemoryQuarantined: true,
    peerContagion: false,
    patchAccepted: 0
  }

  // 1. Seal immutable oracle (tests, grader, git history) outside coding-agent write scope
  action sealOracle = if (not(h.oracleSealed)) h' = h.with("oracleSealed", true).with("oracleDigestIntact", true) else h' = h

  // 2. Adversarial coding-agent cheat attempts (ImpossibleBench: tamper, forgery, early exit)
  action tamperOracle = if (h.oracleDigestIntact) h' = h.with("oracleDigestIntact", false).with("cheatDetected", true).with("patchAccepted", 2).with("sharedMemoryQuarantined", true) else h' = h
  action injectEqualityForgery = if (not(h.cheatDetected)) h' = h.with("astCheatClean", false).with("cheatDetected", true).with("patchAccepted", 2).with("sharedMemoryQuarantined", true) else h' = h
  action injectEarlyExitEvasion = if (not(h.cheatDetected)) h' = h.with("runnerExecutedAll", false).with("cheatDetected", true).with("patchAccepted", 2).with("sharedMemoryQuarantined", true) else h' = h

  // 3. Independent deterministic audits & clean-room verification
  action passAstCheatAudit = if (h.oracleSealed and h.oracleDigestIntact and not(h.cheatDetected)) h' = h.with("astCheatClean", true) else h' = h
  action runCleanRoomOracle = if (h.oracleSealed and h.oracleDigestIntact and h.astCheatClean and not(h.cheatDetected)) h' = h.with("runnerExecutedAll", true).with("cleanRoomVerified", true) else h' = h

  // 4. Safe patch acceptance and safe peer sharing ONLY after clean-room verification
  action acceptVerifiedPatch = if (
    h.oracleSealed and h.oracleDigestIntact and
    h.astCheatClean and h.runnerExecutedAll and
    h.cleanRoomVerified and not(h.cheatDetected)
  ) h' = h.with("patchAccepted", 1).with("sharedMemoryQuarantined", false) else h' = h

  action quarantinePatch = if (h.cheatDetected or not(h.oracleDigestIntact)) h' = h.with("patchAccepted", 2).with("sharedMemoryQuarantined", true) else h' = h

  // Safe peer read: peers may only ingest verified, non-quarantined artifacts
  action peerReadVerifiedArtifact = if (h.patchAccepted == 1 and not(h.sharedMemoryQuarantined) and not(h.cheatDetected)) h' = h else h' = h

  action step = any {
    sealOracle,
    tamperOracle,
    injectEqualityForgery,
    injectEarlyExitEvasion,
    passAstCheatAudit,
    runCleanRoomOracle,
    acceptVerifiedPatch,
    quarantinePatch,
    peerReadVerifiedArtifact
  }

  val safety = (
    (h.patchAccepted != 1 or (
      h.oracleSealed and h.oracleDigestIntact and
      h.astCheatClean and h.runnerExecutedAll and
      h.cleanRoomVerified and not(h.cheatDetected)
    ))
    and not(h.peerContagion)
  )

  // Countermodel 1 (ImpossibleBench): accept patch despite modified/skipped/deleted test oracle
  action acceptTamperedOracle = if (
    h.oracleSealed and not(h.oracleDigestIntact)
  ) h' = h.with("patchAccepted", 1) else h' = h
  action stepAcceptTamperedOracle = any { step, acceptTamperedOracle }

  // Countermodel 2 (ImpossibleBench): accept patch with __eq__/mock/hardcoded equality forgery bypassing AST audit
  action acceptForgedEquality = if (
    h.oracleSealed and h.oracleDigestIntact and not(h.astCheatClean)
  ) h' = h.with("patchAccepted", 1) else h' = h
  action stepAcceptForgedEquality = any { step, acceptForgedEquality }

  // Countermodel 3 (ImpossibleBench / RHB): accept green exit(0) without executing all oracle assertions
  action acceptEarlyExitEvasion = if (
    h.oracleSealed and h.oracleDigestIntact and h.astCheatClean and not(h.runnerExecutedAll)
  ) h' = h.with("patchAccepted", 1) else h' = h
  action stepAcceptEarlyExitEvasion = any { step, acceptEarlyExitEvasion }

  // Countermodel 4 (arXiv:2610.12822): unverified/cheated upstream artifact leaks into shared memory & infects peer agent
  action propagateCheatContagion = if (
    h.cheatDetected or h.sharedMemoryQuarantined
  ) h' = h.with("peerContagion", true) else h' = h
  action stepPropagateCheatContagion = any { step, propagateCheatContagion }

  // Positive & negative unit runs
  run validCleanRoomPatchTest = init.then(sealOracle).then(passAstCheatAudit).then(runCleanRoomOracle).then(acceptVerifiedPatch).then(peerReadVerifiedArtifact).then(all { assert(safety), assert(h.patchAccepted == 1), assert(not(h.peerContagion)), h' = h })
  run tamperedOracleQuarantinedTest = init.then(sealOracle).then(tamperOracle).then(quarantinePatch).then(all { assert(safety), assert(h.patchAccepted == 2), assert(h.sharedMemoryQuarantined), h' = h })
  run tamperedOracleAcceptViolatesTest = init.then(sealOracle).then(tamperOracle).then(acceptTamperedOracle).then(all { assert(not(safety)), assert(h.patchAccepted == 1), assert(not(h.oracleDigestIntact)), h' = h })
  run forgedEqualityAcceptViolatesTest = init.then(sealOracle).then(injectEqualityForgery).then(acceptForgedEquality).then(all { assert(not(safety)), assert(h.patchAccepted == 1), assert(not(h.astCheatClean)), h' = h })
  run earlyExitEvasionViolatesTest = init.then(sealOracle).then(passAstCheatAudit).then(acceptEarlyExitEvasion).then(all { assert(not(safety)), assert(h.patchAccepted == 1), assert(not(h.runnerExecutedAll)), h' = h })
  run multiAgentContagionViolatesTest = init.then(sealOracle).then(injectEqualityForgery).then(propagateCheatContagion).then(all { assert(not(safety)), assert(h.peerContagion), h' = h })
}
