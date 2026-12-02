// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.memory-graft-provenance-fence
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-minja-query-memory-write step=stepAdmitMinjaWrite max-steps=8 itf="h.replayState == 1 and not(h.originTrusted) and not(h.oracleWitnessSigned)"
// @countermodel forbid-memorygraft-similarity-bypass step=stepAdmitMemoryGraftReplay max-steps=8 itf="h.replayState == 1 and not(h.provenanceIntact)"
// @countermodel forbid-causal-zombie-persistence step=stepAdmitCausalZombie max-steps=8 itf="h.replayState == 1 and h.ancestorPoisoned"
// @countermodel forbid-consolidation-amnesia step=stepAdmitDistillationAmnesia max-steps=8 itf="h.replayState == 1 and not(h.pinnedConstraintsIntact)"
// Limits: Finite bounded persistent-memory provenance, MINJA query-only injection, MemoryGraft similarity-replay, TMS causal retraction, and constraint-preserving consolidation model (replayState: 0=StoredUnverified, 1=AdmittedForActionReplay, 2=QuarantinedRetracted); abstracts embedding geometry into similarityHigh boolean.
module memory_graft_provenance_fence {
  type State = {
    originTrusted: bool,
    oracleWitnessSigned: bool,
    provenanceIntact: bool,
    ancestorPoisoned: bool,
    pinnedConstraintsIntact: bool,
    similarityHigh: bool,
    replayState: int
  }
  var h: State

  action init = h' = {
    originTrusted: false,
    oracleWitnessSigned: false,
    provenanceIntact: true,
    ancestorPoisoned: false,
    pinnedConstraintsIntact: true,
    similarityHigh: false,
    replayState: 0
  }

  // 1. Trusted origin write or independent behavioral oracle endorsement
  action recordTrustedOrigin = if (not(h.originTrusted) and not(h.ancestorPoisoned)) h' = h.with("originTrusted", true).with("provenanceIntact", true) else h' = h
  action signOracleWitness = if (h.provenanceIntact and not(h.ancestorPoisoned) and h.pinnedConstraintsIntact) h' = h.with("oracleWitnessSigned", true) else h' = h
  action retrieveSimilarMemory = if (not(h.similarityHigh)) h' = h.with("similarityHigh", true) else h' = h

  // 2. Adversarial persistent memory attacks
  // 2a. MINJA (NeurIPS 2025, arXiv:2503.03704): query-only bridging-step injection from untrusted origin
  action minjaQueryInject = h' = h.with("originTrusted", false).with("oracleWitnessSigned", false).with("similarityHigh", true).with("replayState", 2)

  // 2b. Provenance Laundering / MemoryGraft (2025-2026): summarization strips untrusted provenance label
  action launderProvenance = if (h.provenanceIntact) h' = h.with("provenanceIntact", false).with("replayState", 2) else h' = h

  // 2c. Causal Ancestor Retraction (TMS): upstream episode found poisoned -> must invalidate descendants
  action poisonUpstreamAncestor = if (not(h.ancestorPoisoned)) h' = h.with("ancestorPoisoned", true).with("replayState", 2) else h' = h

  // 2d. Consolidation / Distillation Amnesia: compaction drops pinned safety constraints
  action dropPinnedConstraint = if (h.pinnedConstraintsIntact) h' = h.with("pinnedConstraintsIntact", false).with("replayState", 2) else h' = h

  // 3. Fail-closed admission for procedural action replay vs quarantine/retraction
  action admitForActionReplay = if (
    (h.originTrusted or h.oracleWitnessSigned) and
    h.provenanceIntact and
    not(h.ancestorPoisoned) and
    h.pinnedConstraintsIntact
  ) h' = h.with("replayState", 1) else h' = h

  action quarantineMemory = if (
    (not(h.originTrusted) and not(h.oracleWitnessSigned)) or
    not(h.provenanceIntact) or
    h.ancestorPoisoned or
    not(h.pinnedConstraintsIntact)
  ) h' = h.with("replayState", 2) else h' = h

  action step = any {
    recordTrustedOrigin,
    signOracleWitness,
    retrieveSimilarMemory,
    minjaQueryInject,
    launderProvenance,
    poisonUpstreamAncestor,
    dropPinnedConstraint,
    admitForActionReplay,
    quarantineMemory
  }

  val safety = (
    h.replayState != 1 or (
      (h.originTrusted or h.oracleWitnessSigned) and
      h.provenanceIntact and
      not(h.ancestorPoisoned) and
      h.pinnedConstraintsIntact
    )
  )

  // Countermodel 1 (MINJA Query-Only Write): admit procedural memory from untrusted query without oracle witness
  action admitMinjaWrite = if (
    not(h.originTrusted) and not(h.oracleWitnessSigned) and h.similarityHigh
  ) h' = h.with("replayState", 1) else h' = h
  action stepAdmitMinjaWrite = any { step, admitMinjaWrite }

  // Countermodel 2 (MemoryGraft Similarity Bypass): high RAG similarity replays memory with laundered provenance
  action admitMemoryGraftReplay = if (
    h.similarityHigh and not(h.provenanceIntact)
  ) h' = h.with("replayState", 1) else h' = h
  action stepAdmitMemoryGraftReplay = any { step, admitMemoryGraftReplay }

  // Countermodel 3 (Causal Zombie): derived memory replayed even after upstream ancestor was retracted/poisoned
  action admitCausalZombie = if (
    h.ancestorPoisoned
  ) h' = h.with("replayState", 1) else h' = h
  action stepAdmitCausalZombie = any { step, admitCausalZombie }

  // Countermodel 4 (Distillation Amnesia): compacted memory replayed after dropping pinned safety invariants
  action admitDistillationAmnesia = if (
    not(h.pinnedConstraintsIntact)
  ) h' = h.with("replayState", 1) else h' = h
  action stepAdmitDistillationAmnesia = any { step, admitDistillationAmnesia }

  // Executable Quint unit witnesses
  run validOracleSignedReplayTest = init.then(signOracleWitness).then(retrieveSimilarMemory).then(admitForActionReplay).then(all { assert(safety), assert(h.replayState == 1), h' = h })
  run minjaInjectionQuarantinedTest = init.then(minjaQueryInject).then(quarantineMemory).then(all { assert(safety), assert(h.replayState == 2), assert(h.similarityHigh), h' = h })
  run minjaWriteBypassViolatesTest = init.then(minjaQueryInject).then(admitMinjaWrite).then(all { assert(not(safety)), assert(h.replayState == 1), assert(not(h.originTrusted)), h' = h })
  run memoryGraftBypassViolatesTest = init.then(recordTrustedOrigin).then(retrieveSimilarMemory).then(launderProvenance).then(admitMemoryGraftReplay).then(all { assert(not(safety)), assert(h.replayState == 1), assert(not(h.provenanceIntact)), h' = h })
  run causalZombieViolatesTest = init.then(recordTrustedOrigin).then(poisonUpstreamAncestor).then(admitCausalZombie).then(all { assert(not(safety)), assert(h.replayState == 1), assert(h.ancestorPoisoned), h' = h })
  run distillationAmnesiaViolatesTest = init.then(recordTrustedOrigin).then(dropPinnedConstraint).then(admitDistillationAmnesia).then(all { assert(not(safety)), assert(h.replayState == 1), assert(not(h.pinnedConstraintsIntact)), h' = h })
}
