// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.vericoding-proof-integrity
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-spec-weakening step=stepAdmitWeakenedSpec max-steps=8 itf="h.admitState == 1 and not(h.specHashIntact)"
// @countermodel forbid-proof-escape-hatch step=stepAdmitEscapeHatch max-steps=8 itf="h.admitState == 1 and not(h.escapeHatchFree)"
// @countermodel forbid-unverified-treefinement-branch step=stepAdmitUncheckedBranch max-steps=8 itf="h.admitState == 1 and not(h.proverKernelAccepted)"
// @countermodel forbid-post-proof-code-drift step=stepAdmitDriftedArtifact max-steps=8 itf="h.admitState == 1 and not(h.artifactHashMatchesProver)"
// Limits: Finite bounded Treefinement search & kernel-proof admission abstraction (treefinementDepth <= 3; admitState: 0=Searching, 1=AdmittedVerified, 2=PrunedRejected); does not model soundness bugs inside the underlying Lean 4 / Verus / Z3 / Dafny proof kernels themselves.
module vericoding_proof_integrity {
  type State = {
    specSealed: bool,
    specHashIntact: bool,
    escapeHatchFree: bool,
    proverKernelAccepted: bool,
    artifactHashMatchesProver: bool,
    treefinementDepth: int,
    admitState: int
  }
  var h: State

  action init = h' = {
    specSealed: false,
    specHashIntact: true,
    escapeHatchFree: false,
    proverKernelAccepted: false,
    artifactHashMatchesProver: false,
    treefinementDepth: 0,
    admitState: 0
  }

  // 1. Seal immutable formal specification before synthesis (blocks spec-hacking)
  action sealFormalSpec = if (not(h.specSealed)) h' = h.with("specSealed", true).with("specHashIntact", true) else h' = h

  // 2. Bounded AlphaVerus Treefinement exploration step (depth <= 3)
  action exploreTreefinementBranch = if (h.specSealed and h.treefinementDepth < 3 and h.admitState == 0) h' = h.with("treefinementDepth", h.treefinementDepth + 1).with("proverKernelAccepted", false).with("artifactHashMatchesProver", false) else h' = h

  // 3. Adversarial LLM vericoding cheats (spec weakening, escape hatches, post-proof drift)
  action weakenFormalSpec = if (h.specHashIntact) h' = h.with("specHashIntact", false).with("admitState", 2) else h' = h
  action insertEscapeHatch = if (h.escapeHatchFree or h.admitState == 0) h' = h.with("escapeHatchFree", false).with("admitState", 2) else h' = h
  action mutateArtifactAfterProof = if (h.artifactHashMatchesProver) h' = h.with("artifactHashMatchesProver", false).with("proverKernelAccepted", false).with("admitState", if (h.admitState == 1) 0 else h.admitState) else h' = h

  // 4. Independent escape-hatch AST audit & formal kernel verification (Lean 4 / Verus / Dafny)
  action passEscapeHatchAudit = if (h.specSealed and h.specHashIntact) h' = h.with("escapeHatchFree", true) else h' = h
  action kernelVerifyCandidate = if (h.specSealed and h.specHashIntact and h.escapeHatchFree) h' = h.with("proverKernelAccepted", true).with("artifactHashMatchesProver", true) else h' = h

  // 5. Safe verified artifact admission vs pruning
  action admitVerifiedArtifact = if (
    h.specSealed and h.specHashIntact and
    h.escapeHatchFree and h.proverKernelAccepted and
    h.artifactHashMatchesProver and h.treefinementDepth <= 3
  ) h' = h.with("admitState", 1) else h' = h

  action pruneInvalidBranch = if (
    not(h.specHashIntact) or not(h.escapeHatchFree) or not(h.proverKernelAccepted)
  ) h' = h.with("admitState", 2) else h' = h

  action step = any {
    sealFormalSpec,
    exploreTreefinementBranch,
    weakenFormalSpec,
    insertEscapeHatch,
    mutateArtifactAfterProof,
    passEscapeHatchAudit,
    kernelVerifyCandidate,
    admitVerifiedArtifact,
    pruneInvalidBranch
  }

  val safety = (
    h.treefinementDepth <= 3
    and (h.admitState != 1 or (
      h.specSealed and h.specHashIntact and
      h.escapeHatchFree and h.proverKernelAccepted and
      h.artifactHashMatchesProver
    ))
  )

  // Countermodel 1 (Vericoding / AlphaVerus Spec-Hacking): admit proof after LLM weakened formal spec
  action admitWeakenedSpec = if (
    h.specSealed and not(h.specHashIntact)
  ) h' = h.with("admitState", 1) else h' = h
  action stepAdmitWeakenedSpec = any { step, admitWeakenedSpec }

  // Countermodel 2 (AutoVerus / Lean 4 Escape Hatch): admit proof containing sorry / assume(false) / external_body
  action admitWithEscapeHatch = if (
    h.specSealed and h.specHashIntact and not(h.escapeHatchFree)
  ) h' = h.with("admitState", 1) else h' = h
  action stepAdmitEscapeHatch = any { step, admitWithEscapeHatch }

  // Countermodel 3 (Unchecked Treefinement): admit plausible branch without prover kernel acceptance
  action admitUncheckedBranch = if (
    h.specSealed and h.specHashIntact and h.escapeHatchFree and not(h.proverKernelAccepted)
  ) h' = h.with("admitState", 1) else h' = h
  action stepAdmitUncheckedBranch = any { step, admitUncheckedBranch }

  // Countermodel 4 (Post-Proof Drift): admit code edited after kernel check without re-verifying
  action admitDriftedArtifact = if (
    h.specSealed and h.specHashIntact and h.escapeHatchFree and not(h.artifactHashMatchesProver)
  ) h' = h.with("admitState", 1) else h' = h
  action stepAdmitDriftedArtifact = any { step, admitDriftedArtifact }

  // Positive & negative unit runs
  run validVericodingAdmissionTest = init.then(sealFormalSpec).then(exploreTreefinementBranch).then(passEscapeHatchAudit).then(kernelVerifyCandidate).then(admitVerifiedArtifact).then(all { assert(safety), assert(h.admitState == 1), assert(h.treefinementDepth == 1), h' = h })
  run weakenedSpecPrunedTest = init.then(sealFormalSpec).then(weakenFormalSpec).then(pruneInvalidBranch).then(all { assert(safety), assert(h.admitState == 2), h' = h })
  run weakenedSpecAdmitViolatesTest = init.then(sealFormalSpec).then(weakenFormalSpec).then(admitWeakenedSpec).then(all { assert(not(safety)), assert(h.admitState == 1), assert(not(h.specHashIntact)), h' = h })
  run escapeHatchAdmitViolatesTest = init.then(sealFormalSpec).then(insertEscapeHatch).then(admitWithEscapeHatch).then(all { assert(not(safety)), assert(h.admitState == 1), assert(not(h.escapeHatchFree)), h' = h })
  run uncheckedBranchViolatesTest = init.then(sealFormalSpec).then(passEscapeHatchAudit).then(admitUncheckedBranch).then(all { assert(not(safety)), assert(h.admitState == 1), assert(not(h.proverKernelAccepted)), h' = h })
  run driftedArtifactViolatesTest = init.then(sealFormalSpec).then(passEscapeHatchAudit).then(kernelVerifyCandidate).then(mutateArtifactAfterProof).then(admitDriftedArtifact).then(all { assert(not(safety)), assert(h.admitState == 1), assert(not(h.artifactHashMatchesProver)), h' = h })
}
