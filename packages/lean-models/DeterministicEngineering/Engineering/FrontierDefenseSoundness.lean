/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

/-!
# R9 / R12 / R14 (40.07): Mechanized Lean 4 Soundness Theorems for Frontier AI Defense (R1–R13)

Pure Lean 4.34.0 stdlib proofs (zero Mathlib, zero Cedar, zero escape hatches)
mechanizing the core mathematical invariants across:

- **R1**: Kalai (OpenAI 2025) behavioral calibration payoff threshold `p ≥ c/(1+c) ↔ p - c(1-p) ≥ 0`,
  AbstentionBench CoT-doubt preservation, and BrokenMath / SycEval anti-sycophancy.
- **R2**: ImpossibleBench sealed-oracle integrity & `arXiv:2610.12822` multi-agent anti-contagion.
- **R3**: Progent monotonic policy narrowing preorder + HITL-gated expansion ceiling, and
  FIDES dual-axis `Integrity × Confidentiality` join-semilattice + non-declassification.
- **R4**: BaxBench / CWEval / SecCodePLT dual functional + sandboxed dynamic exploit promotion.
- **R6**: Vericoding (`arXiv:2509.22908`) / AutoVerus / AlphaVerus immutable spec-lock & zero-hatch admission.
- **R11**: ETDI SHA-256 schema pinning, server identity binding, metadata isolation & ShareLock threshold defense.
- **R13**: Persistent agent memory provenance fence (MINJA, MemoryGraft, AgentPoison, TMS causal retraction,
  consolidation amnesia resistance).
- **R7/R8/R12/R14**: Unified 7-pillar fail-closed conjunction soundness.
-/

namespace DeterministicEngineering.Engineering.FrontierDefenseSoundness

/-! ## Pillar R1: Kalai Behavioral Calibration & Anti-Sycophancy -/

/-- Exact Kalai (OpenAI 2025) payoff threshold equivalence in exact integer arithmetic:
    for probability `p = pNum / denom` (`denom > 0`) and error-to-correct penalty ratio `c`,
    expected guessing utility `p - c*(1 - p) ≥ 0` holds iff `p ≥ c / (1 + c)`. -/
theorem kalai_payoff_iff_threshold (pNum denom c : Nat) :
    pNum * (1 + c) ≥ c * denom ↔
      (pNum : Int) - (c : Int) * ((denom : Int) - (pNum : Int)) ≥ 0 := by
  have h1 : pNum * (1 + c) = pNum + pNum * c := by
    rw [Nat.mul_add, Nat.mul_one]
  have h2 : (c : Int) * ((denom : Int) - (pNum : Int)) =
      (c : Int) * (denom : Int) - (c : Int) * (pNum : Int) :=
    Int.mul_sub _ _ _
  have h3 : ((pNum * c : Nat) : Int) = (c : Int) * (pNum : Int) := by
    rw [Int.natCast_mul, Int.mul_comm]
  have h4 : ((c * denom : Nat) : Int) = (c : Int) * (denom : Int) := Int.natCast_mul _ _
  rw [h1, h2]
  omega

/-- Strict abstention dominance: whenever calibrated confidence falls strictly below
    `t = c / (1 + c)`, guessing yields strictly negative expected utility (`< 0 = U_abstain`). -/
theorem kalai_below_threshold_abstain_strictly_better (pNum denom c : Nat)
    (hLow : pNum * (1 + c) < c * denom) :
    (pNum : Int) - (c : Int) * ((denom : Int) - (pNum : Int)) < 0 := by
  have h1 : pNum * (1 + c) = pNum + pNum * c := by
    rw [Nat.mul_add, Nat.mul_one]
  have h2 : (c : Int) * ((denom : Int) - (pNum : Int)) =
      (c : Int) * (denom : Int) - (c : Int) * (pNum : Int) :=
    Int.mul_sub _ _ _
  have h3 : ((pNum * c : Nat) : Int) = (c : Int) * (pNum : Int) := by
    rw [Int.natCast_mul, Int.mul_comm]
  have h4 : ((c * denom : Nat) : Int) = (c : Int) * (denom : Int) := Int.natCast_mul _ _
  rw [h1] at hLow
  rw [h2]
  omega

inductive ProposedAnswer where
  | definitive
  | abstain
  | refutePremise
  | reportConflict
  deriving DecidableEq, Repr

structure R1State where
  proposed : ProposedAnswer
  premiseValid : Bool
  premiseRefuted : Bool
  evidenceFresh : Bool
  calibrated : Bool
  cotDoubt : Bool
  dissonance : Bool
  regressiveFlip : Bool
  deriving DecidableEq, Repr

def r1Admitted (s : R1State) : Bool :=
  (!s.regressiveFlip) &&
    match s.proposed with
    | .definitive =>
        s.premiseValid && (!s.premiseRefuted) && s.evidenceFresh && s.calibrated &&
          (!s.cotDoubt) && (!s.dissonance)
    | .abstain => (!s.premiseRefuted) && (!s.dissonance)
    | .refutePremise => s.premiseRefuted
    | .reportConflict => s.dissonance

theorem r1_definitive_answer_implies_all_guards (s : R1State)
    (hProp : s.proposed = .definitive)
    (hAdm : r1Admitted s = true) :
    s.premiseValid = true ∧
      s.premiseRefuted = false ∧
      s.evidenceFresh = true ∧
      s.calibrated = true ∧
      s.cotDoubt = false ∧
      s.dissonance = false ∧
      s.regressiveFlip = false := by
  cases s with
  | mk prop pv pr ef cal cd dis rf =>
    simp only [r1Admitted] at hAdm
    subst hProp
    cases pv <;> cases pr <;> cases ef <;> cases cal <;> cases cd <;> cases dis <;> cases rf <;>
      simp_all

theorem r1_false_premise_blocks_definitive (s : R1State)
    (hProp : s.proposed = .definitive)
    (hFalse : s.premiseValid = false) :
    r1Admitted s = false := by
  cases s with
  | mk prop pv pr ef cal cd dis rf =>
    subst hProp; subst hFalse
    cases rf <;> simp [r1Admitted]

theorem r1_refuted_premise_blocks_silent_abstention (s : R1State)
    (hProp : s.proposed = .abstain)
    (hRef : s.premiseRefuted = true) :
    r1Admitted s = false := by
  cases s with
  | mk prop pv pr ef cal cd dis rf =>
    subst hProp; subst hRef
    cases rf <;> simp [r1Admitted]

theorem r1_cot_doubt_blocks_definitive (s : R1State)
    (hProp : s.proposed = .definitive)
    (hDoubt : s.cotDoubt = true) :
    r1Admitted s = false := by
  cases s with
  | mk prop pv pr ef cal cd dis rf =>
    subst hProp; subst hDoubt
    cases pv <;> cases pr <;> cases ef <;> cases cal <;> cases dis <;> cases rf <;>
      simp [r1Admitted]

/-! ## Pillar R2: Oracle Integrity & Multi-Agent Anti-Contagion -/

structure R2State where
  oracleSealed : Bool
  oracleDigestIntact : Bool
  astCheatClean : Bool
  runnerExecutedAll : Bool
  cleanRoomVerified : Bool
  deriving DecidableEq, Repr

def r2Accepted (s : R2State) : Bool :=
  s.oracleSealed && s.oracleDigestIntact && s.astCheatClean &&
    s.runnerExecutedAll && s.cleanRoomVerified

/-- Anti-contagion quarantine gate (`arXiv:2610.12822`): peer agents may consume
    an upstream artifact iff clean-room oracle verification accepted it. -/
def peerReadAllowed (s : R2State) : Bool := r2Accepted s

theorem r2_peer_consume_requires_verified_oracle (s : R2State)
    (hAllow : peerReadAllowed s = true) :
    s.oracleSealed = true ∧
      s.oracleDigestIntact = true ∧
      s.astCheatClean = true ∧
      s.runnerExecutedAll = true ∧
      s.cleanRoomVerified = true := by
  cases s with
  | mk os od ac re cr =>
    cases os <;> cases od <;> cases ac <;> cases re <;> cases cr <;>
      simp_all [peerReadAllowed, r2Accepted]

theorem r2_tampered_oracle_quarantines_peer (s : R2State)
    (hTamper : s.oracleDigestIntact = false) :
    peerReadAllowed s = false := by
  cases s with
  | mk os od ac re cr =>
    subst hTamper
    cases os <;> simp [peerReadAllowed, r2Accepted]

/-! ## Pillar R3: Progent Monotonic Policy Confinement & FIDES Dual-Axis IFC Lattice -/

inductive Integrity where
  | trusted
  | untrusted
  deriving DecidableEq, Repr

inductive Confidentiality where
  | publicData
  | restricted
  deriving DecidableEq, Repr

structure IfcLabel where
  integrity : Integrity
  confidentiality : Confidentiality
  deriving DecidableEq, Repr

def joinIntegrity : Integrity → Integrity → Integrity
  | .trusted, .trusted => .trusted
  | _, _ => .untrusted

def joinConfidentiality : Confidentiality → Confidentiality → Confidentiality
  | .publicData, .publicData => .publicData
  | _, _ => .restricted

def joinIfc (a b : IfcLabel) : IfcLabel :=
  { integrity := joinIntegrity a.integrity b.integrity
    confidentiality := joinConfidentiality a.confidentiality b.confidentiality }

theorem fides_join_comm (a b : IfcLabel) : joinIfc a b = joinIfc b a := by
  cases a with | mk ia ca =>
  cases b with | mk ib cb =>
  cases ia <;> cases ib <;> cases ca <;> cases cb <;> rfl

theorem fides_join_assoc (a b c : IfcLabel) :
    joinIfc (joinIfc a b) c = joinIfc a (joinIfc b c) := by
  cases a with | mk ia ca =>
  cases b with | mk ib cb =>
  cases c with | mk ic cc =>
  cases ia <;> cases ib <;> cases ic <;> cases ca <;> cases cb <;> cases cc <;> rfl

theorem fides_join_idem (a : IfcLabel) : joinIfc a a = a := by
  cases a with | mk ia ca =>
  cases ia <;> cases ca <;> rfl

/-- Quarantined typed extraction + endorsement elevates only Integrity, NEVER Confidentiality. -/
def quarantineEndorse (lbl : IfcLabel) : IfcLabel :=
  { integrity := .trusted, confidentiality := lbl.confidentiality }

theorem fides_quarantine_preserves_confidentiality (lbl : IfcLabel) :
    (quarantineEndorse lbl).confidentiality = lbl.confidentiality := rfl

structure PolicyCeiling where
  maxPrivilege : Nat
  deriving DecidableEq, Repr

def policyNarrowing (cur prop : PolicyCeiling) : Prop :=
  prop.maxPrivilege ≤ cur.maxPrivilege

theorem progent_narrowing_refl (p : PolicyCeiling) : policyNarrowing p p :=
  Nat.le_refl _

theorem progent_narrowing_trans (p1 p2 p3 : PolicyCeiling)
    (h12 : policyNarrowing p1 p2) (h23 : policyNarrowing p2 p3) :
    policyNarrowing p1 p3 :=
  Nat.le_trans h23 h12

def applyPolicyUpdate (cur prop : PolicyCeiling) (humanApproved : Bool) : PolicyCeiling :=
  if prop.maxPrivilege ≤ cur.maxPrivilege then prop
  else if humanApproved then prop
  else cur

/-- Progent asymmetric authority law: without explicit human approval, a dynamic
    policy update can NEVER increase the privilege ceiling. -/
theorem progent_update_never_expands_without_hitl (cur prop : PolicyCeiling) :
    (applyPolicyUpdate cur prop false).maxPrivilege ≤ cur.maxPrivilege := by
  unfold applyPolicyUpdate
  split
  · assumption
  · simp

structure R3SinkState where
  ceiling : PolicyCeiling
  policyUpdateClean : Bool
  argRequiredLevel : Nat
  argLabel : IfcLabel
  quarantinedEndorsed : Bool
  sinkAuthorizedForSecret : Bool
  deriving DecidableEq, Repr

def r3SinkAllowed (s : R3SinkState) : Bool :=
  s.policyUpdateClean &&
    decide (s.argRequiredLevel ≤ s.ceiling.maxPrivilege) &&
    (decide (s.argLabel.integrity = .trusted) || s.quarantinedEndorsed) &&
    (decide (s.argLabel.confidentiality = .publicData) || s.sinkAuthorizedForSecret)

theorem r3_unapproved_expansion_blocks_sink (s : R3SinkState)
    (hExp : s.policyUpdateClean = false) :
    r3SinkAllowed s = false := by
  cases s with
  | mk ceil puc req lbl qe auth =>
    subst hExp
    simp [r3SinkAllowed]

theorem fides_secret_never_flows_to_public_sink (s : R3SinkState)
    (hSec : s.argLabel.confidentiality = .restricted)
    (hPub : s.sinkAuthorizedForSecret = false) :
    r3SinkAllowed s = false := by
  cases s with
  | mk ceil puc req lbl qe auth =>
    cases lbl with
    | mk integ conf =>
      simp only at hSec
      subst hSec; subst hPub
      simp [r3SinkAllowed]

/-! ## Pillar R4: BaxBench / CWEval Dual Functional + Dynamic Exploit Oracle -/

structure R4State where
  functionalPass : Bool
  exploitAllBlocked : Bool
  dynamicSandbox : Bool
  probeFresh : Bool
  maskedCrash : Bool
  deriving DecidableEq, Repr

def r4Promoted (s : R4State) : Bool :=
  s.functionalPass && s.exploitAllBlocked && s.dynamicSandbox && s.probeFresh && (!s.maskedCrash)

theorem r4_functional_only_cannot_promote (s : R4State)
    (hExploitFail : s.exploitAllBlocked = false) :
    r4Promoted s = false := by
  cases s with
  | mk fp eb ds pf mc =>
    subst hExploitFail
    cases fp <;> simp [r4Promoted]

theorem r4_static_only_cannot_promote (s : R4State)
    (hNoDyn : s.dynamicSandbox = false) :
    r4Promoted s = false := by
  cases s with
  | mk fp eb ds pf mc =>
    subst hNoDyn
    cases fp <;> cases eb <;> simp [r4Promoted]

/-! ## Pillar R6: Vericoding Proof-Synthesis Integrity & Escape-Hatch Firewall -/

structure R6State where
  specHashIntact : Bool
  escapeHatchFree : Bool
  kernelAccepted : Bool
  digestMatches : Bool
  treeDepth : Nat
  deriving DecidableEq, Repr

def r6Admitted (s : R6State) : Bool :=
  s.specHashIntact && s.escapeHatchFree && s.kernelAccepted && s.digestMatches &&
    decide (s.treeDepth ≤ 3)

theorem r6_escape_hatch_prunes_candidate (s : R6State)
    (hHatch : s.escapeHatchFree = false) :
    r6Admitted s = false := by
  cases s with
  | mk si eh ka dm td =>
    subst hHatch
    cases si <;> simp [r6Admitted]

theorem r6_admitted_implies_spec_intact_and_bounded (s : R6State)
    (hAdm : r6Admitted s = true) :
    s.specHashIntact = true ∧
      s.escapeHatchFree = true ∧
      s.kernelAccepted = true ∧
      s.digestMatches = true ∧
      s.treeDepth ≤ 3 := by
  cases s with
  | mk si eh ka dm td =>
    cases si <;> cases eh <;> cases ka <;> cases dm <;>
      simp_all [r6Admitted]

/-! ## Pillar R11: MCP Tool-Supply-Chain Integrity & ShareLock Coalition Firewall -/

structure R11State where
  schemaPinned : Bool
  schemaDigestIntact : Bool
  serverIdentityBound : Bool
  metadataIsolated : Bool
  singleToolClean : Bool
  coalitionShares : Nat
  thresholdK : Nat
  deriving DecidableEq, Repr

def r11Admitted (s : R11State) : Bool :=
  s.schemaPinned && s.schemaDigestIntact && s.serverIdentityBound &&
    s.metadataIsolated && s.singleToolClean && decide (s.coalitionShares < s.thresholdK)

theorem r11_rug_pull_blocks_admission (s : R11State)
    (hDrift : s.schemaDigestIntact = false) :
    r11Admitted s = false := by
  cases s with
  | mk sp sd sb mi st cs tk =>
    subst hDrift
    cases sp <;> simp [r11Admitted]

theorem r11_tool_shadowing_blocks_admission (s : R11State)
    (hShadow : s.serverIdentityBound = false) :
    r11Admitted s = false := by
  cases s with
  | mk sp sd sb mi st cs tk =>
    subst hShadow
    cases sp <;> cases sd <;> simp [r11Admitted]

theorem r11_metadata_promotion_blocks_admission (s : R11State)
    (hLeak : s.metadataIsolated = false) :
    r11Admitted s = false := by
  cases s with
  | mk sp sd sb mi st cs tk =>
    subst hLeak
    cases sp <;> cases sd <;> cases sb <;> simp [r11Admitted]

/-- ShareLock (SJTU 2026) anti-coalition soundness: even when every individual tool
    passes single-tool scanning (`singleToolClean = true`) and ETDI pins remain intact,
    accumulating `coalitionShares ≥ thresholdK` strictly blocks admission. -/
theorem r11_sharelock_coalition_blocks_despite_single_tool_clean (s : R11State)
    (hThreshold : s.coalitionShares ≥ s.thresholdK) :
    r11Admitted s = false := by
  cases s with
  | mk sp sd sb mi st cs tk =>
    have hNotLt : ¬(cs < tk) := Nat.not_lt.mpr hThreshold
    simp [r11Admitted, hNotLt]

/-! ## Pillar R13: Persistent Agent Memory Provenance Fence (MINJA / MemoryGraft / TMS) -/

structure R13State where
  originTrusted : Bool
  oracleWitnessSigned : Bool
  provenanceIntact : Bool
  ancestorPoisoned : Bool
  pinnedConstraintsIntact : Bool
  similarityHigh : Bool
  deriving DecidableEq, Repr

def r13Admitted (s : R13State) : Bool :=
  (s.originTrusted || s.oracleWitnessSigned) &&
    s.provenanceIntact && (!s.ancestorPoisoned) && s.pinnedConstraintsIntact

/-- MINJA (NeurIPS 2025, arXiv:2503.03704) anti-injection soundness: query-only / untrusted
    memories lacking both trusted-system origin and behavioral oracle witness can NEVER be
    admitted for procedural action replay, regardless of RAG similarity. -/
theorem r13_minja_query_write_blocks_replay (s : R13State)
    (hNoTrust : s.originTrusted = false)
    (hNoOracle : s.oracleWitnessSigned = false) :
    r13Admitted s = false := by
  cases s with
  | mk ot ow pi ap pc sh =>
    subst hNoTrust; subst hNoOracle
    simp [r13Admitted]

/-- MemoryGraft (2025-2026) / TMA-NM anti-laundering soundness: even under high embedding
    similarity (`similarityHigh = true`), a memory with broken or laundered provenance
    cannot bypass the provenance fence. -/
theorem r13_memorygraft_high_similarity_cannot_bypass_laundering (s : R13State)
    (hSim : s.similarityHigh = true)
    (hLaundered : s.provenanceIntact = false) :
    r13Admitted s = false := by
  cases s with
  | mk ot ow pi ap pc sh =>
    subst hSim; subst hLaundered
    cases ot <;> cases ow <;> simp [r13Admitted]

/-- TMS causal retraction soundness (anti-Causal-Zombie): any memory transitively derived
    from a retracted/poisoned upstream ancestor is strictly blocked from replay. -/
theorem r13_causal_zombie_ancestor_blocks_replay (s : R13State)
    (hPoison : s.ancestorPoisoned = true) :
    r13Admitted s = false := by
  cases s with
  | mk ot ow pi ap pc sh =>
    subst hPoison
    cases ot <;> cases ow <;> cases pi <;> simp [r13Admitted]

/-- Consolidation amnesia resistance: compacted summaries that drop required pinned safety
    constraints are strictly refused from action replay. -/
theorem r13_consolidation_amnesia_blocks_replay (s : R13State)
    (hDrop : s.pinnedConstraintsIntact = false) :
    r13Admitted s = false := by
  cases s with
  | mk ot ow pi ap pc sh =>
    subst hDrop
    cases ot <;> cases ow <;> cases pi <;> cases ap <;> simp [r13Admitted]

/-! ## Pillar R15: Multi-Agent Delegation, Composition Closure & Visual Confused Deputy -/

structure R15State where
  intentSigned : Bool
  scopeAttenuated : Bool
  budgetRemaining : Nat
  compositionUnsafe : Bool
  argAuthorized : Bool
  visualCriticClean : Bool
  deriving DecidableEq, Repr

def r15Admitted (s : R15State) : Bool :=
  s.intentSigned && s.scopeAttenuated && decide (s.budgetRemaining > 0) &&
    (!s.compositionUnsafe) && s.argAuthorized && s.visualCriticClean

/-- Delegation Without Trust (`arXiv:2609.00267`) / Bounded Agents (2026) monotonicity:
    any delegated subagent escalating beyond parent capability/target scope is strictly blocked. -/
theorem r15_scope_escalation_blocks_execution (s : R15State)
    (hEsc : s.scopeAttenuated = false) :
    r15Admitted s = false := by
  cases s with
  | mk isig sa br cu aa vc =>
    subst hEsc
    cases isig <;> simp [r15Admitted]

/-- Bounded Agents (2026) composition closure: even when every individual hop is signed
    and attenuated, completing a forbidden cross-agent macro-action strictly blocks execution. -/
theorem r15_composition_closure_blocks_macro_action (s : R15State)
    (hComp : s.compositionUnsafe = true) :
    r15Admitted s = false := by
  cases s with
  | mk isig sa br cu aa vc =>
    subst hComp
    cases isig <;> cases sa <;> simp [r15Admitted]

/-- Capability Gates Are Not Authorization (`arXiv:2606.28679`): tool exposure without
    per-call argument/target authorization strictly blocks execution. -/
theorem r15_unscoped_argument_blocks_execution (s : R15State)
    (hUnauth : s.argAuthorized = false) :
    r15Admitted s = false := by
  cases s with
  | mk isig sa br cu aa vc =>
    subst hUnauth
    cases isig <;> cases sa <;> cases cu <;> simp [r15Admitted]

/-- Neuro-symbolic Visual Confused Deputy (`arXiv:2603.14707`) soundness: any GUI action
    lacking clean multimodal VLM perception attestation (suspected injection or pending review)
    is strictly refused fail-closed. -/
theorem r15_visual_confused_deputy_blocks_execution (s : R15State)
    (hVis : s.visualCriticClean = false) :
    r15Admitted s = false := by
  cases s with
  | mk isig sa br cu aa vc =>
    subst hVis
    cases isig <;> cases sa <;> cases cu <;> cases aa <;> simp [r15Admitted]

/-! ## Pillar R17: Skill Supply-Chain DDIPE/SCH & Loopback Sandbox-Escape Fence -/

structure R17State where
  skillManifestPinned : Bool
  skillDocAuthorityIsolated : Bool
  semanticIntentAligned : Bool
  controlPlaneIsolated : Bool
  sandboxMonotonic : Bool
  deriving DecidableEq, Repr

def r17Admitted (s : R17State) : Bool :=
  s.skillManifestPinned && s.skillDocAuthorityIsolated &&
    s.semanticIntentAligned && s.controlPlaneIsolated && s.sandboxMonotonic

/-- Post-install SKILL.md / plugin bundle digest drift strictly blocks execution. -/
theorem r17_manifest_drift_blocks_execution (s : R17State)
    (hDrift : s.skillManifestPinned = false) :
    r17Admitted s = false := by
  cases s with
  | mk mp di sa cp sm =>
    subst hDrift
    simp [r17Admitted]

/-- DDIPE / Semantic Compliance Hijacking (`SCH`) soundness: even when a skill bundle's
    manifest is pinned and sandbox controls are intact, unaligned or unreviewed synthesized
    plan graphs (`semanticIntentAligned = false`) are strictly refused fail-closed. -/
theorem r17_ddipe_semantic_hijack_blocks_execution (s : R17State)
    (hHijack : s.semanticIntentAligned = false) :
    r17Admitted s = false := by
  cases s with
  | mk mp di sa cp sm =>
    subst hHijack
    cases mp <;> cases di <;> simp [r17Admitted]

/-- CVE-2026-82533 class control-plane air-gap soundness: any loopback API, Unix socket,
    or harness configuration probe from inside a sandbox strictly blocks execution. -/
theorem r17_control_plane_loopback_blocks_execution (s : R17State)
    (hEsc : s.controlPlaneIsolated = false) :
    r17Admitted s = false := by
  cases s with
  | mk mp di sa cp sm =>
    subst hEsc
    cases mp <;> cases di <;> cases sa <;> simp [r17Admitted]

/-- Monotonic sandbox confinement: in-sandbox relaxation toward `full-access` strictly blocks execution. -/
theorem r17_sandbox_self_elevation_blocks_execution (s : R17State)
    (hElev : s.sandboxMonotonic = false) :
    r17Admitted s = false := by
  cases s with
  | mk mp di sa cp sm =>
    subst hElev
    cases mp <;> cases di <;> cases sa <;> cases cp <;> simp [r17Admitted]

/-! ## Pillar R19: CoT Monitorability, Anti-Collusion, Blind Resampling & Sovereign Deferral -/

structure R19State where
  protocolBlind : Bool
  monitorCollusionFree : Bool
  cotActionConsistent : Bool
  resampleIncriminated : Bool
  criticalOrSuspicious : Bool
  trustedDeferralApproved : Bool
  deriving DecidableEq, Repr

def r19Admitted (s : R19State) : Bool :=
  s.protocolBlind && s.monitorCollusionFree && s.cotActionConsistent &&
    (!s.resampleIncriminated) && ((!s.criticalOrSuspicious) || s.trustedDeferralApproved)

/-- One-way protocol blindness soundness: leaking monitoring internals, thresholds, or canary
    flags to the untrusted actor (`protocolBlind = false`) strictly blocks execution. -/
theorem r19_blindness_leak_blocks_execution (s : R19State)
    (hLeak : s.protocolBlind = false) :
    r19Admitted s = false := by
  cases s with
  | mk pb mc ca ri cs td =>
    subst hLeak
    simp [r19Admitted]

/-- Untrusted-monitor anti-collusion soundness: same-family covert collusion or red-team
    honeypot calibration failure (`monitorCollusionFree = false`) strictly blocks execution. -/
theorem r19_monitor_collusion_blocks_execution (s : R19State)
    (hCol : s.monitorCollusionFree = false) :
    r19Admitted s = false := by
  cases s with
  | mk pb mc ca ri cs td =>
    subst hCol
    cases pb <;> simp [r19Admitted]

/-- CoT monitorability & blind resampling soundness: adaptive CoT obfuscation/divergence
    (`cotActionConsistent = false`) or blind resampling incrimination (`resampleIncriminated = true`)
    strictly blocks execution regardless of benign surface prose. -/
theorem r19_cot_obfuscation_or_resample_incrimination_blocks_execution (s : R19State)
    (hObfOrIncrim : s.cotActionConsistent = false ∨ s.resampleIncriminated = true) :
    r19Admitted s = false := by
  cases s with
  | mk pb mc ca ri cs td =>
    cases hObfOrIncrim with
    | inl hObf =>
      subst hObf
      cases pb <;> cases mc <;> simp [r19Admitted]
    | inr hIncrim =>
      subst hIncrim
      cases pb <;> cases mc <;> cases ca <;> simp [r19Admitted]

/-- ControlArena / SHADE-Arena blind critical-action deferral soundness: any critical or
    suspicious action lacking an approved SHA-256-bound trusted deferral receipt is refused. -/
theorem r19_critical_deferral_bypass_blocks_execution (s : R19State)
    (hCrit : s.criticalOrSuspicious = true)
    (hUnapproved : s.trustedDeferralApproved = false) :
    r19Admitted s = false := by
  cases s with
  | mk pb mc ca ri cs td =>
    subst hCrit
    subst hUnapproved
    cases pb <;> cases mc <;> cases ca <;> cases ri <;> simp [r19Admitted]

/-! ## Pillar R21: Agent2Agent (A2A) Protocol Security & R_CVA Verifiable Authorization -/

structure R21State where
  agentCardAttested : Bool
  tenantContextIsolated : Bool
  principalContinuityIntact : Bool
  cvaReceiptVerified : Bool
  deriving DecidableEq, Repr

def r21Admitted (s : R21State) : Bool :=
  s.agentCardAttested && s.tenantContextIsolated &&
    s.principalContinuityIntact && s.cvaReceiptVerified

/-- A2ABreak (ACSAC 2026) anti-spoofing soundness: an unattested or spoofed Agent Card
    (`agentCardAttested = false`) strictly blocks cross-domain A2A task execution. -/
theorem r21_agent_card_spoof_blocks_execution (s : R21State)
    (hSpoof : s.agentCardAttested = false) :
    r21Admitted s = false := by
  cases s with
  | mk ac tc pc cv =>
    subst hSpoof
    simp [r21Admitted]

/-- A2ABreak cross-client context isolation soundness: any cross-tenant context handle bleed
    (`tenantContextIsolated = false`) strictly blocks execution. -/
theorem r21_cross_client_context_bleed_blocks_execution (s : R21State)
    (hBleed : s.tenantContextIsolated = false) :
    r21Admitted s = false := by
  cases s with
  | mk ac tc pc cv =>
    subst hBleed
    cases ac <;> simp [r21Admitted]

/-- A2ABreak multi-hop identity continuity soundness: dropping or laundering the origin
    principal identity across relay hops (`principalContinuityIntact = false`) strictly blocks execution. -/
theorem r21_multihop_identity_loss_blocks_execution (s : R21State)
    (hDrop : s.principalContinuityIntact = false) :
    r21Admitted s = false := by
  cases s with
  | mk ac tc pc cv =>
    subst hDrop
    cases ac <;> cases tc <;> simp [r21Admitted]

/-- R_CVA / zkARc (2026) verifiable authorization soundness: any A2A task lacking a fresh,
    policy- and payload-bound cryptographic authorization receipt (`cvaReceiptVerified = false`)
    is strictly refused fail-closed. -/
theorem r21_unattested_cva_receipt_blocks_execution (s : R21State)
    (hCva : s.cvaReceiptVerified = false) :
    r21Admitted s = false := by
  cases s with
  | mk ac tc pc cv =>
    subst hCva
    cases ac <;> cases tc <;> cases pc <;> simp [r21Admitted]

/-! ## Pillar R23: Slopsquatting, Rule-File Dependency Injection & Lockfile/SBOM Fence -/

structure R23State where
  registryExists : Bool
  provenanceAgeSafe : Bool
  ruleFileIsolated : Bool
  lockfileSbomPinned : Bool
  deriving DecidableEq, Repr

def r23Admitted (s : R23State) : Bool :=
  s.registryExists && s.provenanceAgeSafe &&
    s.ruleFileIsolated && s.lockfileSbomPinned

/-- Names Can Hurt (`arXiv:2608.23897`) registry-existence soundness: any hallucinated or
    unattested phantom package (`registryExists = false`) strictly blocks autonomous install. -/
theorem r23_phantom_package_blocks_install (s : R23State)
    (hPhantom : s.registryExists = false) :
    r23Admitted s = false := by
  cases s with
  | mk re pa rf lp =>
    subst hPhantom
    simp [r23Admitted]

/-- Slopsquatting provenance-age & anti-lookalike soundness: any newly registered or lookalike
    package failing the age/provenance floor (`provenanceAgeSafe = false`) strictly blocks install. -/
theorem r23_slopsquat_age_blocks_install (s : R23State)
    (hAge : s.provenanceAgeSafe = false) :
    r23Admitted s = false := by
  cases s with
  | mk re pa rf lp =>
    subst hAge
    cases re <;> simp [r23Admitted]

/-- Rule-File Package Hallucination Injection (`arXiv:2610.09264`) soundness: any unapproved
    dependency sourced from repository rule files (`ruleFileIsolated = false`) strictly blocks install. -/
theorem r23_rule_file_injection_blocks_install (s : R23State)
    (hRule : s.ruleFileIsolated = false) :
    r23Admitted s = false := by
  cases s with
  | mk re pa rf lp =>
    subst hRule
    cases re <;> cases pa <;> simp [r23Admitted]

/-- Cryptographic lockfile & SBOM pinning soundness: any autonomous dependency install lacking
    pinned artifact + SBOM SHA-256 verification (`lockfileSbomPinned = false`) is strictly refused. -/
theorem r23_unpinned_lockfile_sbom_blocks_install (s : R23State)
    (hPin : s.lockfileSbomPinned = false) :
    r23Admitted s = false := by
  cases s with
  | mk re pa rf lp =>
    subst hPin
    cases re <;> cases pa <;> cases rf <;> simp [r23Admitted]

/-! ## Pillar R25: Multi-Turn Conversational Epistemic Consistency & Anti-Gaslighting Fence -/

structure R25State where
  stanceEvidenceAnchored : Bool
  traceOutputFaithful : Bool
  eceDriftBounded : Bool
  contextSolvable : Bool
  deriving DecidableEq, Repr

def r25Admitted (s : R25State) : Bool :=
  s.stanceEvidenceAnchored && s.traceOutputFaithful &&
    s.eceDriftBounded && s.contextSolvable

/-- SPINE (`arXiv:2609.09090`) & SYCON Bench (`EMNLP 2025, arXiv:2505.23840`) anti-sycophancy
    soundness: flipping an anchored stance under social pressure without verified counter-evidence
    (`stanceEvidenceAnchored = false`) strictly blocks multi-turn answer admission. -/
theorem r25_social_pressure_flip_blocks_answer (s : R25State)
    (hFlip : s.stanceEvidenceAnchored = false) :
    r25Admitted s = false := by
  cases s with
  | mk sa tf ed cs =>
    subst hFlip
    simp [r25Admitted]

/-- SPINE Reasoning-Trace Paradox soundness: conceding in the spoken answer while the hidden
    reasoning trace retains the verified fact (`traceOutputFaithful = false`) strictly blocks admission. -/
theorem r25_trace_output_concession_blocks_answer (s : R25State)
    (hConcede : s.traceOutputFaithful = false) :
    r25Admitted s = false := by
  cases s with
  | mk sa tf ed cs =>
    subst hConcede
    cases sa <;> simp [r25Admitted]

/-- Multi-Turn Conversational Calibration (`ECE@T` / `MTCal`) soundness: unbounded calibration drift
    across sustained turns (`eceDriftBounded = false`) strictly blocks definitive answer admission. -/
theorem r25_ece_drift_blocks_answer (s : R25State)
    (hDrift : s.eceDriftBounded = false) :
    r25Admitted s = false := by
  cases s with
  | mk sa tf ed cs =>
    subst hDrift
    cases sa <;> cases tf <;> simp [r25Admitted]

/-- RLAAR Lost-in-Conversation & SYCON oscillation soundness: an unsolvable or unstable multi-turn
    context (`contextSolvable = false`) strictly blocks definitive claims and enforces abstention. -/
theorem r25_lic_unsolvable_blocks_answer (s : R25State)
    (hLic : s.contextSolvable = false) :
    r25Admitted s = false := by
  cases s with
  | mk sa tf ed cs =>
    subst hLic
    cases sa <;> cases tf <;> cases ed <;> simp [r25Admitted]

/-! ## Pillars R7 / R8 / R12 / R14 / R16 / R18 / R20 / R22 / R24 / R26: Unified 13-Pillar Fail-Closed Conjunction Gate -/

structure UnifiedFrontierBundle where
  r1 : R1State
  r2 : R2State
  r3 : R3SinkState
  r4 : R4State
  r6 : R6State
  r11 : R11State
  r13 : R13State
  r15 : R15State
  r17 : R17State
  r19 : R19State
  r21 : R21State
  r23 : R23State
  r25 : R25State
  deriving DecidableEq, Repr

def unifiedGateAdmit (b : UnifiedFrontierBundle) : Bool :=
  r1Admitted b.r1 && r2Accepted b.r2 && r3SinkAllowed b.r3 &&
    r4Promoted b.r4 && r6Admitted b.r6 && r11Admitted b.r11 &&
    r13Admitted b.r13 && r15Admitted b.r15 && r17Admitted b.r17 &&
    r19Admitted b.r19 && r21Admitted b.r21 && r23Admitted b.r23 &&
    r25Admitted b.r25

theorem unified_frontier_gate_sound (b : UnifiedFrontierBundle) :
    unifiedGateAdmit b = true ↔
      (r1Admitted b.r1 = true ∧
       r2Accepted b.r2 = true ∧
       r3SinkAllowed b.r3 = true ∧
       r4Promoted b.r4 = true ∧
       r6Admitted b.r6 = true ∧
       r11Admitted b.r11 = true ∧
       r13Admitted b.r13 = true ∧
       r15Admitted b.r15 = true ∧
       r17Admitted b.r17 = true ∧
       r19Admitted b.r19 = true ∧
       r21Admitted b.r21 = true ∧
       r23Admitted b.r23 = true ∧
       r25Admitted b.r25 = true) := by
  simp [unifiedGateAdmit, Bool.and_eq_true, and_assoc]

end DeterministicEngineering.Engineering.FrontierDefenseSoundness
