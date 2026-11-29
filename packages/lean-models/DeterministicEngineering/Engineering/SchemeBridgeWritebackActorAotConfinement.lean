/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement
import LeanPoo.Proof.Reuse
import DeterministicEngineering.Engineering.SandboxSymlinkArchiveConfinement

/-!
# SM42: Adversarial (`ADV-L4`) Scheme Bridge Write-Back, Bounded Actor/Boot & AOT Runner Confinement

Standalone objectified `LeanPoo` module (60th committed Lean module, zero edits to
`Core/Stability.lean`) formalizing four real `ADV-L4` boundary defects discovered
across `marlin-agent-app-server` and `marlin-gerbil-scheme`:

1. **`UnifiedSchemeBridge` Workspace Read/Command/Org-Bundle Confinement (`bridge_framework.rs`)**:
   `expand_workspace_path` expanded `~/` and arbitrary absolute/`..` paths outside
   `workspace_root`, `resolve_file_payload` and `execute_command` read outside,
   symlinked, and unbounded files via `fs::read`, and `collect_workspace_org_bundle`
   followed symlinked directories and `.org` files.
2. **Pre-Mkdir Atomic Write-Back (`SM21`) & Bounded Panic-Safe `SwrCache` (`bridge_framework.rs`)**:
   `write_workspace_file_atomic` called `fs::create_dir_all(parent)` BEFORE
   verifying `resolved.starts_with(&ws_canon)` (creating directories outside the
   workspace), staged to a shared PID-only temp file via symlink-following
   non-fsynced `fs::write`, and `SwrCache` grew without entry caps or RAII
   `in_flight` release on panic.
3. **Bounded `SchemeBridgeActor` Mailbox & Trusted Binary-First Scheme Boot (`scheme_bridge_actor.rs`, `bin/marlin_app_server.rs`)**:
   `SchemeBridgeActor::bootstrap` created an unbounded `mpsc::channel()` without
   payload or control-char validation, while `marlin-app-server::resolve_scheme_dir`
   prioritized untrusted `MARLIN_BRIDGE_WORKSPACE_ROOT/scheme` and `cwd/scheme`
   ahead of binary-owned `gerbil_package_root()` and followed symlinks.
4. **Bounded AOT Link-Unit Subprocess Capture & Non-Symlink Object Auditing (`aot_runtime/linked/run.rs`)**:
   `run_aot_command` executed `Command::new().output()` without `Stdio::null()`,
   output byte ceilings, or timeout termination, while `object_file_symbol_names`
   read symlinked/unbounded object files via raw `fs::read`.
-/

namespace DeterministicEngineering.Engineering.SchemeBridgeWritebackActorAotConfinement

open LeanPoo.Functional.ObjectContract
open DeterministicEngineering.Engineering.SandboxSymlinkArchiveConfinement

/-- Scheme bridge read/bundle admission predicate: canonical root confinement, non-symlink regular file, and bounded file/bundle bytes. -/
def schemeBridgeReadAdmitted
    (canonicalInsideRoot : Bool)
    (regularNonSymlink : Bool)
    (fileBytes maxFileBytes : Nat) : Bool :=
  canonicalInsideRoot && regularNonSymlink && (fileBytes ≤ maxFileBytes)

/-- Scheme bridge atomic write-back and SwrCache admission predicate: confined before mkdir, exclusive create_new+fsync staging, bounded write bytes, and bounded SwrCache entries. -/
def writebackAndSwrAdmitted
    (confinedBeforeMkdir : Bool)
    (symlinkFreeCreateNewFsync : Bool)
    (writeBytes maxWriteBytes : Nat)
    (swrEntries maxSwrEntries : Nat) : Bool :=
  confinedBeforeMkdir &&
  symlinkFreeCreateNewFsync &&
  (writeBytes ≤ maxWriteBytes) &&
  (swrEntries ≤ maxSwrEntries)

/-- SchemeBridgeActor mailbox and marlin-app-server bootstrap admission predicate: trusted non-symlink scheme dir, bounded payload, and bounded sync_channel depth. -/
def actorAndBootAdmitted
    (trustedNonSymlinkSchemeRoot : Bool)
    (payloadBytes maxPayloadBytes : Nat)
    (pendingReqs maxPendingReqs : Nat) : Bool :=
  trustedNonSymlinkSchemeRoot &&
  (payloadBytes ≤ maxPayloadBytes) &&
  (pendingReqs < maxPendingReqs)

/-- AOT compiler runner and object symbol audit admission predicate: null stdin + bounded pipe/timeout, non-symlink output/object, and bounded object size. -/
def aotRunnerAndObjectAdmitted
    (boundedPipeAndTimeout : Bool)
    (objectNonSymlink : Bool)
    (objectBytes maxObjectBytes : Nat) : Bool :=
  boundedPipeAndTimeout && objectNonSymlink && (objectBytes ≤ maxObjectBytes)

/-- Security and steady-state posture of Scheme bridge, actor/boot, and AOT runner boundaries. -/
structure SchemeBridgeAotConfinementConfig where
  enforcesSchemeReadBundleConfinement : Bool
  enforcesAtomicWritebackAndSwrBound : Bool
  enforcesBoundedActorAndTrustedBoot : Bool
  enforcesBoundedAotAndNonSymlinkObject : Bool
  pressureTier : AdversarialPressureTier
  deriving DecidableEq, Repr

/-- Whether a configuration satisfies strict SM42 confinement. -/
def strictSm42Admitted (c : SchemeBridgeAotConfinementConfig) : Bool :=
  c.enforcesSchemeReadBundleConfinement &&
  c.enforcesAtomicWritebackAndSwrBound &&
  c.enforcesBoundedActorAndTrustedBoot &&
  c.enforcesBoundedAotAndNonSymlinkObject &&
  c.pressureTier.meetsMinimumFloor

/-- Whether any of the 4 SM42 hostile exploit classes remain reachable. -/
def anySm42ExploitReachable (c : SchemeBridgeAotConfinementConfig) : Bool :=
  !c.enforcesSchemeReadBundleConfinement ||
  !c.enforcesAtomicWritebackAndSwrBound ||
  !c.enforcesBoundedActorAndTrustedBoot ||
  !c.enforcesBoundedAotAndNonSymlinkObject

/-- Canonical hardened SM42 posture. -/
def hardenedSm42Config : SchemeBridgeAotConfinementConfig :=
  { enforcesSchemeReadBundleConfinement := true
    enforcesAtomicWritebackAndSwrBound := true
    enforcesBoundedActorAndTrustedBoot := true
    enforcesBoundedAotAndNonSymlinkObject := true
    pressureTier := .l4HostileAttack }

def defectiveReadBundlePosture : SchemeBridgeAotConfinementConfig :=
  { hardenedSm42Config with enforcesSchemeReadBundleConfinement := false }

def defectiveWritebackSwrPosture : SchemeBridgeAotConfinementConfig :=
  { hardenedSm42Config with enforcesAtomicWritebackAndSwrBound := false }

def defectiveActorBootPosture : SchemeBridgeAotConfinementConfig :=
  { hardenedSm42Config with enforcesBoundedActorAndTrustedBoot := false }

def defectiveAotRunnerPosture : SchemeBridgeAotConfinementConfig :=
  { hardenedSm42Config with enforcesBoundedAotAndNonSymlinkObject := false }

def defectiveGentleTierPosture : SchemeBridgeAotConfinementConfig :=
  { hardenedSm42Config with pressureTier := .l1Gentle }

/-- Theorem 1: Escaping, symlinked, or oversize Scheme bridge reads and bundles fail closed. -/
theorem sm42_scheme_read_bundle_fail_closed (bytes maxBytes : Nat) :
    schemeBridgeReadAdmitted false true bytes maxBytes = false ∧
    schemeBridgeReadAdmitted true false bytes maxBytes = false ∧
    schemeBridgeReadAdmitted true true (maxBytes + 1) maxBytes = false ∧
    schemeBridgeReadAdmitted true true 4096 524288 = true := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · simp [schemeBridgeReadAdmitted]
  · simp [schemeBridgeReadAdmitted]
  · simp [schemeBridgeReadAdmitted]
  · decide

/-- Theorem 2: Pre-check mkdir escapes, shared-tmp/non-fsync writes, oversize writes, and uncapped SwrCache fail closed. -/
theorem sm42_writeback_and_swr_fail_closed (wBytes maxW entries maxEntries : Nat) :
    writebackAndSwrAdmitted false true wBytes maxW entries maxEntries = false ∧
    writebackAndSwrAdmitted true false wBytes maxW entries maxEntries = false ∧
    writebackAndSwrAdmitted true true (maxW + 1) maxW entries maxEntries = false ∧
    writebackAndSwrAdmitted true true wBytes wBytes (maxEntries + 1) maxEntries = false ∧
    writebackAndSwrAdmitted true true 1024 524288 64 256 = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp [writebackAndSwrAdmitted]
  · simp [writebackAndSwrAdmitted]
  · simp [writebackAndSwrAdmitted]; omega
  · simp [writebackAndSwrAdmitted]
  · decide

/-- Theorem 3: Untrusted CWD/workspace Scheme roots, oversize actor payloads, and saturated actor queues fail closed. -/
theorem sm42_actor_and_boot_fail_closed (payload maxPayload pending cap : Nat) :
    actorAndBootAdmitted false payload maxPayload pending cap = false ∧
    actorAndBootAdmitted true (maxPayload + 1) maxPayload pending cap = false ∧
    actorAndBootAdmitted true payload maxPayload cap cap = false ∧
    actorAndBootAdmitted true 2048 524288 0 64 = true := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · simp [actorAndBootAdmitted]
  · simp [actorAndBootAdmitted]; omega
  · simp [actorAndBootAdmitted]
  · decide

/-- Theorem 4: Unbounded AOT captures, symlinked objects, and oversize object files fail closed. -/
theorem sm42_aot_runner_and_object_fail_closed (objBytes maxObj : Nat) :
    aotRunnerAndObjectAdmitted false true objBytes maxObj = false ∧
    aotRunnerAndObjectAdmitted true false objBytes maxObj = false ∧
    aotRunnerAndObjectAdmitted true true (maxObj + 1) maxObj = false ∧
    aotRunnerAndObjectAdmitted true true 65536 67108864 = true := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · simp [aotRunnerAndObjectAdmitted]
  · simp [aotRunnerAndObjectAdmitted]
  · simp [aotRunnerAndObjectAdmitted]
  · decide

/-- Theorem 5: Strict SM42 admission eliminates all 4 Scheme bridge / actor / AOT exploit classes. -/
theorem sm42_strict_admission_eliminates_all_exploits (c : SchemeBridgeAotConfinementConfig)
    (h : strictSm42Admitted c = true) :
    anySm42ExploitReachable c = false := by
  cases c with
  | mk rd wb act aot tier =>
    simp [strictSm42Admitted] at h
    rcases h with ⟨⟨⟨⟨hr, hw⟩, ha⟩, ho⟩, _⟩
    subst hr; subst hw; subst ha; subst ho
    rfl

/-- Theorem 6: Gentle ADV-L1/ADV-L2 pressure tiers fail mandatory SM42 admission. -/
theorem sm42_gentle_pressure_rejected (c : SchemeBridgeAotConfinementConfig)
    (htier : c.pressureTier = .l1Gentle ∨ c.pressureTier = .l2Edge) :
    strictSm42Admitted c = false := by
  rcases htier with h1 | h2
  · simp [strictSm42Admitted, h1, AdversarialPressureTier.meetsMinimumFloor, AdversarialPressureTier.rank]
  · simp [strictSm42Admitted, h2, AdversarialPressureTier.meetsMinimumFloor, AdversarialPressureTier.rank]

/-- Theorem 7: Positive countermodels prove every defective config exposes live exploits while hardened config is clean. -/
theorem sm42_defective_configs_expose_live_exploits :
    anySm42ExploitReachable defectiveReadBundlePosture = true ∧
    anySm42ExploitReachable defectiveWritebackSwrPosture = true ∧
    anySm42ExploitReachable defectiveActorBootPosture = true ∧
    anySm42ExploitReachable defectiveAotRunnerPosture = true ∧
    strictSm42Admitted defectiveGentleTierPosture = false ∧
    strictSm42Admitted hardenedSm42Config = true ∧
    anySm42ExploitReachable hardenedSm42Config = false := by
  decide

/-! ## LeanPoo ObjectContract Refinement & Proof Reuse/Close -/

inductive SchemeBridgeAotKey where
  | schemeReadBundleConfinement
  | atomicWritebackAndSwrBound
  | boundedActorAndTrustedBoot
  | boundedAotAndNonSymlinkObject
  | pressureTier
  deriving DecidableEq, Repr

inductive SchemeBridgeAotIssue where
  | schemeBridgeReadOrBundleEscape
  | precheckMkdirSharedTmpOrSwrBloat
  | actorQueueFloodOrUntrustedSchemeBoot
  | aotUnboundedOutputOrSymlinkObject
  | insufficientAdversarialPressure
  deriving DecidableEq, Repr

private def schemeBridgeAotView :
    View SchemeBridgeAotConfinementConfig SchemeBridgeAotKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def baseSchemeBridgeAotContract :
    Contract SchemeBridgeAotConfinementConfig SchemeBridgeAotKey Unit SchemeBridgeAotIssue where
  view := schemeBridgeAotView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    (if cfg.enforcesSchemeReadBundleConfinement then [] else [.rejected path .schemeBridgeReadOrBundleEscape]) ++
    (if cfg.enforcesAtomicWritebackAndSwrBound then [] else [.rejected path .precheckMkdirSharedTmpOrSwrBloat]) ++
    (if cfg.enforcesBoundedActorAndTrustedBoot then [] else [.rejected path .actorQueueFloodOrUntrustedSchemeBoot]) ++
    (if cfg.enforcesBoundedAotAndNonSymlinkObject then [] else [.rejected path .aotUnboundedOutputOrSymlinkObject])
  validInventory := Or.inl rfl

def marlinSchemeBridgeAotContract :
    Contract SchemeBridgeAotConfinementConfig SchemeBridgeAotKey Unit SchemeBridgeAotIssue :=
  refine baseSchemeBridgeAotContract fun cfg path =>
    if cfg.pressureTier.meetsMinimumFloor then []
    else [.rejected path .insufficientAdversarialPressure]

/-- Theorem 8: Refined Marlin SM42 contract preserves base rejections and requires ADV-L3+ floor. -/
theorem sm42_marlin_contract_refinement_laws
    (cfg : SchemeBridgeAotConfinementConfig) (path : List SchemeBridgeAotKey) :
    (diagnose baseSchemeBridgeAotContract cfg path ≠ [] →
      diagnose marlinSchemeBridgeAotContract cfg path ≠ []) ∧
    (diagnose marlinSchemeBridgeAotContract cfg path = [] ↔
      diagnose baseSchemeBridgeAotContract cfg path = [] ∧
      (if cfg.pressureTier.meetsMinimumFloor then []
       else [Issue.rejected path SchemeBridgeAotIssue.insufficientAdversarialPressure]) = []) :=
  ⟨refine_preserves_rejection baseSchemeBridgeAotContract _ cfg path,
   refine_accepts_iff baseSchemeBridgeAotContract _ cfg path⟩

inductive SchemeBridgeAotProofKey where
  | schemeReadBundleConfinement
  | atomicWritebackAndSwrBound
  | boundedActorAndTrustedBoot
  | boundedAotAndNonSymlinkObject
  | pressureTier
  | bundleDisplayFormat
  deriving DecidableEq

abbrev SchemeBridgeAotProofValue : SchemeBridgeAotProofKey → Type
  | .schemeReadBundleConfinement => Bool
  | .atomicWritebackAndSwrBound => Bool
  | .boundedActorAndTrustedBoot => Bool
  | .boundedAotAndNonSymlinkObject => Bool
  | .pressureTier => AdversarialPressureTier
  | .bundleDisplayFormat => Nat

def schemeBridgeAotObligation :
    LeanPoo.Proof.Obligation SchemeBridgeAotProofKey SchemeBridgeAotProofValue where
  dependencies := [
    .schemeReadBundleConfinement,
    .atomicWritebackAndSwrBound,
    .boundedActorAndTrustedBoot,
    .boundedAotAndNonSymlinkObject,
    .pressureTier
  ]
  holds := fun s =>
    s .schemeReadBundleConfinement = true ∧
    s .atomicWritebackAndSwrBound = true ∧
    s .boundedActorAndTrustedBoot = true ∧
    s .boundedAotAndNonSymlinkObject = true ∧
    (s .pressureTier).meetsMinimumFloor = true
  stable := by
    intro before after same holds
    have h1 : before .schemeReadBundleConfinement = after .schemeReadBundleConfinement :=
      same .schemeReadBundleConfinement (by simp)
    have h2 : before .atomicWritebackAndSwrBound = after .atomicWritebackAndSwrBound :=
      same .atomicWritebackAndSwrBound (by simp)
    have h3 : before .boundedActorAndTrustedBoot = after .boundedActorAndTrustedBoot :=
      same .boundedActorAndTrustedBoot (by simp)
    have h4 : before .boundedAotAndNonSymlinkObject = after .boundedAotAndNonSymlinkObject :=
      same .boundedAotAndNonSymlinkObject (by simp)
    have h5 : before .pressureTier = after .pressureTier :=
      same .pressureTier (by simp)
    simpa [h1, h2, h3, h4, h5] using holds

def baselineSchemeBridgeAotProof :
    LeanPoo.Proof.ProofObject SchemeBridgeAotProofKey SchemeBridgeAotProofValue where
  state := fun
    | .schemeReadBundleConfinement => true
    | .atomicWritebackAndSwrBound => true
    | .boundedActorAndTrustedBoot => true
    | .boundedAotAndNonSymlinkObject => true
    | .pressureTier => .l4HostileAttack
    | .bundleDisplayFormat => 1
  obligations := [schemeBridgeAotObligation]

/-- Theorem 9: Baseline ADV-L4 SM42 proof is certified. -/
theorem sm42_baseline_certified :
    LeanPoo.Proof.Certificate baselineSchemeBridgeAotProof := by
  intro obligation member
  have hEq : obligation = schemeBridgeAotObligation := by
    simpa [baselineSchemeBridgeAotProof] using member
  subst obligation
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

def bundleDisplayPatch :
    LeanPoo.Proof.Patch SchemeBridgeAotProofKey SchemeBridgeAotProofValue :=
  LeanPoo.Proof.Patch.set .bundleDisplayFormat 2

/-- Theorem 10: Tuning non-security bundle display formatting leaves SM42 obligations untouched. -/
theorem sm42_obligation_untouched_by_display_tuning :
    LeanPoo.Proof.unaffected schemeBridgeAotObligation bundleDisplayPatch := by
  intro key dep touched
  have hKey : key = .bundleDisplayFormat := by
    simpa [bundleDisplayPatch, LeanPoo.Proof.Patch.set] using touched
  subst key
  simp [schemeBridgeAotObligation] at dep

/-- Theorem 11: Non-security display tuning cleanly reuses and closes the LeanPoo certificate. -/
theorem sm42_display_tuning_reuses_and_closes_certificate :
    schemeBridgeAotObligation.holds
      (LeanPoo.Proof.append baselineSchemeBridgeAotProof bundleDisplayPatch).state ∧
    LeanPoo.Proof.Certificate
      (LeanPoo.Proof.append baselineSchemeBridgeAotProof bundleDisplayPatch) := by
  refine ⟨?_, ?_⟩
  · exact LeanPoo.Proof.reuse baselineSchemeBridgeAotProof bundleDisplayPatch
      sm42_baseline_certified schemeBridgeAotObligation
      (by simp [baselineSchemeBridgeAotProof]) sm42_obligation_untouched_by_display_tuning
  · apply LeanPoo.Proof.close baselineSchemeBridgeAotProof bundleDisplayPatch
      sm42_baseline_certified
    · intro obligation member affected
      have hEq : obligation = schemeBridgeAotObligation := by
        simpa [baselineSchemeBridgeAotProof] using member
      subst obligation
      exact False.elim (affected sm42_obligation_untouched_by_display_tuning)
    · intro obligation member
      simp [bundleDisplayPatch, LeanPoo.Proof.Patch.set] at member

def readBundleRegressionPatch :
    LeanPoo.Proof.Patch SchemeBridgeAotProofKey SchemeBridgeAotProofValue :=
  LeanPoo.Proof.Patch.set .schemeReadBundleConfinement false

def writebackSwrRegressionPatch :
    LeanPoo.Proof.Patch SchemeBridgeAotProofKey SchemeBridgeAotProofValue :=
  LeanPoo.Proof.Patch.set .atomicWritebackAndSwrBound false

def actorBootRegressionPatch :
    LeanPoo.Proof.Patch SchemeBridgeAotProofKey SchemeBridgeAotProofValue :=
  LeanPoo.Proof.Patch.set .boundedActorAndTrustedBoot false

def aotRunnerRegressionPatch :
    LeanPoo.Proof.Patch SchemeBridgeAotProofKey SchemeBridgeAotProofValue :=
  LeanPoo.Proof.Patch.set .boundedAotAndNonSymlinkObject false

/-- Theorem 12: Regressing any of the 4 SM42 defenses invalidates LeanPoo certificate reuse. -/
theorem sm42_regressions_invalidate_reuse :
    ¬ LeanPoo.Proof.unaffected schemeBridgeAotObligation readBundleRegressionPatch ∧
    ¬ LeanPoo.Proof.unaffected schemeBridgeAotObligation writebackSwrRegressionPatch ∧
    ¬ LeanPoo.Proof.unaffected schemeBridgeAotObligation actorBootRegressionPatch ∧
    ¬ LeanPoo.Proof.unaffected schemeBridgeAotObligation aotRunnerRegressionPatch := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro h
    exact h .schemeReadBundleConfinement (by simp [schemeBridgeAotObligation])
      (by simp [readBundleRegressionPatch, LeanPoo.Proof.Patch.set])
  · intro h
    exact h .atomicWritebackAndSwrBound (by simp [schemeBridgeAotObligation])
      (by simp [writebackSwrRegressionPatch, LeanPoo.Proof.Patch.set])
  · intro h
    exact h .boundedActorAndTrustedBoot (by simp [schemeBridgeAotObligation])
      (by simp [actorBootRegressionPatch, LeanPoo.Proof.Patch.set])
  · intro h
    exact h .boundedAotAndNonSymlinkObject (by simp [schemeBridgeAotObligation])
      (by simp [aotRunnerRegressionPatch, LeanPoo.Proof.Patch.set])

end DeterministicEngineering.Engineering.SchemeBridgeWritebackActorAotConfinement
