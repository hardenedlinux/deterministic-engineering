/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import LeanPoo.Functional.ObjectContract
import LeanPoo.Functional.ObjectContractRefinement
import LeanPoo.Proof.Reuse
import DeterministicEngineering.Engineering.SandboxSymlinkArchiveConfinement

/-!
# SM41: Adversarial (`ADV-L4`) MyGo Host FS, Subprocess, Gateway Config & TLS/Magit Confinement

Standalone objectified `LeanPoo` module (59th committed Lean module, zero edits to
`Core/Stability.lean`) formalizing four real `ADV-L4` boundary defects discovered
in `marlin-agent-app-server/src/mygo_host`:

1. **Workspace FS Confinement, Bounded Regular-File Streaming & Index Cap (`fs_bridge.rs`)**:
   `resolve_path` expanded `~`, arbitrary absolute paths, `..` traversal, and
   outbound symlinks outside `default_root`; `read_file_record` slurped entire
   unbounded files via `fs::read(&abs)` before slicing to `MAX_READ_BYTES`; and
   `RESIDENT_SEARCH_INDEXES` grew without eviction bounds.
2. **Scrubbed `git ls-files` Subprocess & Symlink-Refusing Atomic Bookmarks (`fs_bridge.rs`)**:
   `scan_project_files_git` spawned `Command::new("git")` inheriting hostile
   `GIT_*` env and honoring repo-local `core.fsmonitor` / `core.hooksPath`
   (RCE on untrusted repos) with unbounded `.output()`, while bookmark loading
   and saving followed symlinks and overwrote targets non-atomically via
   `fs::write`.
3. **Host Model Gateway TOML Config Hygiene (`config.rs`)**:
   `load_live_gateway_from_env` read symlinked/unbounded TOML via
   `fs::read_to_string`, accepted ambient OS/loader `credential_env` names
   (`PATH`/`HOME`/`LD_*`), remote cleartext `http://` endpoints, unbounded
   `timeout_seconds`, and uncapped `[models.*]` route counts.
4. **Fail-Closed Host TLS Configuration & Confined Flag-Free Magit Boundary (`runner.rs`, `magit_bridge.rs`)**:
   Half-configured TLS (only `MARLIN_BRIDGE_TLS_CERT` or only `MARLIN_BRIDGE_TLS_KEY`)
   silently downgraded to plaintext HTTP/2, TLS PEM loading used symlink-following
   unbounded `fs::read` without `0o600` private-key permission verification,
   `MARLIN_BRIDGE_CHUNK_DELAY_MS` was uncapped, `parse_magit_ui_command` accepted
   `-`-prefixed flag injection and `..` traversal, `repo_override` / `vault_dir`
   escaped `workspace_root`, and `joint_audits` grew without bound.
-/

namespace DeterministicEngineering.Engineering.MygoHostFsConfigTlsMagitConfinement

open LeanPoo.Functional.ObjectContract
open DeterministicEngineering.Engineering.SandboxSymlinkArchiveConfinement

/-- Workspace FS admission predicate: canonical root confinement, regular non-symlink file, bounded read size, and bounded resident search index slots. -/
def workspaceFsAdmitted
    (canonicalInsideRoot : Bool)
    (regularNonSymlink : Bool)
    (readBytes maxReadBytes : Nat)
    (residentIndexes maxIndexes : Nat) : Bool :=
  canonicalInsideRoot &&
  regularNonSymlink &&
  (readBytes ≤ maxReadBytes) &&
  (residentIndexes ≤ maxIndexes)

/-- Git subprocess and bookmark persistence admission predicate: env-scrubbed + fsmonitor-disabled git, bounded stdout, and symlink-refusing atomic bookmark write. -/
def gitAndBookmarkAdmitted
    (envScrubbedAndFsmonitorDisabled : Bool)
    (gitStdoutBytes maxGitBytes : Nat)
    (bookmarkSymlinkFree : Bool)
    (atomicCreateNewRename : Bool) : Bool :=
  envScrubbedAndFsmonitorDisabled &&
  (gitStdoutBytes ≤ maxGitBytes) &&
  bookmarkSymlinkFree &&
  atomicCreateNewRename

/-- Host model gateway TOML config admission predicate: non-symlink bounded config, safe non-ambient credential env, HTTPS-or-loopback endpoint, bounded timeout and route count. -/
def hostGatewayConfigAdmitted
    (configRegularNonSymlink : Bool)
    (configBytes maxConfigBytes : Nat)
    (safeCredentialEnv : Bool)
    (httpsOrLoopbackEndpoint : Bool)
    (timeoutSecs minTimeout maxTimeout : Nat)
    (routeCount maxRoutes : Nat) : Bool :=
  configRegularNonSymlink &&
  (configBytes ≤ maxConfigBytes) &&
  safeCredentialEnv &&
  httpsOrLoopbackEndpoint &&
  (minTimeout ≤ timeoutSecs) &&
  (timeoutSecs ≤ maxTimeout) &&
  (routeCount ≤ maxRoutes)

/-- Host TLS and Magit command/audit admission predicate: paired fail-closed TLS (not half-configured), non-symlink private-perm bounded PEMs, flag/traversal-free confined Magit args, and bounded joint_audits. -/
def tlsAndMagitAdmitted
    (tlsPairedNotHalfConfigured : Bool)
    (pemSymlinkFreePrivateKey : Bool)
    (magitArgSafeAndConfined : Bool)
    (jointAudits maxJointAudits : Nat) : Bool :=
  tlsPairedNotHalfConfigured &&
  pemSymlinkFreePrivateKey &&
  magitArgSafeAndConfined &&
  (jointAudits ≤ maxJointAudits)

/-- Security and steady-state posture of MyGo host FS, Git/bookmark, model gateway config, and TLS/Magit boundaries. -/
structure MygoHostConfinementConfig where
  enforcesWorkspaceFsConfinement : Bool
  enforcesScrubbedGitAndAtomicBookmark : Bool
  enforcesHostGatewayConfigHygiene : Bool
  enforcesTlsFailClosedAndMagitBoundary : Bool
  pressureTier : AdversarialPressureTier
  deriving DecidableEq, Repr

/-- Whether a configuration satisfies strict SM41 confinement. -/
def strictSm41Admitted (c : MygoHostConfinementConfig) : Bool :=
  c.enforcesWorkspaceFsConfinement &&
  c.enforcesScrubbedGitAndAtomicBookmark &&
  c.enforcesHostGatewayConfigHygiene &&
  c.enforcesTlsFailClosedAndMagitBoundary &&
  c.pressureTier.meetsMinimumFloor

/-- Whether any of the 4 SM41 hostile exploit classes remain reachable. -/
def anySm41ExploitReachable (c : MygoHostConfinementConfig) : Bool :=
  !c.enforcesWorkspaceFsConfinement ||
  !c.enforcesScrubbedGitAndAtomicBookmark ||
  !c.enforcesHostGatewayConfigHygiene ||
  !c.enforcesTlsFailClosedAndMagitBoundary

/-- Canonical hardened SM41 posture. -/
def hardenedSm41Config : MygoHostConfinementConfig :=
  { enforcesWorkspaceFsConfinement := true
    enforcesScrubbedGitAndAtomicBookmark := true
    enforcesHostGatewayConfigHygiene := true
    enforcesTlsFailClosedAndMagitBoundary := true
    pressureTier := .l4HostileAttack }

def defectiveWorkspaceFsPosture : MygoHostConfinementConfig :=
  { hardenedSm41Config with enforcesWorkspaceFsConfinement := false }

def defectiveGitBookmarkPosture : MygoHostConfinementConfig :=
  { hardenedSm41Config with enforcesScrubbedGitAndAtomicBookmark := false }

def defectiveHostConfigPosture : MygoHostConfinementConfig :=
  { hardenedSm41Config with enforcesHostGatewayConfigHygiene := false }

def defectiveTlsMagitPosture : MygoHostConfinementConfig :=
  { hardenedSm41Config with enforcesTlsFailClosedAndMagitBoundary := false }

def defectiveGentleTierPosture : MygoHostConfinementConfig :=
  { hardenedSm41Config with pressureTier := .l1Gentle }

/-- Theorem 1: Escaping paths, symlinks/FIFOs, oversize reads, and uncapped search index maps fail closed. -/
theorem sm41_workspace_fs_confinement_fail_closed (bytes maxBytes idx maxIdx : Nat) :
    workspaceFsAdmitted false true bytes maxBytes idx maxIdx = false ∧
    workspaceFsAdmitted true false bytes maxBytes idx maxIdx = false ∧
    workspaceFsAdmitted true true (maxBytes + 1) maxBytes idx maxIdx = false ∧
    workspaceFsAdmitted true true bytes bytes (maxIdx + 1) maxIdx = false ∧
    workspaceFsAdmitted true true 4096 262144 4 16 = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp [workspaceFsAdmitted]
  · simp [workspaceFsAdmitted]
  · simp [workspaceFsAdmitted]; omega
  · simp [workspaceFsAdmitted]
  · decide

/-- Theorem 2: Unscrubbed git subprocesses, oversize stdout, symlinked bookmark paths, and non-atomic writes fail closed. -/
theorem sm41_git_subprocess_and_bookmark_fail_closed (outBytes maxOut : Nat) :
    gitAndBookmarkAdmitted false outBytes maxOut true true = false ∧
    gitAndBookmarkAdmitted true (maxOut + 1) maxOut true true = false ∧
    gitAndBookmarkAdmitted true outBytes maxOut false true = false ∧
    gitAndBookmarkAdmitted true outBytes maxOut true false = false ∧
    gitAndBookmarkAdmitted true 8192 4194304 true true = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp [gitAndBookmarkAdmitted]
  · simp [gitAndBookmarkAdmitted]
  · simp [gitAndBookmarkAdmitted]
  · simp [gitAndBookmarkAdmitted]
  · decide

/-- Theorem 3: Symlink/oversize TOML, ambient credential_env, remote cleartext http://, out-of-range timeouts, and route fan-out fail closed. -/
theorem sm41_host_gateway_config_hygiene_fail_closed (cfgBytes maxCfg routes maxRoutes : Nat) :
    hostGatewayConfigAdmitted false cfgBytes maxCfg true true 120 1 600 routes maxRoutes = false ∧
    hostGatewayConfigAdmitted true (maxCfg + 1) maxCfg true true 120 1 600 routes maxRoutes = false ∧
    hostGatewayConfigAdmitted true cfgBytes maxCfg false true 120 1 600 routes maxRoutes = false ∧
    hostGatewayConfigAdmitted true cfgBytes maxCfg true false 120 1 600 routes maxRoutes = false ∧
    hostGatewayConfigAdmitted true cfgBytes maxCfg true true 0 1 600 routes maxRoutes = false ∧
    hostGatewayConfigAdmitted true cfgBytes maxCfg true true 601 1 600 routes maxRoutes = false ∧
    hostGatewayConfigAdmitted true cfgBytes cfgBytes true true 120 1 600 (maxRoutes + 1) maxRoutes = false ∧
    hostGatewayConfigAdmitted true 2048 262144 true true 120 1 600 4 64 = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp [hostGatewayConfigAdmitted]
  · simp [hostGatewayConfigAdmitted]; omega
  · simp [hostGatewayConfigAdmitted]
  · simp [hostGatewayConfigAdmitted]
  · simp [hostGatewayConfigAdmitted]
  · simp [hostGatewayConfigAdmitted]
  · simp [hostGatewayConfigAdmitted]
  · decide

/-- Theorem 4: Half-configured TLS, symlinked/world-readable keys, Magit flag/path injection, and unbounded joint audits fail closed. -/
theorem sm41_tls_and_magit_boundary_fail_closed (audits maxAudits : Nat) :
    tlsAndMagitAdmitted false true true audits maxAudits = false ∧
    tlsAndMagitAdmitted true false true audits maxAudits = false ∧
    tlsAndMagitAdmitted true true false audits maxAudits = false ∧
    tlsAndMagitAdmitted true true true (maxAudits + 1) maxAudits = false ∧
    tlsAndMagitAdmitted true true true 16 512 = true := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp [tlsAndMagitAdmitted]
  · simp [tlsAndMagitAdmitted]
  · simp [tlsAndMagitAdmitted]
  · simp [tlsAndMagitAdmitted]
  · decide

/-- Theorem 5: Strict SM41 admission eliminates all 4 MyGo host exploit classes. -/
theorem sm41_strict_admission_eliminates_all_exploits (c : MygoHostConfinementConfig)
    (h : strictSm41Admitted c = true) :
    anySm41ExploitReachable c = false := by
  cases c with
  | mk fs git cfg tls tier =>
    simp [strictSm41Admitted] at h
    rcases h with ⟨⟨⟨⟨hf, hg⟩, hc⟩, ht⟩, _⟩
    subst hf; subst hg; subst hc; subst ht
    rfl

/-- Theorem 6: Gentle ADV-L1/ADV-L2 pressure tiers fail mandatory SM41 admission. -/
theorem sm41_gentle_pressure_rejected (c : MygoHostConfinementConfig)
    (htier : c.pressureTier = .l1Gentle ∨ c.pressureTier = .l2Edge) :
    strictSm41Admitted c = false := by
  rcases htier with h1 | h2
  · simp [strictSm41Admitted, h1, AdversarialPressureTier.meetsMinimumFloor, AdversarialPressureTier.rank]
  · simp [strictSm41Admitted, h2, AdversarialPressureTier.meetsMinimumFloor, AdversarialPressureTier.rank]

/-- Theorem 7: Positive countermodels prove every defective config exposes live exploits while hardened config is clean. -/
theorem sm41_defective_configs_expose_live_exploits :
    anySm41ExploitReachable defectiveWorkspaceFsPosture = true ∧
    anySm41ExploitReachable defectiveGitBookmarkPosture = true ∧
    anySm41ExploitReachable defectiveHostConfigPosture = true ∧
    anySm41ExploitReachable defectiveTlsMagitPosture = true ∧
    strictSm41Admitted defectiveGentleTierPosture = false ∧
    strictSm41Admitted hardenedSm41Config = true ∧
    anySm41ExploitReachable hardenedSm41Config = false := by
  decide

/-! ## LeanPoo ObjectContract Refinement & Proof Reuse/Close -/

inductive MygoHostConfinementKey where
  | workspaceFsConfinement
  | scrubbedGitAndAtomicBookmark
  | hostGatewayConfigHygiene
  | tlsFailClosedAndMagitBoundary
  | pressureTier
  deriving DecidableEq, Repr

inductive MygoHostConfinementIssue where
  | workspaceFsEscapeOrUnboundedRead
  | gitFsmonitorHijackOrSymlinkBookmark
  | hostConfigAmbientCredOrCleartext
  | tlsHalfDowngradeOrMagitFlagInjection
  | insufficientAdversarialPressure
  deriving DecidableEq, Repr

private def mygoHostConfinementView :
    View MygoHostConfinementConfig MygoHostConfinementKey Unit where
  isObject := fun _ => true
  prototype := fun _ => true
  names := fun _ => []
  lookup := fun _ _ => none

def baseMygoHostConfinementContract :
    Contract MygoHostConfinementConfig MygoHostConfinementKey Unit MygoHostConfinementIssue where
  view := mygoHostConfinementView
  fields := []
  strict := true
  constraints := []
  obligations := fun cfg path =>
    (if cfg.enforcesWorkspaceFsConfinement then [] else [.rejected path .workspaceFsEscapeOrUnboundedRead]) ++
    (if cfg.enforcesScrubbedGitAndAtomicBookmark then [] else [.rejected path .gitFsmonitorHijackOrSymlinkBookmark]) ++
    (if cfg.enforcesHostGatewayConfigHygiene then [] else [.rejected path .hostConfigAmbientCredOrCleartext]) ++
    (if cfg.enforcesTlsFailClosedAndMagitBoundary then [] else [.rejected path .tlsHalfDowngradeOrMagitFlagInjection])
  validInventory := Or.inl rfl

def marlinMygoHostConfinementContract :
    Contract MygoHostConfinementConfig MygoHostConfinementKey Unit MygoHostConfinementIssue :=
  refine baseMygoHostConfinementContract fun cfg path =>
    if cfg.pressureTier.meetsMinimumFloor then []
    else [.rejected path .insufficientAdversarialPressure]

/-- Theorem 8: Refined Marlin SM41 contract preserves base rejections and requires ADV-L3+ floor. -/
theorem sm41_marlin_contract_refinement_laws
    (cfg : MygoHostConfinementConfig) (path : List MygoHostConfinementKey) :
    (diagnose baseMygoHostConfinementContract cfg path ≠ [] →
      diagnose marlinMygoHostConfinementContract cfg path ≠ []) ∧
    (diagnose marlinMygoHostConfinementContract cfg path = [] ↔
      diagnose baseMygoHostConfinementContract cfg path = [] ∧
      (if cfg.pressureTier.meetsMinimumFloor then []
       else [Issue.rejected path MygoHostConfinementIssue.insufficientAdversarialPressure]) = []) :=
  ⟨refine_preserves_rejection baseMygoHostConfinementContract _ cfg path,
   refine_accepts_iff baseMygoHostConfinementContract _ cfg path⟩

inductive MygoHostProofKey where
  | workspaceFsConfinement
  | scrubbedGitAndAtomicBookmark
  | hostGatewayConfigHygiene
  | tlsFailClosedAndMagitBoundary
  | pressureTier
  | swrRefreshSeconds
  deriving DecidableEq

abbrev MygoHostProofValue : MygoHostProofKey → Type
  | .workspaceFsConfinement => Bool
  | .scrubbedGitAndAtomicBookmark => Bool
  | .hostGatewayConfigHygiene => Bool
  | .tlsFailClosedAndMagitBoundary => Bool
  | .pressureTier => AdversarialPressureTier
  | .swrRefreshSeconds => Nat

def mygoHostConfinementObligation :
    LeanPoo.Proof.Obligation MygoHostProofKey MygoHostProofValue where
  dependencies := [
    .workspaceFsConfinement,
    .scrubbedGitAndAtomicBookmark,
    .hostGatewayConfigHygiene,
    .tlsFailClosedAndMagitBoundary,
    .pressureTier
  ]
  holds := fun s =>
    s .workspaceFsConfinement = true ∧
    s .scrubbedGitAndAtomicBookmark = true ∧
    s .hostGatewayConfigHygiene = true ∧
    s .tlsFailClosedAndMagitBoundary = true ∧
    (s .pressureTier).meetsMinimumFloor = true
  stable := by
    intro before after same holds
    have h1 : before .workspaceFsConfinement = after .workspaceFsConfinement :=
      same .workspaceFsConfinement (by simp)
    have h2 : before .scrubbedGitAndAtomicBookmark = after .scrubbedGitAndAtomicBookmark :=
      same .scrubbedGitAndAtomicBookmark (by simp)
    have h3 : before .hostGatewayConfigHygiene = after .hostGatewayConfigHygiene :=
      same .hostGatewayConfigHygiene (by simp)
    have h4 : before .tlsFailClosedAndMagitBoundary = after .tlsFailClosedAndMagitBoundary :=
      same .tlsFailClosedAndMagitBoundary (by simp)
    have h5 : before .pressureTier = after .pressureTier :=
      same .pressureTier (by simp)
    simpa [h1, h2, h3, h4, h5] using holds

def baselineMygoHostProof :
    LeanPoo.Proof.ProofObject MygoHostProofKey MygoHostProofValue where
  state := fun
    | .workspaceFsConfinement => true
    | .scrubbedGitAndAtomicBookmark => true
    | .hostGatewayConfigHygiene => true
    | .tlsFailClosedAndMagitBoundary => true
    | .pressureTier => .l4HostileAttack
    | .swrRefreshSeconds => 5
  obligations := [mygoHostConfinementObligation]

/-- Theorem 9: Baseline ADV-L4 SM41 proof is certified. -/
theorem sm41_baseline_certified :
    LeanPoo.Proof.Certificate baselineMygoHostProof := by
  intro obligation member
  have hEq : obligation = mygoHostConfinementObligation := by
    simpa [baselineMygoHostProof] using member
  subst obligation
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

def swrTuningPatch :
    LeanPoo.Proof.Patch MygoHostProofKey MygoHostProofValue :=
  LeanPoo.Proof.Patch.set .swrRefreshSeconds 10

/-- Theorem 10: Tuning SWR cache refresh cadence leaves SM41 security obligations untouched. -/
theorem sm41_obligation_untouched_by_swr_tuning :
    LeanPoo.Proof.unaffected mygoHostConfinementObligation swrTuningPatch := by
  intro key dep touched
  have hKey : key = .swrRefreshSeconds := by
    simpa [swrTuningPatch, LeanPoo.Proof.Patch.set] using touched
  subst key
  simp [mygoHostConfinementObligation] at dep

/-- Theorem 11: SWR cadence tuning cleanly reuses and closes the LeanPoo certificate. -/
theorem sm41_swr_tuning_reuses_and_closes_certificate :
    mygoHostConfinementObligation.holds
      (LeanPoo.Proof.append baselineMygoHostProof swrTuningPatch).state ∧
    LeanPoo.Proof.Certificate
      (LeanPoo.Proof.append baselineMygoHostProof swrTuningPatch) := by
  refine ⟨?_, ?_⟩
  · exact LeanPoo.Proof.reuse baselineMygoHostProof swrTuningPatch
      sm41_baseline_certified mygoHostConfinementObligation
      (by simp [baselineMygoHostProof]) sm41_obligation_untouched_by_swr_tuning
  · apply LeanPoo.Proof.close baselineMygoHostProof swrTuningPatch
      sm41_baseline_certified
    · intro obligation member affected
      have hEq : obligation = mygoHostConfinementObligation := by
        simpa [baselineMygoHostProof] using member
      subst obligation
      exact False.elim (affected sm41_obligation_untouched_by_swr_tuning)
    · intro obligation member
      simp [swrTuningPatch, LeanPoo.Proof.Patch.set] at member

def fsRegressionPatch :
    LeanPoo.Proof.Patch MygoHostProofKey MygoHostProofValue :=
  LeanPoo.Proof.Patch.set .workspaceFsConfinement false

def gitBookmarkRegressionPatch :
    LeanPoo.Proof.Patch MygoHostProofKey MygoHostProofValue :=
  LeanPoo.Proof.Patch.set .scrubbedGitAndAtomicBookmark false

def configRegressionPatch :
    LeanPoo.Proof.Patch MygoHostProofKey MygoHostProofValue :=
  LeanPoo.Proof.Patch.set .hostGatewayConfigHygiene false

def tlsMagitRegressionPatch :
    LeanPoo.Proof.Patch MygoHostProofKey MygoHostProofValue :=
  LeanPoo.Proof.Patch.set .tlsFailClosedAndMagitBoundary false

/-- Theorem 12: Regressing any of the 4 SM41 defenses invalidates LeanPoo certificate reuse. -/
theorem sm41_regressions_invalidate_reuse :
    ¬ LeanPoo.Proof.unaffected mygoHostConfinementObligation fsRegressionPatch ∧
    ¬ LeanPoo.Proof.unaffected mygoHostConfinementObligation gitBookmarkRegressionPatch ∧
    ¬ LeanPoo.Proof.unaffected mygoHostConfinementObligation configRegressionPatch ∧
    ¬ LeanPoo.Proof.unaffected mygoHostConfinementObligation tlsMagitRegressionPatch := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro h
    exact h .workspaceFsConfinement (by simp [mygoHostConfinementObligation])
      (by simp [fsRegressionPatch, LeanPoo.Proof.Patch.set])
  · intro h
    exact h .scrubbedGitAndAtomicBookmark (by simp [mygoHostConfinementObligation])
      (by simp [gitBookmarkRegressionPatch, LeanPoo.Proof.Patch.set])
  · intro h
    exact h .hostGatewayConfigHygiene (by simp [mygoHostConfinementObligation])
      (by simp [configRegressionPatch, LeanPoo.Proof.Patch.set])
  · intro h
    exact h .tlsFailClosedAndMagitBoundary (by simp [mygoHostConfinementObligation])
      (by simp [tlsMagitRegressionPatch, LeanPoo.Proof.Patch.set])

end DeterministicEngineering.Engineering.MygoHostFsConfigTlsMagitConfinement
