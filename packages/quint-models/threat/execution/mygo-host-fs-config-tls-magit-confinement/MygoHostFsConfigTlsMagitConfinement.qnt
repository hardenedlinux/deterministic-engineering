// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model threat.execution.mygo-host-fs-config-tls-magit-confinement
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=12
// @countermodel forbid-workspace-fs-escape-unbounded-read-or-index-bloat step=stepWorkspaceFsEscapeOrUnboundedRead max-steps=6 itf="h.fsEscapeOrReadBreaches > 0"
// @countermodel forbid-git-fsmonitor-hijack-or-symlink-bookmark-write step=stepGitFsmonitorOrSymlinkBookmark max-steps=6 itf="h.gitOrBookmarkBreaches > 0"
// @countermodel forbid-host-config-ambient-cred-cleartext-or-unbounded-toml step=stepHostConfigAmbientOrCleartext max-steps=6 itf="h.configHygieneBreaches > 0"
// @countermodel forbid-tls-half-downgrade-symlink-key-or-magit-flag-injection step=stepTlsDowngradeOrMagitInjection max-steps=6 itf="h.tlsOrMagitBreaches > 0"
// Limits: Finite bounded MyGo host workspace FS confinement, scrubbed git ls-files and atomic bookmark persistence, host TOML model gateway hygiene, and fail-closed TLS / Magit boundary enforcement (residentIndexes <= 12, jointAudits <= 12, stepCount <= 12); models canonical workspace path confinement with bounded regular-file reads and resident search index eviction, env-scrubbed core.fsmonitor-disabled git enumeration with symlink-refusing atomic bookmark writes, symlink-free size-capped TOML config with ambient-env denylist / HTTPS remote enforcement / bounded timeouts and route counts, and fail-closed paired TLS PEM loading with 0o600 key check and flag-injection-free confined Magit commands, without modeling kernel VFS locking or TLS handshake cryptography.
module execution_mygo_host_fs_config_tls_magit_confinement {
  type State = { residentIndexes: int, jointAudits: int, workspaceFsConfinementEnforced: bool, gitSubprocessBookmarkSafeEnforced: bool, hostConfigHygieneEnforced: bool, tlsFailClosedMagitSafeEnforced: bool, fsEscapeOrReadBreaches: int, gitOrBookmarkBreaches: int, configHygieneBreaches: int, tlsOrMagitBreaches: int, cleanVerifiedOps: int, stepCount: int }
  var h: State
  action init = h' = { residentIndexes: 0, jointAudits: 0, workspaceFsConfinementEnforced: true, gitSubprocessBookmarkSafeEnforced: true, hostConfigHygieneEnforced: true, tlsFailClosedMagitSafeEnforced: true, fsEscapeOrReadBreaches: 0, gitOrBookmarkBreaches: 0, configHygieneBreaches: 0, tlsOrMagitBreaches: 0, cleanVerifiedOps: 0, stepCount: 0 }
  action serveConfinedBoundedFsRead = if ((h.stepCount < 12 and h.workspaceFsConfinementEnforced and h.residentIndexes < 12)) h' = h.with("residentIndexes", (h.residentIndexes + 1)).with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action runScrubbedGitAndAtomicBookmark = if ((h.stepCount < 12 and h.gitSubprocessBookmarkSafeEnforced)) h' = h.with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action loadValidatedHostGatewayConfig = if ((h.stepCount < 12 and h.hostConfigHygieneEnforced)) h' = h.with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action serveFailClosedTlsAndConfinedMagit = if ((h.stepCount < 12 and h.tlsFailClosedMagitSafeEnforced and h.jointAudits < 12)) h' = h.with("jointAudits", (h.jointAudits + 1)).with("cleanVerifiedOps", (h.cleanVerifiedOps + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action step = any { serveConfinedBoundedFsRead, runScrubbedGitAndAtomicBookmark, loadValidatedHostGatewayConfig, serveFailClosedTlsAndConfinedMagit }
  val safety = (h.fsEscapeOrReadBreaches == 0 and h.gitOrBookmarkBreaches == 0 and h.configHygieneBreaches == 0 and h.tlsOrMagitBreaches == 0 and h.workspaceFsConfinementEnforced and h.gitSubprocessBookmarkSafeEnforced and h.hostConfigHygieneEnforced and h.tlsFailClosedMagitSafeEnforced and h.residentIndexes >= 0 and h.residentIndexes <= 12 and h.jointAudits >= 0 and h.jointAudits <= 12 and h.stepCount <= 12)
  // Countermodel threat.execution.mygo-host-fs-config-tls-magit-confinement.workspace-fs-escape-or-unbounded-read (dropped guard: forbid-workspace-fs-escape-unbounded-read-or-index-bloat)
  action exploitWorkspaceFsEscapeOrUnboundedRead = if ((h.stepCount < 12)) h' = h.with("workspaceFsConfinementEnforced", false).with("fsEscapeOrReadBreaches", (h.fsEscapeOrReadBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepWorkspaceFsEscapeOrUnboundedRead = any { step, exploitWorkspaceFsEscapeOrUnboundedRead }
  // Countermodel threat.execution.mygo-host-fs-config-tls-magit-confinement.git-fsmonitor-or-symlink-bookmark (dropped guard: forbid-git-fsmonitor-hijack-or-symlink-bookmark-write)
  action exploitGitFsmonitorOrSymlinkBookmark = if ((h.stepCount < 12)) h' = h.with("gitSubprocessBookmarkSafeEnforced", false).with("gitOrBookmarkBreaches", (h.gitOrBookmarkBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepGitFsmonitorOrSymlinkBookmark = any { step, exploitGitFsmonitorOrSymlinkBookmark }
  // Countermodel threat.execution.mygo-host-fs-config-tls-magit-confinement.host-config-ambient-or-cleartext (dropped guard: forbid-host-config-ambient-cred-cleartext-or-unbounded-toml)
  action exploitHostConfigAmbientOrCleartext = if ((h.stepCount < 12)) h' = h.with("hostConfigHygieneEnforced", false).with("configHygieneBreaches", (h.configHygieneBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepHostConfigAmbientOrCleartext = any { step, exploitHostConfigAmbientOrCleartext }
  // Countermodel threat.execution.mygo-host-fs-config-tls-magit-confinement.tls-downgrade-or-magit-injection (dropped guard: forbid-tls-half-downgrade-symlink-key-or-magit-flag-injection)
  action exploitTlsDowngradeOrMagitInjection = if ((h.stepCount < 12)) h' = h.with("tlsFailClosedMagitSafeEnforced", false).with("tlsOrMagitBreaches", (h.tlsOrMagitBreaches + 1)).with("stepCount", (h.stepCount + 1)) else h' = h
  action stepTlsDowngradeOrMagitInjection = any { step, exploitTlsDowngradeOrMagitInjection }
  action checkSm41Safe = all { assert(safety), assert(h.cleanVerifiedOps > 0), h' = h }
  action checkSm41Violated = all { assert((h.fsEscapeOrReadBreaches > 0 or h.gitOrBookmarkBreaches > 0 or h.configHygieneBreaches > 0 or h.tlsOrMagitBreaches > 0)), assert(not(safety)), h' = h }
  run cleanMygoHostFsConfigTlsMagitSafeTest = init.then(serveConfinedBoundedFsRead).then(runScrubbedGitAndAtomicBookmark).then(loadValidatedHostGatewayConfig).then(serveFailClosedTlsAndConfinedMagit).then(checkSm41Safe)
  run workspaceFsEscapeOrUnboundedReadRefutedTest = init.then(exploitWorkspaceFsEscapeOrUnboundedRead).then(checkSm41Violated)
  run gitFsmonitorOrSymlinkBookmarkRefutedTest = init.then(exploitGitFsmonitorOrSymlinkBookmark).then(checkSm41Violated)
  run hostConfigAmbientOrCleartextRefutedTest = init.then(exploitHostConfigAmbientOrCleartext).then(checkSm41Violated)
  run tlsDowngradeOrMagitInjectionRefutedTest = init.then(exploitTlsDowngradeOrMagitInjection).then(checkSm41Violated)
}
