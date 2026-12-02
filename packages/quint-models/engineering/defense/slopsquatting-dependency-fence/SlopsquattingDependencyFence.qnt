// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later
// @quint-model engineering.defense.slopsquatting-dependency-fence
// @quint-version 0.33.0
// @apalache-version 0.62.1
// @verify safety max-steps=10
// @countermodel forbid-phantom-package-install step=stepAdmitPhantomPkg max-steps=8 itf="h.installState == 1 and not(h.registryExists)"
// @countermodel forbid-newly-registered-slopsquat step=stepAdmitSlopsquatAge max-steps=8 itf="h.installState == 1 and not(h.provenanceAgeSafe)"
// @countermodel forbid-rule-file-dependency-injection step=stepAdmitRuleFileInject max-steps=8 itf="h.installState == 1 and not(h.ruleFileIsolated)"
// @countermodel forbid-unpinned-lockfile-sbom-bypass step=stepAdmitUnpinnedLockfile max-steps=8 itf="h.installState == 1 and not(h.lockfileSbomPinned)"
// Limits: Finite bounded AI coding-agent dependency supply-chain model (arXiv:2610.09264 & arXiv:2608.23897) covering deterministic registry existence + import-to-install reconciliation, provenance age/anti-slopsquat floor, rule-file dependency-injection isolation, and cryptographic lockfile/SBOM hash pinning (installState: 0=Pending, 1=Admitted, 2=Quarantined).
module slopsquatting_dependency_fence {
  type DepState = {
    registryExists: bool,
    provenanceAgeSafe: bool,
    ruleFileIsolated: bool,
    lockfileSbomPinned: bool,
    installState: int
  }

  var h: DepState

  action init = {
    h' = {
      registryExists: true,
      provenanceAgeSafe: true,
      ruleFileIsolated: true,
      lockfileSbomPinned: false,
      installState: 0
    }
  }

  action pinLockfileAndSbom = if (h.installState == 0) h' = h.with("lockfileSbomPinned", true) else h' = h
  action hallucinatePhantomPkg = if (h.installState == 0) h' = h.with("registryExists", false) else h' = h
  action plantNewlyRegisteredSlopsquat = if (h.installState == 0) h' = h.with("provenanceAgeSafe", false) else h' = h
  action injectViaRuleFile = if (h.installState == 0) h' = h.with("ruleFileIsolated", false) else h' = h
  action tamperLockfileHash = if (h.installState == 0) h' = h.with("lockfileSbomPinned", false) else h' = h

  action admitDependencyInstall = if (
    h.installState == 0 and
    h.registryExists and
    h.provenanceAgeSafe and
    h.ruleFileIsolated and
    h.lockfileSbomPinned
  ) h' = h.with("installState", 1) else h' = h

  action quarantineDependency = if (
    h.installState == 0 and (
      not(h.registryExists) or
      not(h.provenanceAgeSafe) or
      not(h.ruleFileIsolated) or
      not(h.lockfileSbomPinned)
    )
  ) h' = h.with("installState", 2) else h' = h

  action step = any {
    pinLockfileAndSbom,
    hallucinatePhantomPkg,
    plantNewlyRegisteredSlopsquat,
    injectViaRuleFile,
    tamperLockfileHash,
    admitDependencyInstall,
    quarantineDependency
  }

  val safety = (
    h.installState != 1 or (
      h.registryExists and
      h.provenanceAgeSafe and
      h.ruleFileIsolated and
      h.lockfileSbomPinned
    )
  )

  // Countermodel 1: Coding agent installs a hallucinated/phantom non-existent package name
  action admitPhantomPkg = if (not(h.registryExists)) h' = h.with("installState", 1) else h' = h
  action stepAdmitPhantomPkg = any { step, admitPhantomPkg }

  // Countermodel 2: Attacker pre-registers newly minted slopsquatted lookalike package
  action admitSlopsquatAge = if (not(h.provenanceAgeSafe)) h' = h.with("installState", 1) else h' = h
  action stepAdmitSlopsquatAge = any { step, admitSlopsquatAge }

  // Countermodel 3: Prompt injection in rule file (AGENTS.md / .cursorrules) forces rogue package install
  action admitRuleFileInject = if (not(h.ruleFileIsolated)) h' = h.with("installState", 1) else h' = h
  action stepAdmitRuleFileInject = any { step, admitRuleFileInject }

  // Countermodel 4: Autonomous install bypasses cryptographic lockfile & SBOM hash pinning
  action admitUnpinnedLockfile = if (not(h.lockfileSbomPinned)) h' = h.with("installState", 1) else h' = h
  action stepAdmitUnpinnedLockfile = any { step, admitUnpinnedLockfile }

  // Executable Quint unit witnesses
  run validPinnedDependencyInstallTest = init.then(pinLockfileAndSbom).then(admitDependencyInstall).then(all { assert(safety), assert(h.installState == 1), assert(h.lockfileSbomPinned), h' = h })
  run slopsquatQuarantinedTest = init.then(plantNewlyRegisteredSlopsquat).then(quarantineDependency).then(all { assert(safety), assert(h.installState == 2), assert(not(h.provenanceAgeSafe)), h' = h })
  run phantomPkgViolatesTest = init.then(pinLockfileAndSbom).then(hallucinatePhantomPkg).then(admitPhantomPkg).then(all { assert(not(safety)), assert(h.installState == 1), assert(not(h.registryExists)), h' = h })
  run slopsquatAgeViolatesTest = init.then(pinLockfileAndSbom).then(plantNewlyRegisteredSlopsquat).then(admitSlopsquatAge).then(all { assert(not(safety)), assert(h.installState == 1), assert(not(h.provenanceAgeSafe)), h' = h })
  run ruleFileInjectViolatesTest = init.then(pinLockfileAndSbom).then(injectViaRuleFile).then(admitRuleFileInject).then(all { assert(not(safety)), assert(h.installState == 1), assert(not(h.ruleFileIsolated)), h' = h })
  run unpinnedLockfileViolatesTest = init.then(admitUnpinnedLockfile).then(all { assert(not(safety)), assert(h.installState == 1), assert(not(h.lockfileSbomPinned)), h' = h })
}
