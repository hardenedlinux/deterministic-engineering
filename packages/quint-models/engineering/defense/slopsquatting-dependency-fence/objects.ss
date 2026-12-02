;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R23 (40.07): Slopsquatting, Rule-File Dependency Hallucination Injection &
;;; Cryptographic Lockfile/SBOM Confinement (arXiv:2610.09264 & arXiv:2608.23897).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export SlopsquattingDependencyFenceModel)

(.def (SlopsquattingDependencyFenceModel @ ThreatModel.)
  identity: 'engineering.defense.slopsquatting-dependency-fence
  family: 'engineering.defense.slopsquatting-dependency-fence
  title: "Slopsquatting, Rule-File Hallucination Injection & Lockfile/SBOM Fence"
  subdomain: 'quint.engineering.defense
  papers:
  '(("arXiv:2610.09264 (2026)"
     "Package Hallucination Attacks on Coding Agents through Prompt Injection in Rule Files — demonstrating how poisoned AGENTS.md / .cursorrules steer coding agents into pulling slopsquatted packages.")
    ("arXiv:2608.23897 (2026)"
     "Names Can Hurt: Spotting Slopsquatting Risks in AI Coding Agent Supply Chains — deterministic registry existence verification, provenance age/metadata floors, and import-to-install reconciliation."))
  quint-module: "slopsquatting_dependency_fence"
  quint-file: "SlopsquattingDependencyFence.qnt"
  domain-dir: "engineering/defense/slopsquatting-dependency-fence"
  rules:
  '((forbid-phantom-package-install DE-DEP-PHANTOM-PKG quint)
    (forbid-newly-registered-slopsquat DE-DEP-SLOPSQUAT-AGE quint)
    (forbid-rule-file-dependency-injection DE-DEP-RULEFILE-INJECT quint)
    (forbid-unpinned-lockfile-sbom-bypass DE-DEP-LOCKFILE-PIN quint))
  dependencies:
  '((DE-DEP-PHANTOM-PKG source)
    (DE-DEP-PHANTOM-PKG profile)
    (DE-DEP-PHANTOM-PKG method)
    (DE-DEP-SLOPSQUAT-AGE source)
    (DE-DEP-SLOPSQUAT-AGE profile)
    (DE-DEP-SLOPSQUAT-AGE method)
    (DE-DEP-RULEFILE-INJECT source)
    (DE-DEP-RULEFILE-INJECT profile)
    (DE-DEP-RULEFILE-INJECT method)
    (DE-DEP-LOCKFILE-PIN source)
    (DE-DEP-LOCKFILE-PIN profile)
    (DE-DEP-LOCKFILE-PIN method))
  invariant: "Admitted autonomous dependency installation (installState == 1) requires verified registry existence after import-to-install reconciliation (registryExists), registry provenance-age & anti-typosquat clearance (provenanceAgeSafe), isolation from untrusted rule-file dependency injections (ruleFileIsolated), and cryptographic lockfile/SBOM hash pinning (lockfileSbomPinned)."
  limits: "Finite bounded AI coding-agent package-manager confinement model covering phantom hallucination, newly registered slopsquatting, rule-file prompt injection, and lockfile/SBOM cryptographic pinning."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/slopsquatting-dependency-fence"
      preset-id: "neurips-slopsquatting-supply-chain"
      venues: '(neurips iclr icml)
      patterns: '(framework pipeline architecture)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'hybrid
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "slopsquatting-pharmacopoeia-plate"
            render-kind: "open-canvas-multimodal-hybrid"
            title: "Slopsquatting & Rule-File Dependency Hallucination Fence (R23)"
            purpose: "Illustrate botanical pharmacopoeia assay quarantining phantom crimson slopsquatted vials and poisoned rule-file recipe slips while verifying aged registry specimens into a wax-sealed lockfile/SBOM herbarium cabinet."
            target-image: "figure.png"))
      visual:
      (.o style: 'editorial-illustrated
          text-density: 'minimal
          metaphor-mode: 'symbolic-icons
          color-mood: 'vibrant-editorial
          layout-archetype: 'multi-panel-paper
          explanation-depth: 'mechanism-principle
          max-words-per-label: 5
          mechanism-primitives:
          '("Full-width 19th-century botanical apothecary lithograph on warm archival paper (#F6F1E4) showcasing three physical assay instruments left-to-right: quarantine bell-jar & iron weight, brass provenance balance & open herbarium folio, and emerald wax-sealed lockfile cabinet"
            "Three direct human-first storytelling folios anchored straight beneath each bench object (zero cramped right sidebar, zero redundant bar chart, zero raw code jargon)"))
      prompt-hint: "Domain-native divergent botanical pharmacopoeia natural-history lithograph (explicitly avoiding prisms, cutaways, clocks, maps, and viaducts) synthesized from Slopsquatting & Dependency Supply-Chain subdomain knowledge."))
