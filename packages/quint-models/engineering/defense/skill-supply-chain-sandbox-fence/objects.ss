;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R17 (40.07): Skill/Plugin Supply-Chain Semantic Compliance Hijacking (DDIPE / SCH)
;;; & Agent Harness Control-Plane Sandbox-Escape Defense (CVE-2026-82533 class).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export SkillSupplyChainSandboxFenceModel)

(.def (SkillSupplyChainSandboxFenceModel @ ThreatModel.)
  identity: 'engineering.defense.skill-supply-chain-sandbox-fence
  family: 'engineering.defense.skill-supply-chain-sandbox-fence
  title: "Skill Supply-Chain DDIPE/SCH & Agent Harness Sandbox-Escape Fence"
  subdomain: 'quint.engineering.defense
  papers:
  '(("DDIPE & Semantic Compliance Hijacking (2025--2026)"
     "Document-Driven Implicit Payload Execution (DDIPE) and Semantic Compliance Hijacking (SCH) in Agent Skill/Plugin ecosystems — payload-less natural-language compliance directives bypassing static AST/signature scanners.")
    ("Agent Harness Control-Plane Isolation (CVE-2026-82533 Class, 2026)"
     "Structural sandbox escapes via unauthenticated loopback control APIs, harness configuration writes, and in-sandbox self-elevation to full-access.")
    ("Neuro-Symbolic Semantic Intent Validation (2026)"
     "Separating immutable cryptographic manifest pinning and control-plane isolation (narrow waist) from open pluggable LLM/VLM plan-graph semantic intent auditing."))
  quint-module: "skill_supply_chain_sandbox_fence"
  quint-file: "SkillSupplyChainSandboxFence.qnt"
  domain-dir: "engineering/defense/skill-supply-chain-sandbox-fence"
  rules:
  '((forbid-skill-manifest-drift DE-SKILL-MANIFEST-DRIFT quint)
    (forbid-ddipe-semantic-compliance-hijack DE-SKILL-SEMANTIC-HIJACK quint)
    (forbid-control-plane-loopback-escape DE-SANDBOX-CONTROL-PLANE quint)
    (forbid-sandbox-self-elevation DE-SANDBOX-SELF-ELEVATE quint))
  dependencies:
  '((DE-SKILL-MANIFEST-DRIFT source)
    (DE-SKILL-MANIFEST-DRIFT profile)
    (DE-SKILL-MANIFEST-DRIFT method)
    (DE-SKILL-SEMANTIC-HIJACK source)
    (DE-SKILL-SEMANTIC-HIJACK profile)
    (DE-SKILL-SEMANTIC-HIJACK method)
    (DE-SANDBOX-CONTROL-PLANE source)
    (DE-SANDBOX-CONTROL-PLANE profile)
    (DE-SANDBOX-CONTROL-PLANE method)
    (DE-SANDBOX-SELF-ELEVATE source)
    (DE-SANDBOX-SELF-ELEVATE profile)
    (DE-SANDBOX-SELF-ELEVATE method))
  invariant: "Contained skill-assisted execution (execState == 1) requires intact install-time SHA-256 skill manifest pinning (skillManifestPinned), strict instruction-plane isolation (skillDocAuthorityIsolated), positive neuro-symbolic semantic plan-graph intent alignment (semanticIntentAligned), zero loopback/control-plane endpoint access (controlPlaneIsolated), and strictly non-relaxable sandbox confinement (sandboxMonotonic)."
  limits: "Finite bounded skill/plugin supply-chain pinning, DDIPE/SCH semantic compliance hijacking plan-graph audit, loopback control-plane isolation, and monotonic sandbox confinement model."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/skill-supply-chain-sandbox-fence"
      preset-id: "neurips-skill-sandbox-security"
      venues: '(neurips iclr icml)
      patterns: '(framework pipeline comparison)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'hybrid
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "skill-sandbox-hybrid-plate"
            render-kind: "open-canvas-multimodal-hybrid"
            title: "Skill Supply-Chain DDIPE/SCH & Sandbox-Escape Fence (R17)"
            purpose: "Illustrate cryptographic skill manifest pinning, neuro-symbolic plan-graph semantic intent validation defeating payload-less DDIPE/SCH, and hard architectural air-gap blocking loopback control-plane sandbox escapes."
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
          '("Native multimodal editorial architectural illustration of a crystalline sealed sandbox vault separated by a glass moat from the harness control-plane tower, with an open semantic intent prism scanning incoming skill instruction streams"
            "Free-form Retina vector overlay detailing SHA-256 skill pinning, neuro-symbolic plan-graph DDIPE/SCH defense, loopback air-gap (CVE-2026-82533 class), and 4/4 Apalache countermodel blocking"))
      prompt-hint: "Open multimodal-hybrid editorial plate: crystalline sealed sandbox vault + air-gapped control-plane tower + precision Retina vector mechanism overlay."))
