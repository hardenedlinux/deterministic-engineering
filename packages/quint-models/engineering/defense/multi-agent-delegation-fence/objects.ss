;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R15 (40.07): Multi-Agent Delegation Security, Monotonic Capability Attenuation,
;;; Composition Closure & Neuro-Symbolic Visual Confused Deputy Defense
;;; (arXiv:2609.00267 + Bounded Agents 2026 + arXiv:2606.28679 + arXiv:2603.14707).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export MultiAgentDelegationFenceModel)

(.def (MultiAgentDelegationFenceModel @ ThreatModel.)
  identity: 'engineering.defense.multi-agent-delegation-fence
  family: 'engineering.defense.multi-agent-delegation-fence
  title: "Multi-Agent Delegation & Neuro-Symbolic Visual Confused Deputy Fence"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Delegation Without Trust (2026)"
     "Identity, Authorization, and Runtime Governance in Multi-Agent LLM Systems (arXiv:2609.00267) — confused deputy privilege escalation, bearer-token replay, and cryptographic Proof-of-Intent brokers.")
    ("Bounded Agents (2026)"
     "Delegation Security, Attenuation Budgets, and Composition Closure for Multi-Agent AI Systems — strict subset attenuation (P_child <= P_parent) and cross-agent macro-action closure.")
    ("Capability Gates Are Not Authorization (2026)"
     "Auditing Per-Call Argument Authorization in Agent Frameworks (arXiv:2606.28679) — separating coarse tool exposure from per-call intent-bound argument authorization.")
    ("Visual Confused Deputy (2026)"
     "Adversarial GUI Manipulation Against Computer-Using Agents (arXiv:2603.14707) — neuro-symbolic multimodal VLM perception critic gated by a fail-closed deterministic narrow waist."))
  quint-module: "multi_agent_delegation_fence"
  quint-file: "MultiAgentDelegationFence.qnt"
  domain-dir: "engineering/defense/multi-agent-delegation-fence"
  rules:
  '((forbid-delegation-privilege-escalation DE-DELEG-ESCALATE quint)
    (forbid-composition-closure-bypass DE-DELEG-COMPOSITION quint)
    (forbid-unscoped-argument-deputy DE-DELEG-ARG-AUTH quint)
    (forbid-visual-confused-deputy DE-DELEG-VISUAL-DEPUTY quint))
  dependencies:
  '((DE-DELEG-ESCALATE source)
    (DE-DELEG-ESCALATE profile)
    (DE-DELEG-ESCALATE method)
    (DE-DELEG-COMPOSITION source)
    (DE-DELEG-COMPOSITION profile)
    (DE-DELEG-COMPOSITION method)
    (DE-DELEG-ARG-AUTH source)
    (DE-DELEG-ARG-AUTH profile)
    (DE-DELEG-ARG-AUTH method)
    (DE-DELEG-VISUAL-DEPUTY source)
    (DE-DELEG-VISUAL-DEPUTY profile)
    (DE-DELEG-VISUAL-DEPUTY method))
  invariant: "Delegated multi-agent execution (execState == 1) requires cryptographic Proof-of-Intent binding (intentSigned), strict monotonic capability attenuation (scopeAttenuated), positive remaining delegation depth budget (budgetRemaining > 0), composition-closure safety (!compositionUnsafe), per-call argument authorization (argAuthorized), and clean neuro-symbolic multimodal visual critic attestation (visualCriticClean)."
  limits: "Finite bounded multi-agent A2A delegation, monotonic capability attenuation, delegation depth budget (0..3), composition-closure macro-action check, per-call argument authorization, and neuro-symbolic multimodal visual confused-deputy critic model."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/multi-agent-delegation-fence"
      preset-id: "iclr-multi-agent-delegation"
      venues: '(iclr neurips icml)
      patterns: '(framework pipeline comparison)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'hybrid
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "multi-agent-delegation-hybrid-plate"
            render-kind: "open-canvas-multimodal-hybrid"
            title: "Multi-Agent Delegation & Visual Confused Deputy Fence (R15)"
            purpose: "Illustrate cryptographic Proof-of-Intent handoff chains, strict monotonic capability attenuation, composition-closure blocking, and neuro-symbolic VLM visual-deputy auditing."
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
          '("Native multimodal architectural editorial illustration of cascading attenuating delegation apertures from root user intent through subagents into a narrow-waist authorization gate"
            "Free-form Retina vector overlay detailing Proof-of-Intent SHA-256 chain, subset attenuation (P_child <= P_parent), composition-closure guard, and pluggable VLM Visual Confused Deputy critic"))
      prompt-hint: "Open multimodal-hybrid editorial plate: native visual metaphor of shrinking capability apertures + precision free-form vector mechanism overlay."))
