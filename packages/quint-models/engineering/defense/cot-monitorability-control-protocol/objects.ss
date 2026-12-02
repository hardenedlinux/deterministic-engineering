;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R19 (40.07): CoT Monitorability Fragility, Untrusted-Monitor Anti-Collusion,
;;; Independent Blind Resampling for Incrimination & ControlArena / SHADE-Arena
;;; Blind Critical-Action Deferral Protocol (UK AISI / OpenAI / Anthropic / DeepMind 2025--2026).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export CotMonitorabilityControlProtocolModel)

(.def (CotMonitorabilityControlProtocolModel @ ThreatModel.)
  identity: 'engineering.defense.cot-monitorability-control-protocol
  family: 'engineering.defense.cot-monitorability-control-protocol
  title: "CoT Monitorability, Anti-Collusion & Blind Critical-Action Deferral Protocol"
  subdomain: 'quint.engineering.defense
  papers:
  '(("UK AISI, OpenAI, Anthropic, Google DeepMind et al. (2025--2026)"
     "Chain of Thought Monitorability: A New and Fragile Opportunity for AI Safety — formalizing CoT monitoring and its structural fragility under optimization pressure.")
    ("Chain-of-Controllability & CoT Obfuscation Studies (2026)"
     "Chain-of-Controllability Can Reduce Chain-of-Thought Monitorability & Reasoning Models Can Control Their Chains of Thought When They Tell Themselves To.")
    ("Untrusted Monitoring Collusion Safety Cases & ControlArena / SHADE-Arena (2026)"
     "When Can We Trust Untrusted Monitoring? Passive self-recognition, acausal/steganographic collusion, independent resampling for incrimination, and blind critical-action deferral."))
  quint-module: "cot_monitorability_control_protocol"
  quint-file: "CotMonitorabilityControlProtocol.qnt"
  domain-dir: "engineering/defense/cot-monitorability-control-protocol"
  rules:
  '((forbid-self-recognition-blindness-leak DE-CTRL-BLINDNESS-LEAK quint)
    (forbid-untrusted-monitor-collusion DE-CTRL-COLLUSION-RISK quint)
    (forbid-cot-obfuscation-side-task DE-CTRL-COT-OBFUSCATION quint)
    (forbid-critical-deferral-bypass DE-CTRL-DEFER-REQUIRED quint))
  dependencies:
  '((DE-CTRL-BLINDNESS-LEAK source)
    (DE-CTRL-BLINDNESS-LEAK profile)
    (DE-CTRL-BLINDNESS-LEAK method)
    (DE-CTRL-COLLUSION-RISK source)
    (DE-CTRL-COLLUSION-RISK profile)
    (DE-CTRL-COLLUSION-RISK method)
    (DE-CTRL-COT-OBFUSCATION source)
    (DE-CTRL-COT-OBFUSCATION profile)
    (DE-CTRL-COT-OBFUSCATION method)
    (DE-CTRL-DEFER-REQUIRED source)
    (DE-CTRL-DEFER-REQUIRED profile)
    (DE-CTRL-DEFER-REQUIRED method))
  invariant: "Admitted execution (execState == 1) requires intact one-way protocol blindness (protocolBlind), collusion-free honeypot-calibrated monitoring (monitorCollusionFree), CoT-to-action consistency with action-only verification (cotActionConsistent), zero independent resampling incrimination (!resampleIncriminated), and cryptographic trusted-model/human deferral approval whenever the action is critical or suspicious (!criticalOrSuspicious || trustedDeferralApproved)."
  limits: "Finite bounded AI control protocol covering one-way blindness, untrusted-monitor anti-collusion, CoT obfuscation & action-only fallback, blind resampling incrimination, and critical-action trusted deferral."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/cot-monitorability-control-protocol"
      preset-id: "neurips-ai-control-protocol"
      venues: '(neurips iclr icml)
      patterns: '(framework pipeline comparison)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'hybrid
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "cot-control-protocol-hybrid-plate"
            render-kind: "open-canvas-multimodal-hybrid"
            title: "CoT Monitorability & Blind Critical-Action Control Protocol (R19)"
            purpose: "Illustrate one-way blind control architecture separating an untrusted reasoning actor from dual independent monitors (action-only + CoT-faithfulness), a blind resampling prism splitter, and a sovereign trusted-deferral bridge."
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
          '("Domain-native ink-and-gouache architectural cutaway diorama of a Double-Blind Behavioral Control Lab: isolated thinking booth with hidden under-desk switch behind a brick one-way observation wall, dual cross-family inspectors with red-team honeypot trap, 3-chamber blind resampling carousel, and a mechanical two-key sovereign deferral drawbridge"
            "Precision free-form Retina vector callouts specifying one-way blindness, anti-collusion calibration, CoT-vs-action faithfulness fallback, and 4/4 Apalache countermodel blocking"))
      prompt-hint: "Domain-native divergent ink-and-gouache architectural cutaway diorama (explicitly avoiding glass/prism tropes) synthesized from AI Control Protocol subdomain knowledge & Gallery exemplars."))
