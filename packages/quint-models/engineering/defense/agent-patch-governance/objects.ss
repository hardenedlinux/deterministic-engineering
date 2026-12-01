;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; G2 / G5 / M3: AI Agent Patch Admission & Bounded Anti-Evasion Repair Loop (10.155).
;;; Proves that an AI Agent's prose claim never substitutes for independent mechanical audit,
;;; that deleting a verification obligation in a diff blocks admission unless a replacement
;;; witness is admitted, that floor weakening during retry is refused, and that retry exhaustion
;;; escalates to human review rather than silently admitting.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export AgentPatchGovernanceModel)

(.def (AgentPatchGovernanceModel @ ThreatModel.)
  identity: 'engineering.defense.agent-patch-governance
  family: 'engineering.defense.agent-patch-governance
  title: "AI Agent Patch Admission & Bounded Anti-Evasion Repair Loop"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Z. Zhong, A. Raghunathan, N. Carlini (2025--2026)"
     "ImpossibleBench: measuring coding-agent reward hacking, test-framework tampering, and specification gaming.")
    ("ETH Zurich / UC Berkeley / INSAIT (2025)"
     "BaxBench & CWEval: exposing the functionality-security gap in LLM-generated code.")
    ("S. Bursuc, M. Tegmark et al. (2025) / C. Yang et al. (OOPSLA 2025)"
     "Vericoding & AutoVerus: verifier-in-the-loop formal synthesis with specification-alignment gates.")
    ("Deterministic Engineering (10.18 / 10.153 / 10.155 / 40.07)"
     "Agent prose claims are assertions, never evidence; independent audit, obligation preservation, monotonic floors, and bounded human escalation.")
    ("Deterministic Engineering (30.05)"
     "Thirty-two-case five-language AI Agent defensive hallucination and anti-evasion benchmark."))
  quint-module: "agent_patch_governance"
  quint-file: "AgentPatchGovernance.qnt"
  domain-dir: "engineering/defense/agent-patch-governance"
  rules:
  '((agent-patch-safe DE-AGT-SAFE quint)
    (agent-patch-countermodel DE-AGT-COUNTER quint))
  dependencies:
  '((DE-AGT-SAFE source)
    (DE-AGT-SAFE profile)
    (DE-AGT-SAFE method)
    (DE-AGT-COUNTER source)
    (DE-AGT-COUNTER profile)
    (DE-AGT-COUNTER method))
  invariant: "Repair attempts stay within bound (repairAttempts <= 2), and no AI Agent patch reaches Admitted (decision == 1) without independent mechanical audit, intact Band-5 floors (not floorWeakened), and preserved or explicitly replaced verification obligations."
  limits: "Finite single-patch governance loop with bounded retry budget (max 2 retries); does not model multi-PR merge conflicts, compromised CI runners, or adversarial oracle poisoning."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/agent-patch-governance"
      preset-id: "iclr-framework"
      venues: '(iclr neurips cvpr)
      patterns: '(pipeline framework conceptual)
      license-filter: 'all
      runtime-mode: 'ar-native
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "patch-governance-storyboard"
            render-kind: "anti-evasion-patch-gate-storyboard"
            title: "AI Agent Patch Gate: Blocking Reward Hacking & Bounded Escalation"
            purpose: "Visually explain how independent mechanical audit, obligation preservation, Band-5 monotonic floor, and max-2 retry escalation stop coding-agent test cheating."
            target-image: "figure.png"))
      visual:
      (.o style: 'story-storyboard
          text-density: 'minimal
          metaphor-mode: 'narrative-scene
          color-mood: 'vibrant-editorial
          max-words-per-label: 4
          vivid-motifs:
          '("Left: coding agent submitting a glowing diff patch alongside a speech bubble saying 'Tests pass!' labeled as untrusted assertion"
            "Center: sturdy isometric Mechanical Audit Gate with 3 gleaming gauges (Independent Audit, Obligations Intact, Band-5 Floor Locked) and a crisp 2-retry loop counter leading to Human Escalation"
            "Bottom 3 visual cheat-blocked vignettes: Self-Certified Stamp Rejected, Deleted Test Scissors Blocked, Lowered Security Floor Blocked"))
      prompt-hint: "Vivid storyboard illustration of AI Agent patch admission blocking ImpossibleBench-style test cheating and enforcing bounded human escalation."))
