;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R3 (40.07): Argument-Level Monotonic Policy Confinement & Multi-Tool IFC/DIFC
;;; Taint Fence (Progent + FIDES + CaMeL 2025-2026).
;;; Formally proves that runtime policies may narrow monotonically without HITL but
;;; never expand without explicit human approval, and that privileged external tool
;;; sinks refuse untrusted unendorsed arguments, unauthorized confidential exfiltration,
;;; and arguments violating the newly narrowed policy ceiling.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export ArgumentMonotonicConfinementModel)

(.def (ArgumentMonotonicConfinementModel @ ThreatModel.)
  identity: 'engineering.defense.argument-monotonic-confinement
  family: 'engineering.defense.argument-monotonic-confinement
  title: "Argument-Level Monotonic Policy Confinement & Dual-Axis IFC Taint Fence"
  subdomain: 'quint.engineering.defense
  papers:
  '(("T. Shi, J. He, Z. Wang, L. Wu, H. Li, W. Guo, D. Song (UC Berkeley, 2025)"
     "Progent: Programmable Privilege Control for LLM Agents (arXiv:2504.11703) — asymmetric runtime policy updates with automatic monotonic narrowing and HITL-gated expansion.")
    ("M. Costa et al. (Microsoft Research / Project Roma, 2025)"
     "FIDES: Securing AI Agents with Information-Flow Control — dual-axis Integrity x Confidentiality labels, variable siloing, Quarantined LLM selective revelation, and deterministic policy evaluation points.")
    ("E. Debenedetti et al. (IEEE SaTML 2025)"
     "CaMeL: Defeating Prompt Injections by Design (arXiv:2503.18813) — privileged/quarantined dual-LLM capability separation.")
    ("NeurIPS 2025 (DRIFT) / Deterministic Engineering (40.07 / 10.223)"
     "R3 formal monotonic policy lattice, per-argument IFC enforcement engine, and Scope-bound lattice+table principle figure."))
  quint-module: "argument_monotonic_confinement"
  quint-file: "ArgumentMonotonicConfinement.qnt"
  domain-dir: "engineering/defense/argument-monotonic-confinement"
  rules:
  '((forbid-unapproved-policy-expansion DE-CONFINE-EXPAND quint)
    (forbid-untrusted-arg-sink DE-CONFINE-INTEGRITY quint)
    (forbid-confidential-arg-exfil DE-CONFINE-CONFIDENTIALITY quint)
    (forbid-stale-policy-bypass DE-CONFINE-POLICY quint))
  dependencies:
  '((DE-CONFINE-EXPAND source)
    (DE-CONFINE-EXPAND profile)
    (DE-CONFINE-EXPAND method)
    (DE-CONFINE-INTEGRITY source)
    (DE-CONFINE-INTEGRITY profile)
    (DE-CONFINE-INTEGRITY method)
    (DE-CONFINE-CONFIDENTIALITY source)
    (DE-CONFINE-CONFIDENTIALITY profile)
    (DE-CONFINE-CONFIDENTIALITY method)
    (DE-CONFINE-POLICY source)
    (DE-CONFINE-POLICY profile)
    (DE-CONFINE-POLICY method))
  invariant: "No unapproved runtime policy expansion ever occurs (not unapprovedExpansion); every privileged sink execution (sinkInvoked == 1) satisfies the current narrowed policy ceiling, FIDES integrity (trusted or quarantined typed + endorsed), and FIDES confidentiality (secret never flows to unauthorized sink)."
  limits: "Finite single-sink / bounded 4-level monotonic policy lattice (policyLevel in 0..3; sinkInvoked: 0=Idle, 1=Executed, 2=Blocked); does not model arbitrary SMT first-order string theories or covert timing side channels."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/argument-monotonic-confinement"
      preset-id: "iclr-framework"
      venues: '(neurips acl iclr icml)
      patterns: '(framework architecture conceptual taxonomy)
      tiers: '(oral spotlight)
      license-filter: 'all
      runtime-mode: 'ar-native
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "argument-monotonic-confinement-lattice"
            render-kind: "monotonic-policy-lattice-and-ifc-table"
            title: "Argument-Level Monotonic Policy Confinement & Dual-Axis IFC Lattice (Progent + FIDES)"
            purpose: "Show Progent nested monotonic policy contraction P3->P2->P1->P0, FIDES 4-node Integrity x Confidentiality Hasse lattice with quarantined typed endorsement, and DRIFT-style argument sink evaluation table."
            target-image: "figure.png"))
      visual:
      (.o style: 'schematic
          text-density: 'minimal
          metaphor-mode: 'literal
          color-mood: 'academic-pastel
          layout-archetype: 'state-transition-lattice
          explanation-depth: 'mechanism-principle
          max-words-per-label: 4
          mechanism-primitives:
          '("Nested Progent monotonic policy contraction tiers P3 -> P2 -> P1 -> P0 with Auto-Narrow vs HITL-blocked Expand"
            "4-node FIDES Integrity x Confidentiality Hasse lattice with Quarantined Typed Parser integrity endorsement preserving Secret"
            "DRIFT-style Argument-Level Sink Evaluation Table mapping Tool Call + IFC Label + Policy Check to ALLOW/BLOCK"))
      prompt-hint: "Asymmetric 2-column NeurIPS/ICLR Figure 1 on pure white canvas: left nested Progent policy lattice, top-right FIDES 4-node IFC Hasse diamond, bottom-right argument evaluation table."))
