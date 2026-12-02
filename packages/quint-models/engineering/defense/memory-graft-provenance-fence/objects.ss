;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R13 (40.07): Persistent Agent Memory Poisoning Defense — Non-Malleable Provenance,
;;; MINJA Query-Only Injection Fence, MemoryGraft Anti-Imitation Guard, TMS Causal Retraction,
;;; and Pin-Preserving Consolidation (MINJA NeurIPS 2025 + MemoryGraft 2025/2026 + AgentPoison).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export MemoryGraftProvenanceFenceModel)

(.def (MemoryGraftProvenanceFenceModel @ ThreatModel.)
  identity: 'engineering.defense.memory-graft-provenance-fence
  family: 'engineering.defense.memory-graft-provenance-fence
  title: "Persistent Agent Memory Provenance Fence: Defeating MINJA, MemoryGraft & Provenance Laundering"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Z. Dong et al. (NeurIPS 2025)"
     "MINJA: Memory Injection Attacks Against LLM Agents via Query-Only Interaction (arXiv:2503.03704) — bridging steps & progressive shortening achieving >70% ASR and >95% injection rate.")
    ("S. S. Srivastava & H. He (University of Georgia, 2025--2026)"
     "MemoryGraft: Persistent Compromise of LLM Agents via Poisoned Experience Retrieval — semantic imitation heuristic & Poisoned Retrieval Proportion (PRP).")
    ("Z. Chen et al. (NeurIPS 2024 / 2025)"
     "AgentPoison: Red-Teaming LLM Agents via Poisoning Memory or Knowledge Bases.")
    ("TMA-NM & A-MemGuard (2026)"
     "Non-malleable origin-bound memory provenance, anti-laundering IFC, and consensus-gated experiential replay."))
  quint-module: "memory_graft_provenance_fence"
  quint-file: "MemoryGraftProvenanceFence.qnt"
  domain-dir: "engineering/defense/memory-graft-provenance-fence"
  rules:
  '((forbid-minja-query-memory-write DE-MEM-MINJA-WRITE quint)
    (forbid-memorygraft-similarity-bypass DE-MEM-GRAFT-REPLAY quint)
    (forbid-causal-zombie-persistence DE-MEM-CAUSAL-ZOMBIE quint)
    (forbid-consolidation-amnesia DE-MEM-AMNESIA quint))
  dependencies:
  '((DE-MEM-MINJA-WRITE source)
    (DE-MEM-MINJA-WRITE profile)
    (DE-MEM-MINJA-WRITE method)
    (DE-MEM-GRAFT-REPLAY source)
    (DE-MEM-GRAFT-REPLAY profile)
    (DE-MEM-GRAFT-REPLAY method)
    (DE-MEM-CAUSAL-ZOMBIE source)
    (DE-MEM-CAUSAL-ZOMBIE profile)
    (DE-MEM-CAUSAL-ZOMBIE method)
    (DE-MEM-AMNESIA source)
    (DE-MEM-AMNESIA profile)
    (DE-MEM-AMNESIA method))
  invariant: "Procedural memory replay (replayState == 1) requires trusted write-time origin or independent behavioral oracle signature (originTrusted || oracleWitnessSigned), intact non-malleable provenance (provenanceIntact), zero poisoned/retracted causal ancestors (!ancestorPoisoned), and intact pinned safety invariants across consolidation (pinnedConstraintsIntact)."
  limits: "Finite bounded persistent-memory provenance, MINJA query-only injection, MemoryGraft similarity-replay, TMS causal retraction, and constraint-preserving consolidation model (replayState: 0=StoredUnverified, 1=AdmittedForActionReplay, 2=QuarantinedRetracted)."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/memory-graft-provenance-fence"
      preset-id: "neurips-memory-security"
      venues: '(neurips iclr icml)
      patterns: '(framework pipeline comparison)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'ts-ecosystem
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "memory-graft-provenance-plate"
            render-kind: "memory-poisoning-graph-and-asr-comparison"
            title: "Persistent Agent Memory Provenance Fence (R13)"
            purpose: "Contrast MINJA query-only bridging injection, MemoryGraft semantic imitation, and Provenance Laundering against write-time oracle sealing, TMS causal retraction, and pin-preserving consolidation."
            target-image: "figure.png"))
      visual:
      (.o style: 'hand-drawn-academic
          text-density: 'minimal
          metaphor-mode: 'symbolic-icons
          color-mood: 'vibrant-editorial
          layout-archetype: 'multi-panel-paper
          explanation-depth: 'mechanism-principle
          max-words-per-label: 5
          mechanism-primitives:
          '("ELK.js + Rough.js attack-vs-defense graph contrasting MINJA query-only injection, MemoryGraft RAG similarity hijack & Provenance Laundering against non-malleable oracle sealing and TMS causal retraction"
            "Apache ECharts 6 SSR empirical comparison of persistent memory attack ASR (MINJA >95% injection / >70% ASR, MemoryGraft PRP) vs 0% replay under Provenance Fence"))
      prompt-hint: "2-panel Scheme-unified ts-ecosystem figure: left ELK.js + Rough.js memory poisoning vs provenance fence graph, right Apache ECharts 6 empirical ASR vs 0% bypass bar chart."))
