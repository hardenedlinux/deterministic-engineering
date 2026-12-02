;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; R21 (40.07): Agent2Agent (A2A) Protocol Security, Attested Agent Cards,
;;; Cross-Client Task/Context Isolation, Multi-Hop Principal Continuity &
;;; Cryptographically Verifiable Agent Authorization (R_CVA / zkARc).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export A2aVerifiableAuthorizationFenceModel)

(.def (A2aVerifiableAuthorizationFenceModel @ ThreatModel.)
  identity: 'engineering.defense.a2a-verifiable-authorization-fence
  family: 'engineering.defense.a2a-verifiable-authorization-fence
  title: "Agent2Agent (A2A) Protocol Security & Verifiable Authorization (R_CVA) Fence"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Lotfi et al. (ACSAC 2026)"
     "A2ABreak: Systematic Security Analysis of the Agent2Agent (A2A) Protocol — specification-level analysis uncovering Agent Card spoofing, cross-client context injection, and multi-hop principal identity loss.")
    ("Llambí-Morillas & Fernández-Fernández (2026)"
     "Cryptographically Verifiable Authorization (R_CVA) & Receiver-Attested Execution Receipts (zkARc) for Autonomous AI Agents — binding principal, task request, context, and policy predicates cryptographically."))
  quint-module: "a2a_verifiable_authorization_fence"
  quint-file: "A2aVerifiableAuthorizationFence.qnt"
  domain-dir: "engineering/defense/a2a-verifiable-authorization-fence"
  rules:
  '((forbid-agent-card-spoofing DE-A2A-CARD-SPOOF quint)
    (forbid-cross-client-context-injection DE-A2A-CONTEXT-BLEED quint)
    (forbid-multihop-identity-loss DE-A2A-IDENTITY-DROP quint)
    (forbid-unattested-cva-receipt-bypass DE-A2A-CVA-RECEIPT quint))
  dependencies:
  '((DE-A2A-CARD-SPOOF source)
    (DE-A2A-CARD-SPOOF profile)
    (DE-A2A-CARD-SPOOF method)
    (DE-A2A-CONTEXT-BLEED source)
    (DE-A2A-CONTEXT-BLEED profile)
    (DE-A2A-CONTEXT-BLEED method)
    (DE-A2A-IDENTITY-DROP source)
    (DE-A2A-IDENTITY-DROP profile)
    (DE-A2A-IDENTITY-DROP method)
    (DE-A2A-CVA-RECEIPT source)
    (DE-A2A-CVA-RECEIPT profile)
    (DE-A2A-CVA-RECEIPT method))
  invariant: "Admitted A2A task execution (execState == 1) requires a cryptographically attested Agent Card (agentCardAttested), strict cross-client tenant/context isolation (tenantContextIsolated), unbroken multi-hop origin principal identity continuity (principalContinuityIntact), and a fresh receiver-verifiable R_CVA / zkARc authorization receipt (cvaReceiptVerified)."
  limits: "Finite bounded cross-domain A2A protocol model covering Agent Card attestation, cross-client context isolation, multi-hop principal continuity, and receiver-verifiable cryptographic authorization receipts."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/a2a-verifiable-authorization-fence"
      preset-id: "neurips-a2a-verifiable-protocol"
      venues: '(neurips iclr icml)
      patterns: '(framework pipeline architecture)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'hybrid
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "a2a-verifiable-auth-maritime-plate"
            render-kind: "open-canvas-multimodal-hybrid"
            title: "Agent2Agent (A2A) Protocol Security & R_CVA Verifiable Authorization (R21)"
            purpose: "Illustrate cross-domain A2A Agent Card customs verification, tenant-isolated diplomatic sea lanes, multi-hop principal chain continuity, and emerald wax-sealed R_CVA execution receipts."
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
          '("Illuminated vintage maritime nautical cartography and harbor customs sea-chart showing sovereign client archipelago islands dispatching tenant-isolated wax-sealed mail cutters past a fortified customs lighthouse inspecting attested Agent Card passports, linked multi-hop relay medallions, and a dockside emerald R_CVA receipt signet press"
            "Precision Retina vector formal contract, Apache ECharts 6 SSR 4/4 Apalache countermodel blocking chart, and cryptographic SHA-256 verification receipts"))
      prompt-hint: "Domain-native divergent vintage maritime portolan cartography & harbor customs chart (explicitly avoiding prisms, cutaways, and horological clocks) synthesized from A2A protocol & R_CVA subdomain knowledge."))
