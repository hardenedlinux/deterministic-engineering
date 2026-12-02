;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o .get)
        (only-in :deterministic-engineering/types library-image-scope-contract)
        (only-in :deterministic-engineering/library/quint-methods/types EngineeringCatalogConfigContract)
        "objects.ss"
        (only-in :deterministic-engineering/library/quint-profiles/objects
                 QuintModelSlotSpecs
                 QuintModelDefaultSlots
                 QuintModelGovernanceFloor))
(export DifcExfiltrationFence)

(.def DifcExfiltrationFence
  identity: 'difc-exfiltration-fence
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.data-exfiltration
          de.layer.defense
          defense.pathology.misplaced
          defense.mutability.mutable-root
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'difc-exfiltration-fence/scope) value-contract)
    exports:
    (.o entry: DifcExfiltrationFenceModel
        config: (.o entry: DifcExfiltrationFenceModel)
        image-profile:
        (.o scope-identity: 'engineering.defense.difc-exfiltration-fence
            layout-archetype: 'isometric-taint-stack
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("2.5D stacked Trusted Control Plane (CaMeL) isolated from Untrusted Data Plane by No Control Hijack glass barrier"
              "Vertical No-Write-Down Confidentiality Fence blocking direct Secret Taint exfiltration to Public Sink"
              "2-stage Audited Airlock (Gate 1 M3 Capability -> Gate 2 Redaction Sanitizer) producing Safe Public Output")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("neurips2025-0408" "iclr2026-0160" "icml2025-2324" "cvpr2026-Haji-Ali_One_Model_Many_Budgets_Elastic_Latent_Interfaces_for_Diffusion_Transformers_CVPR_2026_paper")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            visual:
            (.o style: 'isometric-3d
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'vibrant-editorial
                layout-archetype: 'isometric-taint-stack
                explanation-depth: 'mechanism-principle
                max-words-per-label: 4))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
