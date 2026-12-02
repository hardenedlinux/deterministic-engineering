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
(export MetastableRetryCollapse)

(.def MetastableRetryCollapse
  identity: 'metastable-retry-collapse
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.concurrency
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.metastable-overload
          defense.mutability.mutable-root
          defense.property.guard-declared)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'metastable-retry-collapse/scope) value-contract)
    exports:
    (.o entry: MetastableRetryCollapseModel
        config: (.o entry: MetastableRetryCollapseModel)
        image-profile:
        (.o scope-identity: 'engineering.concurrency.metastable-retry-collapse
            layout-archetype: 'contrast-matrix
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Full-width dark-room macro studio photograph of side-by-side machined black-anodized microfluidic RPC chambers: incandescent coral turbulent feedback vortex on the left vs. electric-cyan DAGOR/Breakwater relief spillway valve and single-slot retry damper on the right"
              "Full-width dark-mode Apache ECharts 6 SSR metastable hysteresis bifurcation curve paired with a frameless oscilloscope verification readout (zero sidebar, zero parchment)")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("neurips2024-0549" "iclr2026-1734" "icml2026-0528" "iclr2023-0901")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'hybrid
            visual:
            (.o style: 'editorial-illustrated
                text-density: 'minimal
                metaphor-mode: 'narrative-scene
                color-mood: 'high-contrast-vivid
                layout-archetype: 'contrast-matrix
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
