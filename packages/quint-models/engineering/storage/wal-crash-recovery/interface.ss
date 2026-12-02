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
(export WalCrashRecovery)

(.def WalCrashRecovery
  identity: 'wal-crash-recovery
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.storage
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.crash-recovery
          defense.mutability.immutable
          defense.property.guard-declared)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'wal-crash-recovery/scope) value-contract)
    exports:
    (.o entry: WalCrashRecoveryModel
        config: (.o entry: WalCrashRecoveryModel)
        image-profile:
        (.o scope-identity: 'engineering.storage.wal-crash-recovery
            layout-archetype: 'protocol-swimlane
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("Deep Prussian-indigo cyanotype sun-print engineering blueprint (#0E3A63) with chalk-white isometric drafting & 45-degree architectural cross-hatching splitting Volatile RAM above a jagged drafting-yellow POWER LOSS fracture from Durable Disk WAL & Redo bedrock below"
              "Full-width cyanotype Apache ECharts 6 SSR crash-recovery version step-ladder tracing walBufVer, walDiskVer, dataDiskVer, and ackedCommitVer across powerLossAndRecover")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("iclr2026-1583" "icml2023-0064" "neurips2023-1016" "neurips2024-1114")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'ts-ecosystem
            visual:
            (.o style: 'isometric-3d
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'blueprint-technical
                layout-archetype: 'protocol-swimlane
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
