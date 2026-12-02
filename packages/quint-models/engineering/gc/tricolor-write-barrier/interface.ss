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
(export TricolorWriteBarrier)

(.def TricolorWriteBarrier
  identity: 'tricolor-write-barrier
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.gc
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.live-object-sweep
          defense.mutability.mutable-root
          defense.property.guard-declared)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-image-scope-contract 'tricolor-write-barrier/scope) value-contract)
    exports:
    (.o entry: TricolorWriteBarrierModel
        config: (.o entry: TricolorWriteBarrierModel)
        image-profile:
        (.o scope-identity: 'engineering.gc.tricolor-write-barrier
            layout-archetype: 'state-transition-lattice
            explanation-depth: 'mechanism-principle
            mechanism-primitives:
            '("1960s Swiss International / Josef Müller-Brockmann Bauhaus paper-cut geometric relief triptych on stark gallery white (#FFFFFF) dramatizing Black (A), Grey (B), and White (C) tri-color object states across 3 equal vertical storyboard columns"
              "Zero-sidebar bold Swiss constructivist typography contrasting the unguarded Black->White premature sweep trap against Dijkstra's Cobalt write-barrier grey shading")
            gallery-commit: "52f0bb05681c49798af2d05795b029023827fcae"
            reference-ids: '("iclr2026-0008" "icml2025-1923" "neurips2025-3185" "neurips2023-1652")
            target-image: "figure.png"
            profile-file: "figure.profile.json"
            runtime-mode: 'ts-ecosystem
            visual:
            (.o style: 'story-storyboard
                text-density: 'minimal
                metaphor-mode: 'symbolic-icons
                color-mood: 'high-contrast-vivid
                layout-archetype: 'state-transition-lattice
                explanation-depth: 'mechanism-principle
                max-words-per-label: 5))
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
