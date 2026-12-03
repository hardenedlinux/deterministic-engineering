;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o .get)
        (only-in :deterministic-engineering/types library-catalog-scope-contract)
        (only-in :deterministic-engineering/library/quint-methods/types EngineeringCatalogConfigContract)
        "objects.ss"
        (only-in :deterministic-engineering/library/quint-profiles/objects
                 QuintModelSlotSpecs
                 QuintModelDefaultSlots
                 QuintModelGovernanceFloor))
(export BidirectionalTraceConformance)

(.def BidirectionalTraceConformance
  identity: 'bidirectional-trace-conformance
  tags: '(quint
          quint.model
          quint.domain.engineering
          quint.engineering.defense
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.agent-evasion
          de.layer.defense
          defense.pathology.masking
          defense.mutability.mutable-root
          defense.property.guard-declared
          defense.property.guard-pruned)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-catalog-scope-contract 'bidirectional-trace-conformance/scope) value-contract)
    exports:
    (.o entry: BidirectionalTraceConformanceModel
        config: (.o entry: BidirectionalTraceConformanceModel)
        contracts: (.o config: EngineeringCatalogConfigContract)))
  features: (.o))
