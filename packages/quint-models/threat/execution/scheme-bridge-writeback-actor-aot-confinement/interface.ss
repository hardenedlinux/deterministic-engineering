;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o .get)
        (only-in :deterministic-engineering/types library-catalog-scope-contract)
        (only-in :deterministic-engineering/library/quint-methods/types ThreatCatalogConfigContract)
        "objects.ss"
        (only-in :deterministic-engineering/library/quint-profiles/objects
                 QuintModelSlotSpecs
                 QuintModelDefaultSlots
                 QuintModelGovernanceFloor))
(export SchemeBridgeWritebackActorAotConfinement)

(.def SchemeBridgeWritebackActorAotConfinement
  identity: 'scheme-bridge-writeback-actor-aot-confinement
  tags: '(quint
          quint.model
          quint.domain.threat
          quint.threat.execution
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.scheme-bridge-writeback-actor-aot-confinement-bypass
          de.layer.threat)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-catalog-scope-contract 'scheme-bridge-writeback-actor-aot-confinement/scope) value-contract)
    exports:
    (.o entry: SchemeBridgeWritebackActorAotConfinementModel
        config: (.o entry: SchemeBridgeWritebackActorAotConfinementModel)
        contracts: (.o config: ThreatCatalogConfigContract)))
  features: (.o))
