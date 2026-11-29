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
(export MygoHostFsConfigTlsMagitConfinement)

(.def MygoHostFsConfigTlsMagitConfinement
  identity: 'mygo-host-fs-config-tls-magit-confinement
  tags: '(quint
          quint.model
          quint.domain.threat
          quint.threat.execution
          quint.property.stateful
          quint.property.emergent-invariant
          quint.property.mbt-ready
          quint.failure.mygo-host-fs-config-tls-magit-confinement-bypass
          de.layer.threat)
  slot-specs: QuintModelSlotSpecs
  defaults: QuintModelDefaultSlots
  governance-floor: QuintModelGovernanceFloor
  core:
  (.o
    admissions: (.o)
    scope-contract: (.get (library-catalog-scope-contract 'mygo-host-fs-config-tls-magit-confinement/scope) value-contract)
    exports:
    (.o entry: MygoHostFsConfigTlsMagitConfinementModel
        config: (.o entry: MygoHostFsConfigTlsMagitConfinementModel)
        contracts: (.o config: ThreatCatalogConfigContract)))
  features: (.o))
