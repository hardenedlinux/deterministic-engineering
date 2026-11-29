;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :deterministic-engineering/packages/quint-models/threat/execution/scheme-bridge-writeback-actor-aot-confinement/objects
                 SchemeBridgeWritebackActorAotConfinementModel)
        "../../../support/quint-model-qualification.ss")
(export scheme-bridge-writeback-actor-aot-confinement-qualification-test)

(def scheme-bridge-writeback-actor-aot-confinement-qualification-test
  (make-quint-model-qualification-suite
    "scheme-bridge-writeback-actor-aot-confinement"
    SchemeBridgeWritebackActorAotConfinementModel))
