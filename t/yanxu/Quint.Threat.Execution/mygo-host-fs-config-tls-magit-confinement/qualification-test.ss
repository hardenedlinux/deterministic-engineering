;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :deterministic-engineering/packages/quint-models/threat/execution/mygo-host-fs-config-tls-magit-confinement/objects
                 MygoHostFsConfigTlsMagitConfinementModel)
        "../../../support/quint-model-qualification.ss")
(export mygo-host-fs-config-tls-magit-confinement-qualification-test)

(def mygo-host-fs-config-tls-magit-confinement-qualification-test
  (make-quint-model-qualification-suite
    "mygo-host-fs-config-tls-magit-confinement"
    MygoHostFsConfigTlsMagitConfinementModel))
