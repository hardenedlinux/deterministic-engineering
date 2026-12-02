;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :deterministic-engineering/packages/quint-models/engineering/defense/nine-pillar-engineering-closure/objects
                 NinePillarEngineeringClosureModel)
        "../../../support/quint-model-qualification.ss")
(export nine-pillar-engineering-closure-qualification-test)

(def nine-pillar-engineering-closure-qualification-test
  (make-quint-model-qualification-suite
    "nine-pillar-engineering-closure"
    NinePillarEngineeringClosureModel))
