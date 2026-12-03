;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :deterministic-engineering/packages/quint-models/engineering/defense/bidirectional-trace-conformance/objects
                 BidirectionalTraceConformanceModel)
        "../../../support/quint-model-qualification.ss")
(export bidirectional-trace-conformance-qualification-test)

(def bidirectional-trace-conformance-qualification-test
  (make-quint-model-qualification-suite
    "bidirectional-trace-conformance"
    BidirectionalTraceConformanceModel))
