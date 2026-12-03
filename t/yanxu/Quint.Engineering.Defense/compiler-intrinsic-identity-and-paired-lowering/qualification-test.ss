;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :deterministic-engineering/packages/quint-models/engineering/defense/compiler-intrinsic-identity-and-paired-lowering/objects
                 CompilerIntrinsicIdentityAndPairedLoweringModel)
        "../../../support/quint-model-qualification.ss")
(export compiler-intrinsic-identity-and-paired-lowering-qualification-test)

(def compiler-intrinsic-identity-and-paired-lowering-qualification-test
  (make-quint-model-qualification-suite
    "compiler-intrinsic-identity-and-paired-lowering"
    CompilerIntrinsicIdentityAndPairedLoweringModel))
