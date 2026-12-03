;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :deterministic-engineering/packages/quint-models/engineering/defense/compiler-guard-hoist-alias-invalidation/objects
                 CompilerGuardHoistAliasInvalidationModel)
        "../../../support/quint-model-qualification.ss")
(export compiler-guard-hoist-alias-invalidation-qualification-test)

(def compiler-guard-hoist-alias-invalidation-qualification-test
  (make-quint-model-qualification-suite
    "compiler-guard-hoist-alias-invalidation"
    CompilerGuardHoistAliasInvalidationModel))
