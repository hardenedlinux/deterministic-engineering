;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :deterministic-engineering/packages/quint-models/engineering/defense/typed-compiler-construction-escape/objects
                 TypedCompilerConstructionEscapeModel)
        "../../../support/quint-model-qualification.ss")
(export typed-compiler-construction-escape-qualification-test)

(def typed-compiler-construction-escape-qualification-test
  (make-quint-model-qualification-suite
    "typed-compiler-construction-escape"
    TypedCompilerConstructionEscapeModel))
