;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import (only-in :clan/poo/object .def .o .get)
        (only-in :tao3k/yuanxu/configuration/json config-defaults)
        (only-in :clan/poo/type validate)
        "types.ss" "objects.ss" "config.ss"
        (only-in :deterministic-engineering/library/source-contracts/methods SourceContractsScopeExports))
(export ProfileModule)
(.def ProfileModule
  identity: 'source-contract-profiles
  tags: '(engineering profile source-contract de.layer.profile)
  core:
  (.o
    admissions: (.o Config: (.o export-path: '(config) contract-path: '(config-type)))
    scope-contract: ScopeType
    exports:
    (.o (:: scope)
      config: Config
      config-type: ConfigType
      configure: (lambda (overrides) (validate ConfigType (config-defaults (.get scope config) overrides)))
      plan-library: SourceContractsScopeExports
      profiles: (source-contract-profiles (.get scope plan-library strategies))
      languages:
      (.o
        c:
        (configured-language (.get scope plan-library) (.get scope profiles) (.get scope plan-library strategies c11)
          (.get scope config programs deterministic-engineering languages c))
        cpp:
        (configured-language (.get scope plan-library) (.get scope profiles) (.get scope plan-library strategies cpp11)
          (.get scope config programs deterministic-engineering languages cpp)))))
  features: (.o))
