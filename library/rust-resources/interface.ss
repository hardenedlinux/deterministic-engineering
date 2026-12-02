;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; -*- Gerbil -*-
(import (only-in :clan/poo/object .def .o .get .ref)
        "types.ss" "objects.ss" "config.ss"
        (only-in :deterministic-engineering/library/backpressure-memory/objects BackpressureScopeExports)
        (only-in :deterministic-engineering/library/backpressure-tokio-rayon/objects TokioRayonScopeExports))
(export RustResources)
(.def RustResources
  identity: 'rust-resources
  tags: '(engineering driver rust de.layer.method)
  core:
  (.o
    admissions: (.o
                  Config: (.o
                            export-path: '(config)
                            contract-path: '(contracts config)))
    scope-contract: (.get RustResourcesScopeContract value-contract)
    exports: (.o (:: scope)
               definitions: RustMethodDefinitions
               parent: BackpressureScopeExports
               config: (.o (:: @ Config)
                         coding-policy: (.get scope model-library config coding-policy)
                         design-policy: (.get scope model-library config design-policy))
               model-library: TokioRayonScopeExports
               contracts: (.o
                            scope: RustResourcesScopeContract
                            config: RustResourcesConfigContract
                            model: RustResourceModelContract
                            integration: BackpressureIntegrationContract
                            coding-policy: BackpressureReviewPolicyContract
                            design-policy: BackpressureDesignReviewPolicyContract)
               policies: (.o
                           coding: (.get scope config coding-policy)
                           design: (.get scope config design-policy))
               entry: ((.get scope model-library specialize)
                        (map (lambda (key) (method-ref (.ref RustMethodDefinitions key)))
                             '(native quint lean)))
               integration-entry: ((.get scope model-library integrate) (.ref scope 'entry)
                                    (method-ref (.get RustMethodDefinitions integration)))
               profile-contract: ResourceProfileContract
               native-profile-contract: ResourceNativeProfileContract
))
  features: (.o))
