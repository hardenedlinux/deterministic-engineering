;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import :clan/poo/object)
(export Config)

(.def Config
  programs:
  (.o
    deterministic-engineering:
    (.o
      library:
      (.o
        rev: "WORKTREE"
        default-activation: 'ai-on-demand)
      subdomains:
      (.o
        adp-core: (.o enable: #f profile: "de/profile/adp-core" modules: '())
        concurrency: (.o enable: #f profile: "de/profile/concurrency" modules: '())
        storage-durability: (.o enable: #f profile: "de/profile/storage-durability" modules: '())
        memory-safety: (.o enable: #f profile: "de/profile/memory-safety" modules: '())
        api-contracts: (.o enable: #f profile: "de/profile/api-contracts" modules: '())
        parser-codec: (.o enable: #f profile: "de/profile/parser-codec" modules: '())
        sandbox-confinement: (.o enable: #f profile: "de/profile/sandbox-confinement" modules: '())
        distributed-consensus: (.o enable: #f profile: "de/profile/distributed-consensus" modules: '())
        search-indexing: (.o enable: #f profile: "de/profile/search-indexing" modules: '())
        governance-closure: (.o enable: #f profile: "de/profile/governance-closure" modules: '())
        compiler-soundness: (.o enable: #f profile: "de/profile/compiler-soundness" modules: '()))
      formal-libraries:
      (.o
        quint:
        (.o
          enable: #f
          bound: 'bound.standard
          profile: 'assurance.bounded-proof
          timeout: 120
          families: '())
        lean:
        (.o
          enable: #f
          profile: 'assurance.unbounded-proof
          timeout: 120
          core-bases: '("LeanPoo.Functional.ObjectContract"
                        "DeterministicEngineering.Core.Transport"
                        "DeterministicEngineering.Core.Conservation")
          require-zero-sorry?: #t))
      languages:
      (.o
        scheme:
        (.o
          enable: #f
          settings: (.o profile: 'compiler-soundness timeout: 120))
        c:
        (.o
          enable: #f
          settings: (.o profile: 'capacity-body timeout: 45))
        cpp:
        (.o
          enable: #f
          settings: (.o profile: 'lifetime-body timeout: 45))
        rust:
        (.o
          enable: #f
          settings: (.o profile: 'ownership-concurrency timeout: 60))
        go:
        (.o
          enable: #f
          settings: (.o profile: 'channel-context timeout: 60))
        python:
        (.o
          enable: #f
          settings: (.o profile: 'boundary-contracts timeout: 45))
        quint:
        (.o
          enable: #f
          settings: (.o profile: 'assurance.bounded-proof timeout: 120))
        lean:
        (.o
          enable: #f
          settings: (.o profile: 'assurance.unbounded-proof
                        timeout: 120
                        core-bases: '("LeanPoo.Functional.ObjectContract"
                                      "DeterministicEngineering.Core.Transport"
                                      "DeterministicEngineering.Core.Conservation")
                        require-zero-sorry?: #t))))))
