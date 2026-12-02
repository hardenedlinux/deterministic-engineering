;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import
  (only-in :clan/poo/object .def .o .get)
  "types.ss" "config.ss" "func.ss"
  (only-in :deterministic-engineering/library/project-organization/objects ProjectOrganizationScopeExports))
(export ProjectFormation)
(.def ProjectFormation
  identity: 'project-formation
  tags: '(engineering driver organization de.layer.foundation)
  core: (.o
          admissions: (.o
                        Config: (.o
                                  export-path: '(config)
                                  contract-path: '(contracts config)))
          scope-contract: (.get FormationScopeContract value-contract)
          exports: (.o (:: module-scope)
                     library: ProjectOrganizationScopeExports
                     config: Config
                     semantics: Config
                     contracts: (.o
                                  config: FormationConfigContract
                                  scope: FormationScopeContract)
                     program: FormationProgram
                     method-bindings: (bind-formation-methods (.get module-scope library))
                     reason: (.get module-scope method-bindings reason operation)
                     render: (.get module-scope method-bindings render operation)))
  features: (.o))
