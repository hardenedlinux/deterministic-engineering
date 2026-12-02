;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
(import :std/test
        (only-in :tao3k/yuanxu/testing yuanxu-test-case) :clan/poo/object
 (only-in :clan/poo/type validate)
 "../../../../types.ss"
 "../../../../library/project-organization/types.ss"
 "../../../../library/project-organization/objects.ss"
 "../../../../library/project-formation/types.ss"
 "../../../../library/project-formation/objects.ss")
(export organization-library-test)
(def organization-library-test
 (test-suite "Organization declarations, independent demand and Module policy"
  (yuanxu-test-case "family inherits the single generation and model has actual catalog closure"
   (check-equal? (.get OrganizationDeclarationContract contract-version) (.get LibraryDeclarationContract contract-version))
   (validate (.get OrganizationDeclarationContract value-contract) OrganizationDeclaration)
   (def model (validate (.get OrganizationModelContract value-contract) ProjectOrganization))
   (check-equal? (.get model role) 'organization)
   (check-equal? (.get model parent) #f)
   (check-equal? (.get model mapping catalog-id) (.get model catalog identity))
   (check-equal? (.get model capabilities) '(organization-demands))
   (check-equal? (length (.get model required-capabilities)) 4))
  (yuanxu-test-case "lost demand, wrong role, duplicate roles and catalog escape refuse"
   (def expected (.get OrganizationModelContract value-contract))
   (for-each (lambda (candidate) (check-exception (validate expected candidate) error?))
    (list (.cc ProjectOrganization 'products '())
          (.cc ProjectOrganization 'method-refs '())
          (.cc ProjectOrganization 'methods (.cc (.get ProjectOrganization methods) 'reason
            (.cc (.get ProjectOrganization methods reason) 'claims '(foreign-obligation))))
          (.cc ProjectOrganization 'methods (.cc (.get ProjectOrganization methods) 'render
            (.cc (.get ProjectOrganization methods render) 'catalog-ref
              (.cc (.get ProjectOrganization methods render catalog-ref) 'identity 'foreign-catalog))))
          (.cc ProjectOrganization 'role 'generic-model)
          (.cc ProjectOrganization 'roles (cons (car (.get ProjectOrganization roles)) (.get ProjectOrganization roles)))
          (.cc ProjectOrganization 'catalog (.cc (.get ProjectOrganization catalog) 'definitions '("Foreign"))))))
  (yuanxu-test-case "Module policy cannot claim runtime authority or change Program owner"
   (def expected (.get FormationConfigContract value-contract))
   (validate expected FormationSemantics)
   (check-exception (validate expected (.cc FormationSemantics 'authority 'runtime-authority)) error?)
   (check-exception (validate expected (.cc FormationSemantics 'program-owner 'foreign)) error?))
  (yuanxu-test-case "BUG-R58: OrganizationCatalogContract enforces safe relative sysml asset path, owner match & unique definitions"
   (def cat-vc (.get OrganizationCatalogContract value-contract))
   (def base-cat (.get ProjectOrganization catalog))
   (validate cat-vc base-cat)
   (for-each
     (lambda (bad-cat) (check-exception (validate cat-vc bad-cat) error?))
     (list (.cc base-cat 'asset (.cc (.get base-cat asset) 'relative-path "../outside.sysml"))
           (.cc base-cat 'asset (.cc (.get base-cat asset) 'relative-path "a\\b.sysml"))
           (.cc base-cat 'asset (.cc (.get base-cat asset) 'relative-path "C:/evil.sysml"))
           (.cc base-cat 'asset (.cc (.get base-cat asset) 'kind 'org))
           (.cc base-cat 'asset (.cc (.get base-cat asset) 'owner 'foreign-owner))
           (.cc base-cat 'definitions '("Dup" "Dup")))))))
