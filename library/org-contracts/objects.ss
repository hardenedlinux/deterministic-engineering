;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Validated POO values, default config, and canonical Subdomain->Profile
;;; contract registry for `library/org-contracts`. Zero I/O.
(import
  :clan/poo/object
  (only-in :clan/poo/type validate)
  (only-in :std/list/list find)
  "types.ss")

(export
  DefaultOrgContractsConfig
  CanonicalSubdomainProfileRegistry
  lookup-canonical-subdomain-profile)

(def DefaultOrgContractsConfig
  (validate DeOrgContractsConfigType
    (.o schema: "deterministic-engineering.org-contracts.v1"
        rule-id-contract-id: "de.rule-id-contract.v1"
        dossier-contract-id: "de.detection-dossier.v1"
        enforce-strict-rule-ids?: #t
        default-subdomain-toggle: "auto")))

(def (mk-subdomain-profile (sub : :string) (prof : :string) (prefix : :string) (pathols : :list) (dtog : :string))
  (validate DeSubdomainProfileContractType
    (.o subdomain: sub
        profile: prof
        rule-prefix: prefix
        allowed-pathologies: pathols
        default-toggle: dtog)))

;;; Single declarative POO registry binding every Subdomain to its Profile,
;;; Rule-ID Prefix, and allowed Pathologies, validated at load time by
;;; `DeSubdomainProfileContractType`.
(def CanonicalSubdomainProfileRegistry
  (list
    (mk-subdomain-profile "adp-core" "de/profile/adp-core" "ADP"
                          '("P1-masking" "P3-over-blocking" "P4-bloat") "on")
    (mk-subdomain-profile "concurrency" "de/profile/concurrency" "CONC"
                          '("P2-misplaced") "on")
    (mk-subdomain-profile "storage-durability" "de/profile/storage-durability" "STOR"
                          '("P2-misplaced") "auto")
    (mk-subdomain-profile "memory-safety" "de/profile/memory-safety" "MEM"
                          '("P2-misplaced") "auto")
    (mk-subdomain-profile "api-contracts" "de/profile/api-contracts" "API"
                          '("P1-masking" "P2-misplaced") "on")
    (mk-subdomain-profile "parser-codec" "de/profile/parser-codec" "PARS"
                          '("P1-masking" "P2-misplaced") "auto")
    (mk-subdomain-profile "sandbox-confinement" "de/profile/sandbox-confinement" "SBOX"
                          '("P2-misplaced") "auto")
    (mk-subdomain-profile "distributed-consensus" "de/profile/distributed-consensus" "CONS"
                          '("P2-misplaced") "auto")
    (mk-subdomain-profile "search-indexing" "de/profile/search-indexing" "SRCH"
                          '("P3-over-blocking") "auto")
    (mk-subdomain-profile "governance-closure" "de/profile/governance-closure" "GOV"
                          '("P4-bloat") "on")))

(def (lookup-canonical-subdomain-profile sub)
  (and (string? sub)
       (find (lambda (p) (equal? (.ref p 'subdomain) (string-downcase sub)))
             CanonicalSubdomainProfileRegistry)))
