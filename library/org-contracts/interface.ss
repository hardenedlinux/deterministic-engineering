;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Declarative Yuanxu module interface for `library/org-contracts`.
;;; Owns all DE Rule-ID types, Subdomain->Profile contracts, Org Dossier
;;; contracts, dynamic `.org` catalog resolution, and subdomain scanners.
(import (only-in :clan/poo/object .def .o)
        "types.ss"
        "objects.ss"
        "config.ss"
        "org-catalog.ss"
        "contract-validator.ss"
        "concurrency-scanner.ss"
        "storage-scanner.ss"
        "adp-metrics.ss"
        "config-resolver.ss"
        "ascent-overlay.ss"
        "progressive-library-mount.ss"
        "formal-overlay-gate.ss")

(export OrgContracts)

(.def OrgContracts
  identity: 'org-contracts
  tags: '(engineering contract org-contract rule-id subdomain profile de.layer.contract)
  core:
  (.o
    admissions: (.o Config: (.o export-path: '(config) contract-path: '(config-type)))
    scope-contract: DeOrgContractsScopeType
    exports:
    (.o bind-these: #f
        config: Config
        config-type: DeOrgContractsConfigType
        subdomain-profiles: CanonicalSubdomainProfileRegistry
        lookup-subdomain-profile: lookup-canonical-subdomain-profile
        parse-org-catalog: parse-de-org-catalog
        resolve-subdomain-toggles: resolve-de-subdomain-toggles
        subdomain-active-for-scanner?: subdomain-active-for-scanner?
        merge-dynamic-org-projection: merge-dynamic-de-org-projection
        parse-rule-id-contract: parse-de-rule-id-contract
        parse-org-dossier-contract: parse-de-org-dossier-contract
        validate-hotspots-against-rule-contract: validate-hotspots-against-rule-contract
        validate-org-dossier-draft: validate-org-dossier-draft
        project-llm-org-contract: project-llm-org-contract
        scan-repo-sources-adp-metrics: scan-repo-sources-adp-metrics
        parse-de-config-org: parse-de-config-org
        parse-de-config-sexp: parse-de-config-sexp
        parse-de-config-json: parse-de-config-json
        load-de-config-json-file: load-de-config-json-file
        quint-bound->max-steps: quint-bound->max-steps
        resolve-de-config-overlay: resolve-de-config-overlay
        project-de-config-schema: project-de-config-schema
        parse-ascent-overlay-org: parse-ascent-overlay-org
        parse-ascent-overlay-sexp: parse-ascent-overlay-sexp
        evaluate-ai-ascent-overlay: evaluate-ai-ascent-overlay
        project-progressive-library-mount-org: project-progressive-library-mount-org
        evaluate-lean-overlay-semantics: evaluate-lean-overlay-semantics
        evaluate-quint-overlay-semantics: evaluate-quint-overlay-semantics
        contracts: (.o pathology: DePathologyType
                       subdomain: DeSubdomainIdType
                       rule-prefix: DeRulePrefixType
                       severity: DeSeverityType
                       dossier-status: DeDossierStatusType
                       rule-id: DeRuleIdType
                       detection-id: DeDetectionIdType
                       subdomain-profile: DeSubdomainProfileContractType
                       rule-id-spec: DeRuleIdSpecContractType
                       org-dossier-contract: DeOrgDossierContractType
                       project-config: DeProjectConfigContract
                       ascent-overlay-result: DeAscentOverlayResultType
                       progressive-library-mount: DeProgressiveLibraryMountType
                       formal-overlay-gate-result: DeFormalOverlayGateResultType
                       config: DeOrgContractsConfigType
                       scope: DeOrgContractsScopeType)))
  features: (.o))
