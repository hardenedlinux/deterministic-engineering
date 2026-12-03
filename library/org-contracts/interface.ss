;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Declarative Yuanxu module interface for `library/org-contracts`.
;;; Owns all DE Rule-ID types, Subdomain->Profile contracts, Org Dossier
;;; contracts, dynamic `.org` catalog resolution, unified 3-layer Org/S-expr/JSON
;;; project config resolution, AI self-tuning ASCENT overlay, progressive Org
;;; formal-library mount projection, formal overlay semantic gate, and subdomain scanners.
(import (only-in :clan/poo/object .def .o)
        "types.ss"
        "objects.ss"
        "config.ss"
        (prefix-in "org-catalog.ss" oc-)
        (prefix-in "contract-validator.ss" cv-)
        "concurrency-scanner.ss"
        "storage-scanner.ss"
        (prefix-in "adp-metrics.ss" adp-)
        (prefix-in "config-resolver.ss" cr-)
        (prefix-in "ascent-overlay.ss" ao-)
        (prefix-in "progressive-library-mount.ss" plm-)
        (prefix-in "formal-overlay-gate.ss" fog-))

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
        parse-org-catalog: oc-parse-de-org-catalog
        resolve-subdomain-toggles: oc-resolve-de-subdomain-toggles
        subdomain-active-for-scanner?: oc-subdomain-active-for-scanner?
        merge-dynamic-org-projection: oc-merge-dynamic-de-org-projection
        parse-rule-id-contract: cv-parse-de-rule-id-contract
        parse-org-dossier-contract: cv-parse-de-org-dossier-contract
        validate-hotspots-against-rule-contract: cv-validate-hotspots-against-rule-contract
        validate-org-dossier-draft: cv-validate-org-dossier-draft
        project-llm-org-contract: cv-project-llm-org-contract
        scan-repo-sources-adp-metrics: adp-scan-repo-sources-adp-metrics
        parse-de-config-org: cr-parse-de-config-org
        parse-de-config-sexp: cr-parse-de-config-sexp
        parse-de-config-json: cr-parse-de-config-json
        load-de-config-json-file: cr-load-de-config-json-file
        quint-bound->max-steps: cr-quint-bound->max-steps
        resolve-de-config-overlay: cr-resolve-de-config-overlay
        project-de-config-schema: cr-project-de-config-schema
        parse-ascent-overlay-org: ao-parse-ascent-overlay-org
        parse-ascent-overlay-sexp: ao-parse-ascent-overlay-sexp
        evaluate-ai-ascent-overlay: ao-evaluate-ai-ascent-overlay
        project-progressive-library-mount-org: plm-project-progressive-library-mount-org
        evaluate-lean-overlay-semantics: fog-evaluate-lean-overlay-semantics
        evaluate-quint-overlay-semantics: fog-evaluate-quint-overlay-semantics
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
                       project-config: cr-DeProjectConfigContract
                       ascent-overlay-result: DeAscentOverlayResultType
                       progressive-library-mount: DeProgressiveLibraryMountType
                       formal-overlay-gate-result: DeFormalOverlayGateResultType
                       config: DeOrgContractsConfigType
                       scope: DeOrgContractsScopeType)))
  features: (.o))
