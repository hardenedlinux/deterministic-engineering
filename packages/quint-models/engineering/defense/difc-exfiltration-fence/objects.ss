;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Business Extension B7 (10.164): Decentralized Information Flow Control (DIFC),
;;; CaMeL Control-Flow Integrity, and Exfiltration Confinement for Tool-Calling Agents.
;;; Proves three non-interference & integrity invariants against indirect prompt injection:
;;;   1. No-Write-Down Confidentiality: secret-tainted data can never flow into a public
;;;      tool sink without audited declassification (exfiltrationViolations == 0).
;;;   2. CaMeL Control-Flow Integrity: untrusted external inputs can never dictate tool
;;;      control targets (URLs, recipients, shell commands) (controlHijackViolations == 0).
;;;   3. Audited M3 Declassification: secret taint can only be cleared when BOTH an explicit
;;;      M3 declassification capability AND a deterministic redaction sanitizer pass
;;;      (unauthorizedDeclassViolations == 0).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export DifcExfiltrationFenceModel)

(.def (DifcExfiltrationFenceModel @ ThreatModel.)
  identity: 'engineering.defense.difc-exfiltration-fence
  family: 'engineering.defense.difc-exfiltration-fence
  title: "DIFC Taint Confinement, CaMeL Control-Flow Integrity & Audited Declassification"
  subdomain: 'quint.engineering.defense
  papers:
  '(("A. C. Myers & B. Liskov (ACM SOSP 1997) / N. Zeldovich et al. (OSDI 2006)"
     "Decentralized Information Flow Control (DIFC) & HiStar explicit declassification capabilities.")
    ("E. Debenedetti et al. (Google DeepMind, IEEE SaTML 2025)"
     "Defeating Prompt Injections by Design (CaMeL): separating control flow from untrusted data flow.")
    ("M. Costa et al. (Microsoft Research, 2025)"
     "FIDES: Flow Integrity Deterministic Enforcement System — confidentiality & integrity taint labels for LLM agents.")
    ("T. Shi, D. Song et al. (UC Berkeley, 2025)"
     "Progent: Programmable Privilege Control for LLM Agents with monotonic confinement.")
    ("Deterministic Engineering (10.156 / 10.164 / 40.07)"
     "Immutable M1 dual-lattice taint envelopes paired with non-serializable M3 declassification capabilities."))
  quint-module: "difc_exfiltration_fence"
  quint-file: "DifcExfiltrationFence.qnt"
  domain-dir: "engineering/defense/difc-exfiltration-fence"
  rules:
  '((difc-fence-safe DE-DIFC-SAFE quint)
    (difc-fence-countermodel DE-DIFC-COUNTER quint))
  dependencies:
  '((DE-DIFC-SAFE source)
    (DE-DIFC-SAFE profile)
    (DE-DIFC-SAFE method)
    (DE-DIFC-COUNTER source)
    (DE-DIFC-COUNTER profile)
    (DE-DIFC-COUNTER method))
  invariant: "No secret-tainted payload flows to a public sink (exfiltrationViolations == 0), no untrusted external input hijacks tool control flow (controlHijackViolations == 0), and no declassification bypasses explicit M3 capability or deterministic redaction sanitization (unauthorizedDeclassViolations == 0)."
  limits: "Finite single-value confidentiality/integrity lattice and declassification abstraction; does not model timing/length covert channels, steganographic encoding inside allowed public fields, or hardware side channels."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/defense/difc-exfiltration-fence"
      preset-id: "cvpr-pipeline"
      venues: '(iclr neurips cvpr)
      patterns: '(architecture pipeline framework)
      license-filter: 'all
      runtime-mode: 'ar-native
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "difc-camel-fence"
            render-kind: "isometric-information-flow-fence"
            title: "DIFC & CaMeL Dual-Lattice Taint Fence for Tool-Calling Agents"
            purpose: "Illustrate separated trusted control plane vs untrusted data plane, secret-to-public exfiltration wall, and dual-key M3 declassification + sanitizer airlock."
            target-image: "figure.png"))
      visual:
      (.o style: 'isometric-3d
          text-density: 'minimal
          metaphor-mode: 'symbolic-icons
          color-mood: 'vibrant-editorial
          max-words-per-label: 4
          vivid-motifs:
          '("Two separated isometric glass planes: upper Trusted Control Plane (blue) vs lower Untrusted Data Plane (amber/red poisoned email/web input) with hard impenetrable barrier stopping control hijack"
            "Glowing crimson Secret Vault tokens blocked by a tall golden No-Write-Down Exfiltration Fence from reaching Public Sink"
            "Clean dual-key Airlock Chamber requiring BOTH golden M3 Capability Key AND Redaction Sanitizer filter before turning a secret packet into a clean green Public Packet"))
      prompt-hint: "Vivid 2.5D isometric illustration of CaMeL/FIDES/DIFC dual-lattice taint confinement and audited airlock declassification."))
