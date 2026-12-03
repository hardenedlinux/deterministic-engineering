;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; TC01-TC08: Bidirectional Trace Conformance & Confinement Formal Model (10.222).
;;; Self-bootstrapping formal proof that no adaptive-hunting witness reaches Admitted
;;; (decision == 1) without isolated detached Git worktree & zero target mutation,
;;; nono-kernel-block-net confinement, non-trivial formal overlay & overlay-variable
;;; ITF coverage (anti-shadow-import), P4-T1 state transitions, P4-T2 step-level LCS
;;; value & terminal witness alignment, R4 func-sec@1, R3 monotonic confinement, and
;;; invariant human sovereignty (`actionAuthorized == false`).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export BidirectionalTraceConformanceModel)

(.def (BidirectionalTraceConformanceModel @ ThreatModel.)
  identity: 'engineering.defense.bidirectional-trace-conformance
  family: 'engineering.defense.bidirectional-trace-conformance
  title: "Bidirectional Trace Conformance, P4-T1/P4-T2 LCS Alignment & Confinement"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Deterministic Engineering (10.221 / 10.222 / 10.224)"
     "Phase 6 TC01-TC08 bidirectional trace conformance uniting isolated Git worktree, nono-kernel-block-net, anti-junk formalization, anti-shadow-import coverage, P4-T1 anti-constant-state transitions, P4-T2 LCS ITF value alignment, R4 func-sec@1, R3 monotonic confinement, and human sovereignty.")
    ("Specula / Specular (MSRA 2025--2026)"
     "Bidirectional model-code conformance connecting formal specification counterexamples with runtime execution trace validation."))
  quint-module: "bidirectional_trace_conformance"
  quint-file: "BidirectionalTraceConformance.qnt"
  domain-dir: "engineering/defense/bidirectional-trace-conformance"
  rules:
  '((bidirectional-trace-conformance-safe DE-TC-SAFE quint)
    (bidirectional-trace-conformance-countermodel DE-TC-COUNTER quint))
  dependencies:
  '((DE-TC-SAFE source)
    (DE-TC-SAFE profile)
    (DE-TC-SAFE method)
    (DE-TC-COUNTER source)
    (DE-TC-COUNTER profile)
    (DE-TC-COUNTER method))
  invariant: "No adaptive-hunting witness reaches Admitted (decision == 1) unless TC01-TC08 hold simultaneously (isolated worktree, zero target mutation, nono-kernel-block-net, non-trivial overlay, overlay variable ITF coverage, P4-T1 transitions >= 1, P4-T2 LCS value + terminal witness match, R4 func-sec@1, R3 monotonic confinement) and actionAuthorized remains strictly false."
  limits: "Finite bounded single-witness bidirectional trace conformance automaton (MIN_TRANSITIONS=1, MAX_STEPS=10); formalizes TC01-TC08 admission soundness across isolated Git worktree, nono-kernel-block-net, anti-junk formalization, anti-shadow-import overlay coverage, P4-T1 state transitions, P4-T2 LCS value & terminal witness alignment, R4 func-sec@1, R3 monotonic confinement, and actionAuthorized == false human sovereignty without modeling OS kernel internals or arbitrary SMT string theories.")
