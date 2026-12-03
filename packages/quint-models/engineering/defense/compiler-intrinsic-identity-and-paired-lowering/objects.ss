;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Compiler Intrinsic Identity, Paired Runtime-Optimizer Lowering Coherence,
;;; Reflective MOP Slot Safety & Mutual Letrec Lazy Flow Ordering (10.225).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export CompilerIntrinsicIdentityAndPairedLoweringModel)

(.def (CompilerIntrinsicIdentityAndPairedLoweringModel @ ThreatModel.)
  identity: 'engineering.defense.compiler-intrinsic-identity-and-paired-lowering
  family: 'engineering.defense.compiler-intrinsic-identity-and-paired-lowering
  title: "Compiler Intrinsic Identity, Paired Lowering Coherence & Reflective MOP Slot Safety"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Gerbil Scheme PR #1507 Audit (2026)"
     "Emitted-symbol vs. admitted-descriptor confused deputy across namespace:#f passes, runtime/optimizer paired allocation lowering coherence, reflective MOP #f-offset/const-slot safety, and IRLetrecValues lazy-flow pre-binding.")
    ("Ho & Protzenko (ICFP 2022, Aeneas)"
     "Isolating compiler lowering and runtime TCB contracts prior to pure functional Lean 4 verification."))
  quint-module: "CompilerIntrinsicIdentityAndPairedLowering"
  quint-file: "CompilerIntrinsicIdentityAndPairedLowering.qnt"
  domain-dir: "engineering/defense/compiler-intrinsic-identity-and-paired-lowering"
  rules:
  '((compiler-intrinsic-paired-safe DE-COMP-COHERENCE-SAFE quint)
    (compiler-intrinsic-paired-countermodel DE-COMP-COHERENCE-COUNTER quint))
  dependencies:
  '((DE-COMP-COHERENCE-SAFE source)
    (DE-COMP-COHERENCE-SAFE profile)
    (DE-COMP-COHERENCE-SAFE method)
    (DE-COMP-COHERENCE-COUNTER source)
    (DE-COMP-COHERENCE-COUNTER profile)
    (DE-COMP-COHERENCE-COUNTER method))
  invariant: "No un-namespaced user procedure is hijacked as a runtime intrinsic, no -O1 lowering rule bypasses runtime layout bounds, no reflective MOP slot op invokes unchecked VM access with a missing (#f) offset or violated typed const contract, and no mutual letrec post-bind clobbers lazy write-once state."
  limits: "Finite bounded multi-layer compiler/runtime coherence automaton covering 3 intrinsic recognition pass layers, paired runtime+optimizer layout bounds, reflective MOP offset/contract checks, and mutual letrec lazy-flow ordering.")
