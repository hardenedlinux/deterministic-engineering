;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; PR #1507 T3/T4/T6 + M3: Compiler Guard Hoisting, Footprint Alias Invalidation,
;;; Continuation Reentry, SSXI Epoch Fencing, and Worker/Oracle Isolation (10.225).
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export CompilerGuardHoistAliasInvalidationModel)

(.def (CompilerGuardHoistAliasInvalidationModel @ ThreatModel.)
  identity: 'engineering.defense.compiler-guard-hoist-alias-invalidation
  family: 'engineering.defense.compiler-guard-hoist-alias-invalidation
  title: "Compiler Guard Hoisting, Footprint Alias Invalidation & SSXI Epoch Fencing"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Gerbil Scheme PR #1507 (vyzo, 2026)"
     "O1 ir-guards loop-entry specialization, IRFootprints mutation disjointness, call/cc continuation capture limits, SSXI cross-module metadata transport, and IRSession worker isolation.")
    ("Ho & Protzenko (ICFP 2022, Aeneas)"
     "Compiler-checked ownership/footprint invariants as TCB for pure functional Lean 4 verification.")
    ("Deterministic Engineering (10.221 / 10.222 / 10.225)"
     "Host-vs-SUT oracle isolation, LeanPoo Core.Transport frame rule, and P4-T1/P4-T2 trace-aligned compiler hunting."))
  quint-module: "compiler_guard_hoist_alias_invalidation"
  quint-file: "CompilerGuardHoistAliasInvalidation.qnt"
  domain-dir: "engineering/defense/compiler-guard-hoist-alias-invalidation"
  rules:
  '((compiler-guard-hoist-safe DE-COMP-HOIST-SAFE quint)
    (compiler-guard-hoist-countermodel DE-COMP-HOIST-COUNTER quint))
  dependencies:
  '((DE-COMP-HOIST-SAFE source)
    (DE-COMP-HOIST-SAFE profile)
    (DE-COMP-HOIST-SAFE method)
    (DE-COMP-HOIST-COUNTER source)
    (DE-COMP-HOIST-COUNTER profile)
    (DE-COMP-HOIST-COUNTER method))
  invariant: "No hoisted guard or IRCallUnchecked emission occurs unless a live guard witness holds, the guard is zero-trip safe, callee footprints are disjoint with zero alias mutation or call/cc reentry, cross-module SSXI epoch is fresh, the worker IRSession is clean, and the oracle host stays isolated from SUT toolchains."
  limits: "Finite bounded single-site O1 guard-hoisting, footprint disjointness, continuation reentry, SSXI epoch fencing, and compiler worker/oracle isolation automaton (MAX_STEPS=10); formalizes PR #1507 T3/T4/T6 and M3 host-vs-SUT separation without modeling multi-module dependency graphs or full Scheme call/cc stack frames.")
