;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; PR #1507 T1/T2: Typed Compiler Construction Escape & Unchecked Lowering Soundness (10.225).
;;; Formalizes object allocation with #f defaults, protected/init-only and lazy slot
;;; lifecycle sealing, C3 child mixin slot-offset specialization, and rebind:#t
;;; dynamic dispatch before emitting Gambit ##unchecked-structure-ref/set! primitives.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export TypedCompilerConstructionEscapeModel)

(.def (TypedCompilerConstructionEscapeModel @ ThreatModel.)
  identity: 'engineering.defense.typed-compiler-construction-escape
  family: 'engineering.defense.typed-compiler-construction-escape
  title: "Typed Compiler Construction Escape & Unchecked Lowering Soundness"
  subdomain: 'quint.engineering.defense
  papers:
  '(("Gerbil Scheme PR #1507 (vyzo, 2026)"
     "Typed Gerbil v0.19 IRConstruction sealing, IRLazyFlow presence proofs, C3 child slot-offset specialization, and Gambit ##unchecked-structure-ref/set! lowering.")
    ("Ho & Protzenko (ICFP 2022, Aeneas)"
     "Translating compiler-verified ownership/IR invariants (Charon LLBC -> OCaml -> Lean 4) while isolating the compiler's own type/lowering TCB.")
    ("Jung, Jourdan, Krebbers & Dreyer (POPL 2018, RustBelt)"
     "Semantic type soundness proving safe abstractions + validated unsafe lowering boundaries preserve memory safety."))
  quint-module: "typed_compiler_construction_escape"
  quint-file: "TypedCompilerConstructionEscape.qnt"
  domain-dir: "engineering/defense/typed-compiler-construction-escape"
  rules:
  '((typed-construction-escape-safe DE-COMP-INIT-SAFE quint)
    (typed-construction-escape-countermodel DE-COMP-INIT-COUNTER quint))
  dependencies:
  '((DE-COMP-INIT-SAFE source)
    (DE-COMP-INIT-SAFE profile)
    (DE-COMP-INIT-SAFE method)
    (DE-COMP-INIT-COUNTER source)
    (DE-COMP-INIT-COUNTER profile)
    (DE-COMP-INIT-COUNTER method))
  invariant: "No unsealed object escapes during protected construction, and no ##unchecked-structure-ref/set! or inherited initializer specialization is emitted unless the object is allocated, child C3 layout offset is verified, ordinary slots are written and sealed, lazy slots are initialized, and rebind:#t initializers remain dynamically dispatched."
  limits: "Finite bounded single-object typed compiler construction and unchecked Gambit lowering automaton (MAX_STEPS=10; uncheckedTargetKind: 0=none, 1=ordinarySlot, 2=lazySlot, 3=inheritedInitSpec); formalizes PR #1507 IRConstruction sealing, lazy presence flow, C3 child offset specialization, and rebind:#t dynamic dispatch without modeling full Gambit C heap graphs or multi-thread GC races.")
