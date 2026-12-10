/-
SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
SPDX-License-Identifier: LGPL-2.1-or-later
-/

import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.UncheckedLoweringCore
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.IntrinsicAndReflectiveMop
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.DiagnosticsAndCatalogCoherence
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.FeatureOperationalSoundness
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.RuntimeBoundaryAndComplexity
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.DesignAndEpistemicSoundness
import DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness.PerformanceAndComplexityInvariants

/-!
# Typed Gerbil Unchecked Lowering, Footprint Transport & Aeneas TCB Soundness

Built strictly on **Lean 4 core + `LeanPoo`** (ZERO Mathlib, ZERO Cedar dependency).
Formalizes the structural isomorphism between:
- **Aeneas** (`rustc MIR -> Charon LLBC -> OCaml -> Lean 4`), where compiler-checked
  ownership/borrowing invariants form the TCB for pure functional Lean 4 verification, and
- **Typed Gerbil** (`v0.19`), where `IRConstruction`, `IRLazyFlow`,
  `IRFootprints`, `ir-guards`, `IRSSXICodec`, and `gambit.ss` discharge proof obligations
  before emitting C-level unsafe Gambit primitives (`##unchecked-structure-ref/set!`,
  `IRCallUnchecked`, `(declare (not safe))`).

Machine-checked theorems (72):
1. `unchecked_lowering_soundness_iff` — exact sound & complete characterization of safe unchecked lowering
2. `unsealed_object_blocks_unchecked_lowering` — unsealed receiver or uninitialized `#f` slot blocks lowering
3. `stale_offset_or_rebind_blocks_specialization` — C3 child offset drift or `rebind: #t` blocks static specialization
4. `alias_mutation_or_continuation_blocks_hoist` — alias write or `call/cc` reentry blocks O1 guard hoisting
5. `stale_ssxi_epoch_or_dirty_worker_blocks_lowering` — cross-module SSXI digest drift or poisoned `IRSession` fails closed
6. `aeneas_and_gerbil_tcb_requires_isolation_and_zero_hatches` — unified Aeneas/Gerbil TCB isolation (`M3`) & zero hatches (`T6`)
7. `pass_dag_requires_no_dangling_or_invalidated_premises` — unbounded `∀ N` `ir-pass-sequence` premise closure
8. `pr1507CompilerContract_preserves_rejection` — 2-step `LeanPoo` refinement (+ Aitia/Marlin release host)
9. `baselineTypedIrCertified` — baseline typed IR certification witness
10. `disjoint_footprint_call_transports_type_certificate` — 1-line `Core.Transport` Frame Rule proof reuse
11. `intersecting_alias_write_invalidates_type_certificate` — 1-line `Core.Transport` negative control
12. `all_passes_require_admitted_identity_for_unnamespaced_safety` — bare-name intrinsic confusion across `N` compiler passes
13. `paired_lowering_refines_runtime_allocator_bounds` — paired runtime/optimizer allocator layout bounds
14. `reflective_slot_op_requires_offset_and_contract` — reflective MOP `#f`-offset and slot contract enforcement
15. `binding_form_lazy_flow_preserves_sibling_init` — mutual `letrec`/`letrec*` lazy write-once flow ordering
16. `custom_ctor_annotation_and_rebind_sound_iff` — custom `constructor:`/`metaclass:` `@type` widening & protected initializer rebind identity
17. `early_specializer_erasure_breaks_downstream_checker` — pre-check method specializer reflective write erasure
18. `pqueue_old_resize_stalls_at_len_one` — `(3 * 1) / 2 < 2` zero-growth resize stall counterexample
19. `pqueue_strict_growth_in_bounds` — strict container growth bound `sz1 < max (sz1 + 1) (len + len / 2)`
20. `bogus_fixnum_cast_breaks_real_priority_order` — unsound narrowing `:fixnum` cast on non-fixnum real values
21. `negative_cache_preserves_diagnostic_iff` — negative-cache strict-cast diagnostic preservation
22. `sentinel_negative_cache_drops_diagnostic_on_strict_cast` — bare `#!void` negative-cache countermodel
23. `ssxi_return_sound_iff` — SSXI builtin return-type soundness for `#f`/`#!eof`-returning primitives
24. `non_nullable_ssxi_sentinel_countermodel` — non-nullable SSXI return countermodel
25. `nested_method_devirt_sound_iff` — nested method registration invalidation & two-pass collector idempotency
26. `default_ignore_nested_bind_method_countermodel` — top-level-only `default: ignore` stale devirtualization countermodel
27. `dual_catalog_coherent_iff` — dual system-class catalog predicate coherence
28. `sequence_box_and_unbound_dssl_countermodels` — split-brain catalog predicate & unbound predicate countermodels
29. `ssxi_predicate_folding_sound_of_semantic_subtyping` — operational denotational soundness of `-O1` predicate & `eof-object?` folding
30. `non_nullable_ssxi_folds_eof_and_pred_unsoundly` — concrete operational countermodels for `#f` & `#!eof` sentinel miscompilation
31. `union_sentinel_ssxi_blocks_unsound_folding` — union-widened SSXI types block unsound folding and admit runtime sentinels
32. `hoisted_lowering_is_valid_r7rs_permutation` — `∀ ops st` proof that non-`%#ref` hoisting is a valid R7RS §4.1.3/4.2.2 sequential permutation (and equals strict LTR when writes are disjoint)
33. `reordered_unchecked_call_violates_r7rs_soundness` — exact R7RS soundness boundary: safe reordering is permitted, whereas clobbering a pre-proved operator under `(declare (not safe))` causes UB
34. `eval_order_leanpoo_frame_transport_and_invalidation` — `LeanPoo.Proof.ProofObject` + `Core.Transport` Frame Rule for unchecked-call operator-proof preservation across reordered operands
35. `counter_eq_hash_distinct_for_distinct_allocs` — `∀ s` distinctness & range-invariance of counter-based identity hashing
36. `table_tag_eq_hash_universal_collision` — `∀ s` universal 100% collision proof when table object bits are masked instead of counter
37. `paired_accessor_mutator_lowering_exact_symmetry` — exact accessor/mutator lowering guard symmetry
38. `buggy_slot_guard_breaks_unchecked_mutator_parity` — exact direction proof: checked mutator stays safe while unchecked mutator loses unchecked lowering
39. `typedCompilerFeatureContract_preserves_rejection` — `LeanPoo.Functional.ObjectContract` 2-step refinement over all 4 feature soundness gates
40. `typedCompilerFeatureContract_rejects_each_feature_defect` — concrete `LeanPoo` `diagnose` rejection witnesses for each feature defect class
41. `cross_entry_negative_cache_sound_iff` — multi-entry (`predicate`/`try-cast` -> `strict-cast`) negative-cache diagnostic preservation
42. `predicate_poisoning_drops_first_strict_cast_diagnostic` — countermodel where a non-strict predicate poisons the first strict cast
43. `allocator_boundary_sound_iff` — public `new-instance` system-class rejection + `-O1` fixed-layout static lowering vs internal `__make-object`
44. `system_class_or_unchecked_dynamic_public_alloc_unsound` — countermodels for system-class instantiation and unchecked dynamic public allocation
45. `reflective_single_fetch_actual_class_iff` — single-read descriptor reuse + actual-runtime-class slot lookup + non-`#f` offset guard
46. `checked_grow_capacity_progress_and_no_overflow` — universal strict progress (`sz1 < cap`) and fixnum overflow bound (`cap ≤ maxFixnum`)
47. `collision_quadratic_exceeds_linear_bound` — universal `n < triangleSum n` for `n ≥ 2` and exact `triangleSum 512 = 131328` collision complexity witness
48. `runtimeBoundaryContract_preserves_rejection` — `LeanPoo.Functional.ObjectContract` 2-step refinement over all 4 runtime boundary & complexity invariants
49. `blank_allocator_preserves_slot_contracts_iff` — public `#f`-initializing blank allocator (`new-instance`) vs non-nullable typed-slot contracts
50. `blank_allocator_on_non_nullable_slot_causes_o1_ub` — countermodel for uninitialized `#f` escaping into `-O1` unchecked primitives
51. `truthy_non_boolean_ssxi_folding_sound` — widened return types (`tMaybeFixnum`/`tAny`) block unsound `boolean?`/`fixnum?` folding
52. `declared_bool_on_fixnum_return_miscompiles` — countermodel for declaring `boolean::t` on fixnum/truthy builtins (`string-contains`, `every`, `vector-every`)
53. `put_back_grow_preserves_byte_stream` — buffered-IO `put-back` grow cursor invariant (`rlo' = 0`)
54. `forgotten_rlo_reset_drops_prefix_bytes` — countermodel reproducing silent prefix byte drop when `rlo` is not reset
55. `epistemic_conflict_dominance_iff` — conflict-dominated Horn-clause saturation blocks `.proven` on contradictory states
56. `optimistic_saturation_returns_proven_on_contradiction` — countermodel showing optimistic `proven`-first precedence ignores `(refutes goal)`
57. `lock_retry_preserves_fatal_errors_and_bounds_eexist` — bounded `eexist` retry and zero fatal-error (`eacces`/`erofs`/`enospc`) masking
58. `designEpistemicContract_preserves_rejection` — `LeanPoo.Functional.ObjectContract` 2-step refinement over all 7 design & epistemic soundness gates
59. `specializer_unchecked_slot_op_sound_iff` — exact receiver-subtyping & slot-contract soundness for method specializer unchecked slot lowering
60. `cross_class_mutator_specializer_poisons_typed_slot` — countermodel where name-only specializer turns `.notAnInstance` into `.typedSlotPoisonedUB` / `.crossClassSlotLeak`
61. `macro_fender_binder_coherence_iff` — `syntax-case` dispatch fender binder identity characterization
62. `unbound_fender_identifier_renders_clause_dead` — universal dead-clause proof when a fender queries an unbound identifier instead of the pattern binder
63. `buffer_cache_alloc_min_cap_and_no_overflow` — universal `∀ W n` minimum-capacity contract, `< 2×` overhead, and zero fixnum shift overflow
64. `buffer_cache_cold_miss_roundtrip_fixed_point` — universal `∀ W n` ceiling-get / floor-put bucket fixed-point & zero-shrink reuse (+ `n = 13` old-policy counterexample)
65. `buffer_cache_odd_external_safe_and_boundary_fallback` — odd external buffer non-undersizing safety & exact 64-bit (`W=60`) / 32-bit (`W=29`) fixnum-boundary fallback
66. `memo_table_hit_zero_recompute_and_total_fallback` — bounded memoized constant-table totality & zero-recompute hit invariant vs dead-cache / missing-`else` countermodel
67. `fold_accumulator_preservation_and_void_corruption` — total counting-fold accumulator preservation vs one-armed `unless` `#!void` corruption
68. `geometric_vs_linear_growth_allocation_bounds` — exact closed-form `Θ(P · k²)` linear-page-grow vs `< 2×` geometric doubling allocation bounds
69. `nested_retry_exponential_vs_decoupled_linear_work` — universal `∀ r ≥ 2, K ≥ 3`, `r * K < r ^ K` decoupled loop analysis vs nested speculative body retry
70. `loop_copy_barrier_decouples_inplace_bce_from_peeling` — zero-copy in-place inductive BCE dominance over copy-barrier-coupled gating on `let` / `@type` loops
71. `specializer_memo_reduces_quadratic_per_call_to_linear` — universal `∀ C, m` (`C ≥ 2, m ≥ 4` or `C ≥ 3, m ≥ 3`), `m*(m-1) + C*m < C*m*(m-1)` memoized specializer selection bound
72. `performanceComplexityContract_preserves_rejection` — `LeanPoo.Functional.ObjectContract` 2-step refinement over all 6 performance & complexity gates
-/
