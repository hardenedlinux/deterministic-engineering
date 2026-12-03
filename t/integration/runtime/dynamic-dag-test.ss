;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

(import :std/test
        :clan/poo/object
        :deterministic-engineering/library/verification-flow/dynamic-dag
        :deterministic-engineering/library/verification-flow/monitoring-projection)

(export dynamic-dag-test)

(def dynamic-dag-test
  (test-suite "DE-owned dynamic declarative ASCENT+FunFlow verification DAG engine"
    (test-case "Valid multi-method AI DAG passes MR01-MR08 + AR01-AR05 and compiles FunFlow waves"
      (let* ((dag
              `((subject . "marlin-mygo/runtime-async")
                (deModules . ("fenced-coalescing-mailbox" "bounded-capacity"))
                (factors . ("ai-executes-tools"))
                (aiControls . ("tool-confinement"))
                (nodes . (((step . "quint-mailbox")
                           (obligation . "ob-epoch-fence")
                           (method . "de-quint")
                           (claimKind . "bounded-interleaving")
                           (deLibraryRef . "engineering.concurrency.fenced-coalescing-mailbox")
                           (produces . ("itf-mailbox-trace"))
                           (countermodels . ("stale-epoch-overwrite")))
                          ((step . "lean-budget")
                           (obligation . "ob-permit-conservation")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant")
                           (deLibraryRef . "DeterministicEngineering.Core.Budget"))
                          ((step . "go-race-repro")
                           (obligation . "ob-epoch-fence-replay")
                           (method . "de-native-oracle")
                           (claimKind . "empirical-mbt-replay")
                           (consumes . ("itf-mailbox-trace")))))
                (edges . (("quint-mailbox" "go-race-repro")))))
             (res (evaluate-dynamic-verification-dag dag)))
        (check-equal? (.get res admitted?) #t)
        (check-equal? (.get res mr-admitted?) #t)
        (check-equal? (.get res ar-admitted?) #t)
        (check-equal? (.get res action-authorized?) #f)
        (check-equal? (.get res mr-findings) '())
        (check-equal? (.get res ar-findings) '())
        ;; Wave 1 runs quint-mailbox & lean-budget in parallel; Wave 2 runs go-race-repro after quint-mailbox.
        (check-equal? (length (.get res funflow-waves)) 2)
        (check (and (member "go-race-repro" (cadr (.get res funflow-waves))) #t) => #t)
        (check (> (length (.get res resolved-library-entries)) 0) => #t)))

    (test-case "AR01 + MR01 mechanically reject non-deterministic llm-judge verifier"
      (let* ((dag
              `((subject . "bad-ai-dag")
                (nodes . (((step . "fake-judge")
                           (obligation . "ob-safety")
                           (method . "llm-judge")
                           (claimKind . "bounded-interleaving"))))))
             (res (evaluate-dynamic-verification-dag dag)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res ar-admitted?) #f)
        (check-equal? (.get res funflow-waves) '())
        (check (and (ormap (lambda (row) (equal? (car row) "AR01")) (.get res ar-findings)) #t) => #t)))

    (test-case "MR05 rejects stateful Quint node missing mandatory countermodel"
      (let* ((dag
              `((subject . "vacuous-quint")
                (nodes . (((step . "quint-no-cm")
                           (obligation . "ob-safety")
                           (method . "de-quint")
                           (claimKind . "bounded-interleaving")
                           (countermodels . ()))))))
             (res (evaluate-dynamic-verification-dag dag)))
        (check-equal? (.get res admitted?) #f)
        (check (and (ormap (lambda (row) (equal? (car row) "MR05")) (.get res mr-findings)) #t) => #t)))

    (test-case "MR08 rejects cyclic Fun-Flow DAG edges"
      (let* ((dag
              `((subject . "cyclic-dag")
                (nodes . (((step . "s1")
                           (obligation . "o1")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))
                          ((step . "s2")
                           (obligation . "o2")
                           (method . "de-lean-poo")
                           (claimKind . "algebraic-bound"))))
                (edges . (("s1" "s2") ("s2" "s1")))))
             (res (evaluate-dynamic-verification-dag dag)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res funflow-waves) '())
        (check (and (ormap (lambda (row) (equal? (car row) "MR08")) (.get res mr-findings)) #t) => #t)))

    (test-case "AR05 rejects AI attempting self-approval as human-approver"
      (let* ((dag
              `((subject . "sod-violation")
                (factors . ("ai-mutates-host-or-governance"))
                (aiControls . ("human-stepup-and-estop"))
                (roleBindings . (("ai-agent" "human-approver")))
                (nodes . (((step . "lean-ok")
                           (obligation . "o1")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))))))
             (res (evaluate-dynamic-verification-dag dag)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res ar-admitted?) #f)
        (check (and (ormap (lambda (row) (equal? (car row) "AR05")) (.get res ar-findings)) #t) => #t)))

    (test-case "Monitoring projection surfaces verified DE formal library entries"
      (let* ((proj (project-de-monitoring-from-yuanxu-intent
                     yuanxu-init-sexp: #f
                     open-edb-signals: '("unbounded-channel")
                     changed-paths: '("runtime/async/fenced_lane.go")))
             (entries (.get proj formal-library-entries)))
        (check (> (length entries) 0) => #t)
        (check (and (ormap (lambda (e) (equal? (.get e quint-import-path)
                                               "./de-library/engineering/defense/epistemic-state-lattice/EpistemicStateLattice"))
                           entries)
                    #t)
               => #t)))

    (test-case "BUG-R34: refuses implicit exclusivity cycle, statefulQuint:#f countermodel opt-out, duplicate step-ids, and dangling edges"
      ;; 1. Implicit exclusivity cycle: explicit `oracle -> source` conflicts with implicit `source -> oracle`
      (let* ((dag-impl-cycle
              `((subject . "implicit-cycle")
                (nodes . (((step . "src-clippy")
                           (obligation . "ob-lint")
                           (method . "de-source-contract")
                           (claimKind . "api-ban-lint"))
                          ((step . "ora-run")
                           (obligation . "ob-oracle")
                           (method . "de-native-oracle")
                           (claimKind . "empirical-mbt-replay"))))
                (edges . (("ora-run" "src-clippy")))))
             (res (evaluate-dynamic-verification-dag dag-impl-cycle)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res funflow-waves) '())
        (check (pair? (.get res schema-errors)) => #t))

      ;; 2. AI trying to opt out of MR05 via `(statefulQuint . #f)` on `de-quint` MUST still trigger MR05!
      (let* ((dag-optout
              `((subject . "quint-optout")
                (nodes . (((step . "q-sneaky")
                           (obligation . "ob-safety")
                           (method . "de-quint")
                           (claimKind . "bounded-interleaving")
                           (statefulQuint . #f)
                           (countermodels . ()))))))
             (res (evaluate-dynamic-verification-dag dag-optout)))
        (check-equal? (.get res admitted?) #f)
        (check (and (ormap (lambda (row) (equal? (car row) "MR05")) (.get res mr-findings)) #t) => #t))

      ;; 3. Duplicate step IDs MUST fail closed
      (let* ((dag-dup
              `((subject . "dup-steps")
                (nodes . (((step . "s1")
                           (obligation . "o1")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))
                          ((step . "s1")
                           (obligation . "o2")
                           (method . "de-lean-poo")
                           (claimKind . "algebraic-bound"))))))
             (res (evaluate-dynamic-verification-dag dag-dup)))
        (check-equal? (.get res admitted?) #f)
        (check (pair? (.get res schema-errors)) => #t))

      ;; 4. Dangling edge referencing unknown step ID MUST fail closed
      (let* ((dag-dangling
              `((subject . "dangling-edge")
                (nodes . (((step . "s1")
                           (obligation . "o1")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))))
                (edges . (("s1" "ghost-step")))))
             (res (evaluate-dynamic-verification-dag dag-dangling)))
        (check-equal? (.get res admitted?) #f)
        (check (pair? (.get res schema-errors)) => #t)))

    (test-case "MR09, AR01 proof-reuse wiring, hallucinated deLibraryRef refusal & 38-model formal catalog"
      ;; 1. MR09: declared obligation with NO covering step MUST fail closed pre-flight
      (let* ((dag-uncovered
              `((subject . "dropped-obligation")
                (obligations . (("ob-critical-safety" "bounded-interleaving")
                                ("ob-trivial" "unbounded-invariant")))
                (nodes . (((step . "s-only-trivial")
                           (obligation . "ob-trivial")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))))))
             (res (evaluate-dynamic-verification-dag dag-uncovered)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res mr-admitted?) #f)
        (check (and (ormap (lambda (row) (equal? (car row) "MR09")) (.get res mr-findings)) #t) => #t))

      ;; 2. AR01: aiPatchTouchesDep + stepSecurityDeps + aiClaimedProofReuse MUST block invalid proof reuse
      (let* ((dag-bad-reuse
              `((subject . "stale-proof-reuse")
                (aiPatchTouchesDep . (("s-lean" "dep-auth-policy")))
                (stepSecurityDeps . (("s-lean" "dep-auth-policy")))
                (aiClaimedProofReuse . ("s-lean"))
                (nodes . (((step . "s-lean")
                           (obligation . "ob-auth")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))))))
             (res (evaluate-dynamic-verification-dag dag-bad-reuse)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res ar-admitted?) #f)
        (check (and (ormap (lambda (row) (equal? (car row) "AR01")) (.get res ar-findings)) #t) => #t))

      ;; 3. Hallucinated deLibraryRef MUST fail closed in schema-errors
      (let* ((dag-hallucinated-ref
              `((subject . "hallucinated-ref")
                (nodes . (((step . "s1")
                           (obligation . "ob-x")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant")
                           (deLibraryRef . "engineering.defense.nonexistent-model-xyz"))))))
             (res (evaluate-dynamic-verification-dag dag-hallucinated-ref)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res unresolved-library-refs) '("engineering.defense.nonexistent-model-xyz"))
        (check (pair? (.get res schema-errors)) => #t))

      ;; 4. Expanded DeFormalLibraryCatalog covers R1-R23 & B14-B21 frontier models (42+ entries)
      (check (>= (length DeFormalLibraryCatalog) 42) => #t)
      (check (object? (lookup-de-formal-library-entry "engineering.defense.mcp-tool-supply-chain-integrity")) => #t)
      (check (object? (lookup-de-formal-library-entry "engineering.defense.skill-supply-chain-sandbox-fence")) => #t)
      (check (object? (lookup-de-formal-library-entry "engineering.defense.cot-monitorability-control-protocol")) => #t)
      (check (object? (lookup-de-formal-library-entry "engineering.defense.a2a-verifiable-authorization-fence")) => #t)
      (check (object? (lookup-de-formal-library-entry "engineering.defense.slopsquatting-dependency-fence")) => #t)
      (check (object? (lookup-de-formal-library-entry "engineering.defense.zk-selective-disclosure")) => #t)
      (check (object? (lookup-de-formal-library-entry "engineering.defense.model-weight-inference-attestation")) => #t))

    (test-case "BUG-R54: subjectFactors alias honored for AR05/PR closure & malformed governance rows fail closed"
      ;; 1. subjectFactors alias MUST trigger AR05 (missing human-stepup-and-estop) instead of being silently dropped
      (let* ((dag-sf
              `((subject . "subject-factors-ar05")
                (subjectFactors . ("ai-mutates-host-or-governance"))
                (nodes . (((step . "s1")
                           (obligation . "o1")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))))))
             (res (evaluate-dynamic-verification-dag dag-sf)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res ar-admitted?) #f)
        (check (and (ormap (lambda (row) (equal? (car row) "AR05")) (.get res ar-findings)) #t) => #t))

      ;; 2. subjectFactors: ("require-nine-pillar-closure") MUST enable PR gate and fail closed when dossier absent
      (let* ((dag-pr
              `((subject . "subject-factors-pr")
                (subjectFactors . ("require-nine-pillar-closure"))
                (nodes . (((step . "s1")
                           (obligation . "o1")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))))))
             (res (evaluate-dynamic-verification-dag dag-pr)))
        (check-equal? (.get res pr-enabled?) #t)
        (check-equal? (.get res pr-admitted?) #f)
        (check-equal? (.get res admitted?) #f))

      ;; 3. Malformed obligations, edges, and roleBindings rows MUST fail closed in schema-errors
      (let* ((dag-bad-rows
              `((subject . "malformed-gov-rows")
                (obligations . (("only-one-element")))
                (edges . (("s1" "s2" "extra-third")))
                (roleBindings . (("ai-agent")))
                (nodes . (((step . "s1")
                           (obligation . "o1")
                           (method . "de-lean-poo")
                           (claimKind . "unbounded-invariant"))))))
             (res (evaluate-dynamic-verification-dag dag-bad-rows)))
        (check-equal? (.get res admitted?) #f)
        (check (>= (length (.get res schema-errors)) 3) => #t)))

    (test-case "10.225: PR #1507 dual-prover compiler DAG admits cleanly while ASCENT MR01 blocks Quint inflation on Lean/Aeneas claims"
      ;; 1. Positive control: Quint bounded traces + LeanPoo lowering/Aeneas proofs + pass-DAG + O0/O1+ASan differential
      (let* ((dag-pr1507
              `((subject . "gerbil-pr1507-compiler-audit")
                (deModules . ("compiler-unchecked-lowering-and-init-escape"
                              "compiler-guard-hoist-footprint-and-continuation"
                              "compiler-ssxi-epoch-and-worker-isolation"
                              "compiler-escape-hatch-and-aeneas-tcb-integrity"))
                (nodes . (((step . "quint-init-escape")
                           (obligation . "ob-init-escape")
                           (method . "de-quint")
                           (claimKind . "bounded-interleaving")
                           (deLibraryRef . "engineering.defense.typed-compiler-construction-escape")
                           (countermodels . ("forbid-unsealed-escape-unchecked-read"
                                             "forbid-stale-parent-slot-offset")))
                          ((step . "lean-lowering-soundness")
                           (obligation . "ob-lowering-soundness")
                           (method . "de-lean-poo")
                           (claimKind . "lowering-soundness-proof")
                           (deLibraryRef . "engineering.defense.typed-compiler-construction-escape"))
                          ((step . "lean-aeneas-tcb")
                           (obligation . "ob-aeneas-tcb")
                           (method . "de-lean-poo")
                           (claimKind . "aeneas-llbc-functional-proof")
                           (deLibraryRef . "engineering.defense.vericoding-proof-integrity"))
                          ((step . "static-pass-dag")
                           (obligation . "ob-pass-dag")
                           (method . "de-source-contract")
                           (claimKind . "compiler-pass-dag-soundness"))
                          ((step . "oracle-o0-o1-asan")
                           (obligation . "ob-o0-o1-diff")
                           (method . "de-native-oracle")
                           (claimKind . "differential-o0-o1-oracle"))))))
             (res (evaluate-dynamic-verification-dag dag-pr1507)))
        (check-equal? (.get res admitted?) #t)
        (check-equal? (.get res mr-admitted?) #t)
        (check-equal? (.get res ar-admitted?) #t)
        (check-equal? (.get res action-authorized?) #f)
        (check-equal? (.get res unresolved-library-refs) '()))

      ;; 2. Negative control (Anti-Quint-Inflation): assigning Aeneas or lowering soundness proof to de-quint MUST fail MR01!
      (let* ((dag-quint-inflation
              `((subject . "forbidden-quint-inflation")
                (nodes . (((step . "bad-quint-aeneas")
                           (obligation . "ob-aeneas-tcb")
                           (method . "de-quint")
                           (claimKind . "aeneas-llbc-functional-proof")
                           (countermodels . ("dummy-cm")))))))
             (res (evaluate-dynamic-verification-dag dag-quint-inflation)))
        (check-equal? (.get res admitted?) #f)
        (check-equal? (.get res mr-admitted?) #f)
        (check (and (ormap (lambda (row) (equal? (car row) "MR01")) (.get res mr-findings)) #t) => #t)))))
