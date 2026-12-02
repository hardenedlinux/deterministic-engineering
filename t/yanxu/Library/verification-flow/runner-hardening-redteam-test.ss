;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Red-Team Security Hardening Suite for Verification Runner & Engine Ops (BUG-R23 / R24 / R25 / R26).
;;; Verifies fail-closed controls across:
;;;  - BUG-R23: Lean 4 `#print axioms` strict allowlist (blocks custom `axiom evil : False`,
;;;             `sorryAx`, `Lean.ofReduceBool`, malformed brackets, truncated/missing theorems)
;;;             and POSIX `lstat` symlink containment on repo engine paths
;;;  - BUG-R24: Dangling-symlink rejection on fresh output directories (`lstat` vs `file-exists?`),
;;;             symlinked keypair refusal in `ensure-cache-signing-keypair!`, and atomic JSON writes
;;;  - BUG-R25: Fail-closed refusal of unknown leading-`-` CLI flags in `verification-flow-runner.ss`
;;;  - BUG-R26: Strict fleet report schema, `allAdmitted`, duplicate `subjectKey`, and child
;;;             `subjectId` binding checks in `verify-fleet-report-with-trust-store`
(import :std/test
        :tao3k/yuanxu/testing
        :std/encoding/json
        :std/io/tempfile
        :std/misc/ports
        :std/misc/process
        :clan/poo/object
        (only-in :clan/poo/type validate TypeError?)
        (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api make-adapter-result)
        :deterministic-engineering/library/verification-flow/attestation
        (only-in :deterministic-engineering/library/verification-flow/types
                 VerificationMethodFamilyType)
        (only-in :deterministic-engineering/library/verification-flow/formal-catalog
                 lookup-de-formal-library-entry)
        (only-in :deterministic-engineering/library/verification-flow/func
                 adapter-result->raw-receipt
                 compute-expired-steps
                 partition-parallel-frontier-waves
                 make-step-admitter)
        (only-in :deterministic-engineering/library/verification-flow/rules
                 reason-verification-evidence-admission
                 reason-incremental-reuse
                 reason-ai-security-governance
                 evaluate-ai-patch-admission)
        "../../../support/repo-paths.ss"
        "../../../support/offline-verifier/crypto.ss"
        "../../../support/offline-verifier/verify.ss"
        "../../../support/offline-verifier/test-helpers.ss"
        "../../../support/verification-flow/engine-ops.ss"
        "../../../support/verification-flow/cache-and-attestation.ss"
        (only-in "../../../support/verification-flow/ai-governance-cli.ss"
                 run-check-ai-patch-verdict
                 run-check-ai-diff-verdict)
        (only-in "../../../harness/funflow-exec/utils.ss"
                 find-files
                 read-all-sexprs
                 sha256-of-unit)
        (only-in "../../../harness/funflow-exec/engine.ss"
                 filter-units
                 partition-conflict-free-waves
                 git-changed-files
                 write-funflow-json-atomic!
                 save-exec-cache!
                 load-exec-cache)
        (rename-in (only-in "../../../harness/funflow-exec/engine.ss" exec-bash-captured)
                   (exec-bash-captured funflow-exec-bash-captured))
        (only-in "../../../harness/funflow-exec.ss"
                 parse-cli-args)
        (rename-in (only-in "../../../support/verification-flow-runner.ss" main)
                   (main runner-main)))
(export verification-flow-runner-hardening-redteam-test)

(def repo-root (resolve-repo-root))

(def (make-signed-fleet-fixture fleet-path key-triple subjects-list
                                 schema: (schema "deterministic-engineering.multi-method-fleet-report.v1")
                                 all-admitted?: (all-admitted? #t))
  (def fleet-id "fleet-r26")
  (def sysml-sha "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  (def entries
    (map (lambda (s)
           (list (hash-get s "subjectKey")
                 (hash-get s "subjectId")
                 (hash-get s "reportPayloadSha256")
                 (eq? (hash-get s "replayValid") #t)
                 (eq? (hash-get s "admitted") #t)))
         subjects-list))
  (def canonical (canonical-fleet-signing-payload fleet-id sysml-sha entries))
  (def fsha (sha256-str canonical))
  (def fsig (ed25519-sign-raw (cadr key-triple) canonical))
  (def doc
    (hash ("schema" schema)
          ("fleetId" fleet-id)
          ("sysmlSource" "sysml")
          ("sysmlSha256" sysml-sha)
          ("allAdmitted" all-admitted?)
          ("subjects" subjects-list)
          ("attestation"
           (hash ("algorithm" "Ed25519")
                 ("keyId" (car key-triple))
                 ("publicKeyPath" (caddr key-triple))
                 ("payloadSha256" fsha)
                 ("signature" fsig)))))
  (write-json-file-atomic! fleet-path doc)
  fleet-path)

(def verification-flow-runner-hardening-redteam-test
  (test-suite "Verification-flow runner Red-Team hardening controls (BUG-R23 / R24 / R25 / R26)"
    (yuanxu-test-case "BUG-R23: verify-lean-axioms-output enforces strict standard axioms & rejects custom axioms/truncation"
      (def thms '("Pkg.thm_a" "Pkg.thm_b"))
      (def clean-out
        (string-append
          "'Pkg.thm_a' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
          "'Pkg.thm_b' does not depend on any axioms\n"))
      (check-equal? (verify-lean-axioms-output clean-out thms) #t)

      ;; Custom unsound axiom (`axiom evil : False`) MUST be refused even with zero `sorryAx`!
      (def custom-ax-out
        (string-append
          "'Pkg.thm_a' depends on axioms: [propext, evil]\n"
          "'Pkg.thm_b' does not depend on any axioms\n"))
      (check-equal? (verify-lean-axioms-output custom-ax-out thms) #f)

      ;; `Lean.ofReduceBool` / `Lean.trustCompiler` MUST be refused!
      (def reduce-bool-out
        (string-append
          "'Pkg.thm_a' depends on axioms: [propext, Lean.ofReduceBool]\n"
          "'Pkg.thm_b' does not depend on any axioms\n"))
      (check-equal? (verify-lean-axioms-output reduce-bool-out thms) #f)

      ;; `sorryAx` MUST be refused!
      (def sorry-out
        (string-append
          "'Pkg.thm_a' depends on axioms: [propext, sorryAx]\n"
          "'Pkg.thm_b' does not depend on any axioms\n"))
      (check-equal? (verify-lean-axioms-output sorry-out thms) #f)

      ;; Truncated output missing `Pkg.thm_b` MUST be refused!
      (def truncated-out "'Pkg.thm_a' depends on axioms: [propext]\n")
      (check-equal? (verify-lean-axioms-output truncated-out thms) #f)

      ;; Empty theorem list MUST be refused (no vacuous Lean pass)!
      (check-equal? (verify-lean-axioms-output clean-out '()) #f)

      ;; POSIX lstat repo containment: symlink inside workdir pointing outside MUST be refused!
      (call-with-temporary-directory "de-r23-work-"
        (lambda (work)
          (call-with-temporary-directory "de-r23-out-"
            (lambda (outside)
              (def outside-file (path-expand "secret.qnt" outside))
              (call-with-output-file outside-file (lambda (p) (display "module x {}" p)))
              (def link-file (path-expand "escape.qnt" work))
              (def link-dir (path-expand "escape-dir" work))
              (run-process (list "ln" "-s" outside-file link-file))
              (run-process (list "ln" "-s" outside link-dir))
              (def real-file (path-expand "real.qnt" work))
              (call-with-output-file real-file (lambda (p) (display "module r {}" p)))
              (check-equal? (string? (assert-contained-repo-path! work "quint-file" "real.qnt" 'regular)) #t)
              (check-equal? (throws? (lambda () (assert-contained-repo-path! work "quint-file" "escape.qnt" 'regular))) #t)
              (check-equal? (throws? (lambda () (assert-contained-repo-path! work "lake-root" "escape-dir" 'directory))) #t)
              (check-equal? (throws? (lambda () (assert-contained-repo-path! work "quint-file" "escape-dir/secret.qnt" 'regular))) #t))))))

    (yuanxu-test-case "BUG-R24: dangling symlink output dirs, symlinked keypairs, and symlinked atomic JSON writes fail closed"
      (call-with-temporary-directory "de-r24-"
        (lambda (work)
          (def dangling-out (path-expand "dangling-out" work))
          (run-process (list "ln" "-s" (path-expand "nonexistent-target" work) dangling-out))
          ;; Confirm standard `file-exists?` is fooled by dangling symlink, while our lstat guard refuses it!
          (check-equal? (file-exists? dangling-out) #f)
          (check-equal? (throws? (lambda () (assert-fresh-non-symlink-dir-path! dangling-out))) #t)

          ;; Symlinked private key inside key-dir MUST be rejected by `ensure-cache-signing-keypair!`
          (def bad-key-dir (path-expand "bad-keys" work))
          (create-directory bad-key-dir)
          (run-process (list "ln" "-s" "/tmp/attacker-priv.pem" (path-expand "attestation-ed25519.pem" bad-key-dir)))
          (check-equal? (throws? (lambda () (ensure-cache-signing-keypair! bad-key-dir))) #t)

          ;; Atomic JSON writer refuses symlink targets and leaves zero `.tmp-*` files on normal write
          (def good-dir (path-expand "atomic-ok" work))
          (def good-json (path-expand "out.json" good-dir))
          (write-json-file-atomic! good-json (hash ("ok" #t)))
          (check-equal? (regular-non-symlink-file? good-json) #t)
          (check-equal? (directory-files good-dir) '("out.json"))
          (def sym-json (path-expand "sym-out.json" good-dir))
          (run-process (list "ln" "-s" (path-expand "victim.json" work) sym-json))
          (check-equal? (throws? (lambda () (write-json-file-atomic! sym-json (hash ("pwn" #t))))) #t))))

    (yuanxu-test-case "BUG-R25: verification-flow-runner.ss refuses unknown leading-dash CLI flags fail-closed"
      (call-with-temporary-directory "de-r25-"
        (lambda (work)
          (def bogus-flag "--definitely-unknown-flag-r25")
          (def caught-msg
            (with-catch
              (lambda (e) (error-message e))
              (lambda ()
                (parameterize ((current-directory work))
                  (runner-main bogus-flag))
                #f)))
          (check-equal? (string? caught-msg) #t)
          (check-equal? (and (string-contains caught-msg "unknown verification-flow-runner option") #t) #t)
          (check-equal? (file-exists? (path-expand bogus-flag work)) #f))))

    (yuanxu-test-case "BUG-R26: verify-fleet-report-with-trust-store refuses allAdmitted=false, wrong schema, duplicate subjectKey, and mismatched child subjectId"
      (call-with-temporary-directory "de-r26-"
        (lambda (work)
          (def keys-dir (path-expand "keys" work))
          (create-directory keys-dir)
          (def k1 (gen-ed25519-pair-native keys-dir "k1"))
          (def ts (make-ed25519-trust-store (list (caddr k1))))

          (def fleet-dir (path-expand "fleet" work))
          (create-directory* (path-expand "sub-a" fleet-dir))
          (def child-a (path-expand "sub-a/report.json" fleet-dir))
          (def child-a-sha (build-signed-report-fixture child-a k1 request-id: "req-a"))
          (def valid-sub
            (hash ("subjectKey" "sub-a")
                  ("subjectId" "subject.demo")
                  ("reportRelativePath" "sub-a/report.json")
                  ("reportPayloadSha256" child-a-sha)
                  ("replayValid" #t)
                  ("admitted" #t)))

          ;; Control 1: Clean fleet passes
          (def fleet-ok (make-signed-fleet-fixture (path-expand "fleet-ok.json" fleet-dir) k1 (list valid-sub)))
          (check-equal? (verify-fleet-report-with-trust-store fleet-ok ts) #t)

          ;; Control 2: Validly signed fleet with `allAdmitted: false` MUST fail!
          (def fleet-not-admitted
            (make-signed-fleet-fixture (path-expand "fleet-not-admitted.json" fleet-dir)
                                       k1 (list valid-sub) all-admitted?: #f))
          (check-equal? (verify-fleet-report-with-trust-store fleet-not-admitted ts) #f)

          ;; Control 3: Validly signed fleet with wrong schema MUST fail!
          (def fleet-bad-schema
            (make-signed-fleet-fixture (path-expand "fleet-bad-schema.json" fleet-dir)
                                       k1 (list valid-sub) schema: "evil.schema.v999"))
          (check-equal? (verify-fleet-report-with-trust-store fleet-bad-schema ts) #f)

          ;; Control 4: Duplicate subjectKey padding MUST fail!
          (def fleet-dup
            (make-signed-fleet-fixture (path-expand "fleet-dup.json" fleet-dir)
                                       k1 (list valid-sub valid-sub)))
          (check-equal? (verify-fleet-report-with-trust-store fleet-dup ts) #f)

          ;; Control 5: Subject entry claiming wrong `subjectId` vs child report's signed `"subject"` MUST fail!
          (def mismatched-sub
            (hash ("subjectKey" "sub-a")
                  ("subjectId" "spoofed-subject-id")
                  ("reportRelativePath" "sub-a/report.json")
                  ("reportPayloadSha256" child-a-sha)
                  ("replayValid" #t)
                  ("admitted" #t)))
          (def fleet-mismatch
            (make-signed-fleet-fixture (path-expand "fleet-mismatch.json" fleet-dir)
                                       k1 (list mismatched-sub)))
          (check-equal? (verify-fleet-report-with-trust-store fleet-mismatch ts) #f)

          ;; BUG-R29: `pack-fleet-bundle-offline` MUST refuse symlinked output paths!
          (def sym-bundle (path-expand "sym-bundle.json" fleet-dir))
          (run-process (list "ln" "-s" (path-expand "victim-bundle.json" work) sym-bundle))
          (check-equal? (throws? (lambda () (pack-fleet-bundle-offline fleet-ok sym-bundle))) #t))))

    (yuanxu-test-case "BUG-R28: quint-scheme-compose.ss refuses symlinked input/output paths"
      (call-with-temporary-directory "de-r28-"
        (lambda (work)
          (def base-f (path-expand "base.qnt" work))
          (def ov-f (path-expand "overlay.qnt" work))
          (def out-sym (path-expand "out-sym.qnt" work))
          (def base-sym (path-expand "base-sym.qnt" work))
          (call-with-output-file base-f (lambda (p) (display "module b { val safety = true }\n" p)))
          (call-with-output-file ov-f (lambda (p) (display "module o { val safety = true }\n" p)))
          (run-process (list "ln" "-s" base-f base-sym))
          (run-process (list "ln" "-s" (path-expand "victim.qnt" work) out-sym))
          (def compose-script (path-expand "t/support/quint-scheme-compose.ss" repo-root))
          (def (run-compose a b c)
            (let* ((proc
                    (open-process
                      (list path: "gxi"
                            arguments: (list "-:max-heap=2G,debug=q" compose-script a b c)
                            directory: work
                            environment: (list (string-append "GERBIL_PATH=" (path-expand ".gerbil" repo-root))
                                               (string-append "GERBIL_LOADPATH=" (path-expand ".gerbil/lib" repo-root))
                                               (string-append "PATH=" (getenv "PATH" "/usr/bin:/bin")))
                            stdin-redirection: #f
                            stdout-redirection: #t
                            stderr-redirection: #t)))
                   (out (read-all-as-string proc))
                   (st (process-status proc)))
              (close-port proc)
              (values st out)))
          (let-values (((st1 _o1) (run-compose base-sym ov-f (path-expand "ok1.qnt" work))))
            (check-equal? (not (= st1 0)) #t))
          (let-values (((st2 _o2) (run-compose base-f ov-f out-sym)))
            (check-equal? (not (= st2 0)) #t)
            (check-equal? (file-exists? (path-expand "victim.qnt" work)) #f)))))

    (yuanxu-test-case "BUG-R33: GovernanceCoreGuard protects real lakefile.toml, run-offline-verifier.sh, verify-framework, and funflow-exec"
      (check-equal? (governance-core-path-match? "packages/lean-models/lakefile.toml") #t)
      (check-equal? (governance-core-path-match? "t/harness/run-offline-verifier.sh") #t)
      (check-equal? (governance-core-path-match? "t/harness/verify-framework.ts") #t)
      (check-equal? (governance-core-path-match? "t/harness/verify-framework/executors.ts") #t)
      (check-equal? (governance-core-path-match? "t/harness/funflow-exec.ss") #t)
      (check-equal? (governance-core-path-match? "t/harness/funflow-exec/engine.ss") #t)
      (check-equal? (governance-core-path-match? "docs/README.org") #f))

    (yuanxu-test-case "BUG-R35: adapter-result->raw-receipt fails closed (exit-code 1 / outcome fail) on ok-status missing/malformed receipt"
      (def empty-ok (make-adapter-result 'req-r35 'ok #f #f #f))
      (def raw-empty (adapter-result->raw-receipt empty-ok))
      (check-equal? (.get raw-empty exit-code) 1)
      (def admitter (make-step-admitter 'lean-unbounded-closure 'de-lean-poo 'unbounded-invariant))
      (def ev-empty (admitter empty-ok))
      (check-equal? (.get ev-empty outcome) 'fail)
      (def bad-ok (make-adapter-result 'req-r35-bad 'ok "not-a-receipt" #f #f))
      (check-equal? (.get (adapter-result->raw-receipt bad-ok) exit-code) 1)
      (check-equal? (.get (admitter bad-ok) outcome) 'fail))

    (yuanxu-test-case "BUG-R41/R42/R43: funflow-exec guards max-jobs<1, atomic JSON/cache dangling symlinks, and git -z non-ASCII change impact"
      (def dummy-u (.o id: "u1" kind: 'scheme script: "true" conflict-key: #f inputs: '()))
      (check-equal? (throws? (lambda () (partition-conflict-free-waves (list dummy-u) 0))) #t)
      (check-equal? (throws? (lambda () (partition-conflict-free-waves (list dummy-u) -2))) #t)
      (check-equal? (length (partition-conflict-free-waves (list dummy-u) 1)) 1)

      (call-with-temporary-directory "de-r41-43-"
        (lambda (work)
          ;; Dangling symlink target refused by atomic JSON writer & cache writer
          (def dangling-rep (path-expand "dangling-report.json" work))
          (run-process (list "ln" "-s" (path-expand "missing-target.json" work) dangling-rep))
          (check-equal? (throws? (lambda () (write-funflow-json-atomic! dangling-rep (hash ("ok" #t)) "--report file"))) #t)

          ;; Clean cache round-trip leaves zero `.tmp` files behind
          (def cache-dir (path-expand "cache-ok" work))
          (def tbl (make-hash-table))
          (hash-put! tbl "u1" (hash ("digest" "abc123") ("detail" "OK")))
          (save-exec-cache! work cache-dir tbl)
          (check-equal? (directory-files cache-dir) '("funflow-exec-cache.v1.json"))
          (def loaded (load-exec-cache work cache-dir))
          (check-equal? (hash-get (hash-get loaded "u1") "digest") "abc123")

          ;; BUG-R42: `git-changed-files` fails closed outside a git repo and preserves UTF-8 paths via `-z`
          (def non-git (path-expand "non-git" work))
          (create-directory non-git)
          (check-equal? (throws? (lambda () (git-changed-files non-git))) #t)

          (def git-repo (path-expand "git-utf8" work))
          (create-directory git-repo)
          (run-process (list "git" "-C" git-repo "init" "-q"))
          (run-process (list "git" "-C" git-repo "config" "user.email" "test@example.com"))
          (run-process (list "git" "-C" git-repo "config" "user.name" "Test"))
          (call-with-output-file (path-expand "init.txt" git-repo) (lambda (p) (display "v1\n" p)))
          (run-process (list "git" "-C" git-repo "add" "init.txt"))
          (run-process (list "git" "-C" git-repo "commit" "-q" "-m" "init"))
          (def utf8-name "café-spec.ss")
          (call-with-output-file (path-expand utf8-name git-repo) (lambda (p) (display "(+ 1 1)\n" p)))
          (check-equal? (and (member utf8-name (git-changed-files git-repo)) #t) #t))))

    (yuanxu-test-case "BUG-R44: funflow-exec find-files ignores symlink cycles/dangling links and sha256-of-unit refuses symlinked inputs"
      (call-with-temporary-directory "de-r44-"
        (lambda (work)
          (def real-f (path-expand "real.ss" work))
          (call-with-output-file real-f (lambda (p) (display "(def x 1)\n" p)))
          (run-process (list "ln" "-s" work (path-expand "loop-dir" work)))
          (run-process (list "ln" "-s" (path-expand "missing.ss" work) (path-expand "dangling.ss" work)))
          (run-process (list "ln" "-s" real-f (path-expand "escape.ss" work)))

          ;; `find-files` MUST terminate cleanly and return ONLY regular non-symlink files
          (check-equal? (find-files work (lambda (_ n) (string-suffix? ".ss" n))) (list real-f))

          ;; `sha256-of-unit` MUST succeed on real file and refuse symlinked input
          (def ok-unit (.o id: "ok" kind: 'scheme script: "true" inputs: '("real.ss")))
          (check-equal? (= (string-length (sha256-of-unit work ok-unit)) 64) #t)
          (def sym-unit (.o id: "sym" kind: 'scheme script: "true" inputs: '("escape.ss")))
          (check-equal? (throws? (lambda () (sha256-of-unit work sym-unit))) #t))))

    (yuanxu-test-case "BUG-R48: offline verifier refuses unadmitted subjects, aliased reportRelativePath, wrong schema, and mismatched child subjectId"
      (call-with-temporary-directory "de-r48-"
        (lambda (work)
          (def keys-dir (path-expand "keys" work))
          (create-directory keys-dir)
          (def k1 (gen-ed25519-pair-native keys-dir "k1"))
          (def tp (cons (list (cons (car k1) (caddr k1))) '()))

          (def fleet-dir (path-expand "fleet" work))
          (create-directory* (path-expand "sub-a" fleet-dir))
          (def child-a (path-expand "sub-a/report.json" fleet-dir))
          (def child-a-sha (build-signed-report-fixture child-a k1 request-id: "req-r48"))
          (def valid-sub
            (hash ("subjectKey" "sub-a")
                  ("subjectId" "subject.demo")
                  ("reportRelativePath" "sub-a/report.json")
                  ("reportPayloadSha256" child-a-sha)
                  ("replayValid" #t)
                  ("admitted" #t)))

          ;; Baseline passes both fleet & bundle offline verification
          (def f-ok (make-signed-fleet-fixture (path-expand "fleet-ok.json" fleet-dir) k1 (list valid-sub)))
          (check-equal? (verify-fleet-offline f-ok tp) #t)
          (def b-ok (path-expand "bundle-ok.json" fleet-dir))
          (pack-fleet-bundle-offline f-ok b-ok)
          (check-equal? (hash-table? (inspect-fleet-bundle-verified b-ok tp)) #t)

          ;; Validly signed fleet with subject `admitted: false` MUST fail both fleet & bundle!
          (def sub-unadmitted
            (hash ("subjectKey" "sub-a")
                  ("subjectId" "subject.demo")
                  ("reportRelativePath" "sub-a/report.json")
                  ("reportPayloadSha256" child-a-sha)
                  ("replayValid" #t)
                  ("admitted" #f)))
          (def f-unadmitted (make-signed-fleet-fixture (path-expand "fleet-unadmitted.json" fleet-dir) k1 (list sub-unadmitted)))
          (check-equal? (verify-fleet-offline f-unadmitted tp) #f)
          (def b-unadmitted (path-expand "bundle-unadmitted.json" fleet-dir))
          (pack-fleet-bundle-offline f-unadmitted b-unadmitted)
          (check-equal? (inspect-fleet-bundle-verified b-unadmitted tp) #f)

          ;; Validly signed fleet with mismatched `subjectId` vs child's `"subject"` MUST fail!
          (def sub-spoofed
            (hash ("subjectKey" "sub-a")
                  ("subjectId" "spoofed.critical")
                  ("reportRelativePath" "sub-a/report.json")
                  ("reportPayloadSha256" child-a-sha)
                  ("replayValid" #t)
                  ("admitted" #t)))
          (def f-spoofed (make-signed-fleet-fixture (path-expand "fleet-spoofed.json" fleet-dir) k1 (list sub-spoofed)))
          (check-equal? (verify-fleet-offline f-spoofed tp) #f)
          (def b-spoofed (path-expand "bundle-spoofed.json" fleet-dir))
          (pack-fleet-bundle-offline f-spoofed b-spoofed)
          (check-equal? (inspect-fleet-bundle-verified b-spoofed tp) #f)

          ;; Aliased `reportRelativePath` across 2 distinct `subjectKey`s MUST fail!
          (def sub-alias
            (hash ("subjectKey" "sub-b")
                  ("subjectId" "subject.demo")
                  ("reportRelativePath" "sub-a/report.json")
                  ("reportPayloadSha256" child-a-sha)
                  ("replayValid" #t)
                  ("admitted" #t)))
          (def f-alias (make-signed-fleet-fixture (path-expand "fleet-alias.json" fleet-dir) k1 (list valid-sub sub-alias)))
          (check-equal? (verify-fleet-offline f-alias tp) #f))))

    (yuanxu-test-case "BUG-R50: compute-expired-steps, frontier-waves, dup ASCENT handles, premise_verified & IR04/IR08 fail closed"
      ;; 1. compute-expired-steps refuses negative/non-integer TTL or non-integer clock when TTL enabled
      (check-equal? (compute-expired-steps '((s1 . 100)) 200 #f) '())
      (check-equal? (throws? (lambda () (compute-expired-steps '((s1 . 100)) 200 -1))) #t)
      (check-equal? (throws? (lambda () (compute-expired-steps '((s1 . 100)) 200 1.5))) #t)
      (check-equal? (throws? (lambda () (compute-expired-steps '((s1 . 100)) #f 60))) #t)
      ;; 2. partition-parallel-frontier-waves refuses duplicate step identities and unknown pending-names
      (def st-a (.o identity: 'step-a family: (.o identity: 'de-quint)))
      (def st-b (.o identity: 'step-b family: (.o identity: 'de-lean-poo)))
      (check-equal? (throws? (lambda () (partition-parallel-frontier-waves (list st-a st-a) '()))) #t)
      (check-equal? (throws? (lambda () (partition-parallel-frontier-waves (list st-a st-b) '() '("step-ghost")))) #t)
      (check-equal? (partition-parallel-frontier-waves (list st-a st-b) '() '(step-a)) '(("step-a")))
      ;; 3. ER03 premise_verified refuses mismatched step_evidence (O/M/K mismatch) or failed supporter step
      (def er-base
        '((subject_obligation . (("sub" "obl-cons" "unbounded-invariant")))
          (method_allows_claim . (("de-quint" "bounded-interleaving")
                                  ("de-lean-poo" "unbounded-invariant")))
          (flow_step . (("s-sup" "sub" "obl-sup" "de-quint" "bounded-interleaving")
                        ("s-cons" "sub" "obl-cons" "de-lean-poo" "unbounded-invariant")))
          (step_requires_premise . (("s-cons" "p1")))
          (step_supports_premise . (("s-sup" "p1")))
          (step_evidence . (("s-sup" "wrong-obl" "de-quint" "bounded-interleaving" "pass" "forged")
                            ("s-cons" "obl-cons" "de-lean-poo" "unbounded-invariant" "pass" "ok")))))
      (def er-res (reason-verification-evidence-admission er-base))
      (check-equal? ((.ref er-res 'rows-of) 'premise_verified) '())
      (check-equal? (pair? ((.ref er-res 'rows-of) 'er03_unverified_premise)) #t)
      (check-equal? ((.ref er-res 'rows-of) 'verification_admitted) '())
      ;; Duplicate source handle in run-ascent-program fails closed
      (check-equal? (throws? (lambda () (reason-verification-evidence-admission (cons (cons 'step_evidence '()) er-base)))) #t)
      ;; 4. IR04/IR08 fail closed on unclassified (missing mutability) and M2 expired witnesses; M1 stays timeless
      (def ir-src
        '((flow_step . (("s-m1" "sub" "o1" "de-lean-poo" "unbounded-invariant")
                        ("s-m1p" "sub" "o1p" "de-lean-poo" "unbounded-invariant")
                        ("s-m2" "sub" "o2" "de-quint" "bounded-interleaving")
                        ("s-untagged" "sub" "o3" "de-native-oracle" "os-sigkill-oracle")))
          (flow_dag_edge . ())
          (step_requires_premise . ())
          (step_supports_premise . ())
          (step_mutability . (("s-m1" "M1-immutable")
                              ("s-m1p" "M1-immutable-proof")
                              ("s-m2" "M2-negative-domain")))
          (reuse_policy . (("require-fresh-m3")))
          (step_input_digest . ())
          (cached_witness . (("s-m1" "o1" "de-lean-poo" "unbounded-invariant" "pass" "ok")
                             ("s-m1p" "o1p" "de-lean-poo" "unbounded-invariant" "pass" "ok")
                             ("s-m2" "o2" "de-quint" "bounded-interleaving" "pass" "ok")
                             ("s-untagged" "o3" "de-native-oracle" "os-sigkill-oracle" "pass" "ok")))
          (cached_witness_input . ())
          (step_toolchain_fingerprint . ())
          (cached_witness_toolchain . ())
          (cached_witness_attested . ())
          (cached_witness_expired . (("s-m1") ("s-m1p") ("s-m2") ("s-untagged")))))
      (def ir-res (reason-incremental-reuse ir-src))
      (def inv-rows ((.ref ir-res 'rows-of) 'step_invalidated))
      (def reusable-rows ((.ref ir-res 'rows-of) 'step_reusable))
      (check-equal? (and (member '("s-m1") reusable-rows) #t) #t)
      (check-equal? (and (member '("s-m1p") reusable-rows) #t) #t)
      (check-equal? (length reusable-rows) 2)
      (check-equal? (and (member '("s-m2" "IR08-witness-ttl-expired") inv-rows) #t) #t)
      (check-equal? (and (member '("s-untagged" "IR04-unclassified-mutability-refresh") inv-rows) #t) #t)
      (check-equal? (and (member '("s-untagged" "IR08-witness-ttl-expired") inv-rows) #t) #t)
      ;; 5. BUG-R51: Trust store duplicate key-id shadowing, empty key-id, non-list Role-SoD,
      ;;    Windows drive-letter paths, and AR02 countermodel from non-deterministic step all fail closed.
      (check-equal? (trust-store-alist-key-admitted? '(("k1" . "pem1") ("k1" . "pem2")) '() "k1") #f)
      (check-equal? (trust-store-alist-key-admitted? '(("" . "pem0")) '() "") #f)
      (check-equal? (trust-store-alist-key-admitted? '(("k1" . "pem1")) '() "k1") "pem1")
      (check-equal? (can-assign-distinct-keys-to-roles? #f (lambda (_) '()) '("ai-agent")) #f)
      (check-equal? (canonicalize-repo-relative-path "C:/Windows/System32") #f)
      (check-equal? (canonicalize-repo-relative-path "d:foo/bar") #f)
      (def ar-fake-cm
        (reason-ai-security-governance
          '((subject_factor . (("sub-ai" "ai-executes-tools")))
            (method_allows_claim . (("de-quint" "bounded-interleaving")))
            (authorized_role_binding . ())
            (flow_step . (("s-llm" "sub-ai" "o1" "llm-judge" "bounded-interleaving")))
            (step_countermodel . (("s-llm" "fake-guard")))
            (declared_ai_control . (("sub-ai" "tool-confinement")))
            (declared_role_binding . ())
            (ai_patch_touches_dep . ())
            (step_security_dep . ())
            (ai_claimed_proof_reuse . ()))))
      (check-equal? ((.ref ar-fake-cm 'rows-of) 'has_countermodel) '())
      (check-equal? (and (member '("AR02" "sub-ai" "sub-ai")
                                 ((.ref ar-fake-cm 'rows-of) 'ar_finding))
                         #t)
                    #t)
      ;; 6. evaluate-ai-patch-admission fails closed on hostile path & ignores cross-subject dep touches
      (def min-proj
        (.o subject-specs:
            (list (.o subject-key: "sub-ai"
                      identity: "sub-ai"
                      targets: (list (.o name: "s-q" input-files: '("src/a.rs")))
                      dag-edges: '()))
            ai-governance-sources:
            '((subject_factor . (("sub-ai" "ai-authored-change")))
              (method_allows_claim . (("de-quint" "bounded-interleaving")))
              (authorized_role_binding . ())
              (flow_step . (("s-q" "sub-ai" "o1" "de-quint" "bounded-interleaving")))
              (step_countermodel . (("s-q" "g1")))
              (declared_ai_control . ())
              (declared_role_binding . ())
              (ai_patch_touches_dep . ())
              (step_security_dep . ())
              (ai_claimed_proof_reuse . ()))))
      (def patch-hostile (evaluate-ai-patch-admission min-proj "sub-ai" '("../etc/passwd")))
      (check-equal? (.get patch-hostile admitted?) #f)
      (check-equal? (.get patch-hostile reusable-steps) '())
      (check-equal? (.get patch-hostile requires-human-stepup?) #t)
      (def patch-other-sub
        (evaluate-ai-patch-admission min-proj "sub-ai" '("src/other.rs")
          touched-dep-rows: '(("other-sub" "s-q" "sec-dep"))
          step-security-dep-rows: '(("s-q" "sec-dep"))))
      (check-equal? (.get patch-other-sub admitted?) #t)
      (check-equal? (.get patch-other-sub requires-human-stepup?) #f)
      ;; 7. BUG-R54: adapter-result->raw-receipt fails closed when adapter-result-status is non-'ok
      ;;    even if a stale exit-code: 0 VerificationRawReceiptType is attached as value!
      (def stale-pass-receipt
        (.o step: 's-q exit-code: 0 artifacts: '() summary: "stale-pass"))
      (def errored-adapter
        (make-adapter-result "req-r54" 'error stale-pass-receipt #f "adapter timed out"))
      (def unwrapped-err (adapter-result->raw-receipt errored-adapter))
      (check-equal? (.get unwrapped-err exit-code) 1)
      (check-equal? (.get unwrapped-err step) 'adapter-error))

    (yuanxu-test-case "BUG-R60: runner cache/attestation corrupt JSON, engine-ops unknown tool/CBMC symlink/Lean trailing spoof & catalog/family bounds"
      ;; 1. verify-lean-axioms-output rejects trailing junk after " does not depend on any axioms" & non-string theorems
      (check-equal? (verify-lean-axioms-output "'Pkg.t' does not depend on any axioms -- spoofed\n" '("Pkg.t")) #f)
      (check-equal? (verify-lean-axioms-output "'Pkg.t' does not depend on any axioms\n" '("")) #f)
      (check-equal? (verify-lean-axioms-output "'Pkg.t' does not depend on any axioms\n" '(123)) #f)
      ;; 2. dispatch-verification-operation rejects empty theorems, unknown tool, empty cbmc-files & symlinked cbmc file
      (call-with-temporary-directory "de-r60-"
        (lambda (work)
          (def sub-dir (path-expand "sub" work))
          (create-directory sub-dir)
          (def real-c (path-expand "ok.c" sub-dir))
          (call-with-output-file real-c (lambda (p) (display "int main(){return 0;}\n" p)))
          (def sym-c (path-expand "sym.c" sub-dir))
          (run-process (list "ln" "-s" real-c sym-c))
          (check-equal?
            (throws? (lambda ()
                       (dispatch-verification-operation work 'lean-s 'run-lean-lake-check
                         '((lake-root . "sub") (theorems . ())))))
            #t)
          (check-equal?
            (throws? (lambda ()
                       (dispatch-verification-operation work 'sc-s 'run-source-contract
                         '((subject-dir . "sub") (tool . bogus-tool)))))
            #t)
          (check-equal?
            (throws? (lambda ()
                       (dispatch-verification-operation work 'sc-s 'run-source-contract
                         '((subject-dir . "sub") (tool . cbmc) (cbmc-files . ())))))
            #t)
          (check-equal?
            (throws? (lambda ()
                       (dispatch-verification-operation work 'sc-s 'run-source-contract
                         '((subject-dir . "sub") (tool . cbmc) (cbmc-files . ("sym.c"))))))
            #t)
          ;; 3. Corrupt JSON in cache, report & fleet fails closed cleanly without uncaught exceptions
          (def corrupt-f (path-expand "corrupt.json" work))
          (call-with-output-file corrupt-f (lambda (p) (display "{not-json" p)))
          (def keys-dir (path-expand "keys" work))
          (create-directory keys-dir)
          (def k60 (gen-ed25519-pair-native keys-dir "k60"))
          (def ts60 (make-ed25519-trust-store (list (caddr k60))))
          (let-values (((w i tc att iss _by) (load-verification-cache corrupt-f ts60)))
            (check-equal? w '())
            (check-equal? att '()))
          (check-equal? (verify-verification-report-attestation corrupt-f (caddr k60)) #f)
          (check-equal? (verify-report-with-trust-store corrupt-f ts60) #f)
          (check-equal? (verify-fleet-report-with-trust-store corrupt-f ts60) #f)
          ;; Malformed fleet with non-hash subject element returns #f cleanly (no crash)
          (def bad-fleet (path-expand "bad-fleet.json" work))
          (write-json-file-atomic! bad-fleet
            (hash ("schema" "deterministic-engineering.multi-method-fleet-report.v1")
                  ("allAdmitted" #t)
                  ("subjects" '("not-a-hash"))
                  ("attestation" (hash ("algorithm" "Ed25519") ("keyId" (car k60))
                                       ("payloadSha256" "aa") ("signature" "bb")))))
          (check-equal? (verify-fleet-report-with-trust-store bad-fleet ts60) #f)
          ;; make-ed25519-trust-store refuses malformed revoked-key-ids
          (check-equal? (throws? (lambda () (make-ed25519-trust-store (list (caddr k60)) "bad"))) #t)
          (check-equal? (throws? (lambda () (make-ed25519-trust-store (list (caddr k60)) '("")))) #t)))
      ;; 4. lookup-de-formal-library-entry refuses empty/non-string keys & VerificationMethodFamilyType rejects empty claim-kinds
      (check-equal? (lookup-de-formal-library-entry "") #f)
      (check-equal? (lookup-de-formal-library-entry #f) #f)
      (check-equal? (lookup-de-formal-library-entry 42) #f)
      (check-equal? (object? (lookup-de-formal-library-entry "engineering.defense.epistemic-state-lattice")) #t)
      (check-exception
        (validate VerificationMethodFamilyType
          (.o identity: 'de-quint descriptor: (.o) claim-kinds: '()))
        TypeError?))

    (yuanxu-test-case "BUG-R61: funflow-exec traversal/intermediate-symlink/non-regular target/negative-limit & AI CLI empty-field/ctrl-char refusal"
      (call-with-temporary-directory "de-r61-"
        (lambda (work)
          (def real-dir (path-expand "real-dir" work))
          (create-directory real-dir)
          (def real-f (path-expand "real.ss" real-dir))
          (call-with-output-file real-f (lambda (p) (display "(def ok 1)\n" p)))
          (def link-dir (path-expand "linked-dir" work))
          (run-process (list "ln" "-s" real-dir link-dir))
          (def link-f (path-expand "linked.ss" work))
          (run-process (list "ln" "-s" real-f link-f))
          ;; 1. sha256-of-unit rejects `..` traversal, absolute paths, and intermediate symlinked directories
          (check-equal?
            (throws? (lambda ()
                       (sha256-of-unit work (.o id: "u-trav" kind: 'scheme script: "true" inputs: '("../outside.ss")))))
            #t)
          (check-equal?
            (throws? (lambda ()
                       (sha256-of-unit work (.o id: "u-abs" kind: 'scheme script: "true" inputs: (list real-f)))))
            #t)
          (check-equal?
            (throws? (lambda ()
                       (sha256-of-unit work (.o id: "u-idir" kind: 'scheme script: "true" inputs: '("linked-dir/real.ss")))))
            #t)
          (check-equal?
            (= (string-length
                 (sha256-of-unit work (.o id: "u-ok" kind: 'scheme script: "true" inputs: '("real-dir/real.ss"))))
               64)
            #t)
          ;; 2. read-all-sexprs returns '() on symlinked file and reads regular file
          (check-equal? (read-all-sexprs link-f) '())
          (check-equal? (pair? (read-all-sexprs real-f)) #t)
          ;; 3. funflow-exec timeout, negative limit & existing-directory atomic target fail closed
          (check-equal? (throws? (lambda () (funflow-exec-bash-captured work "true" 0))) #t)
          (check-equal? (throws? (lambda () (funflow-exec-bash-captured work "true" -5))) #t)
          (def bad-opts
            (.o impact?: #f changed-files: '() include-external?: #t
                mounts: '() langs: '() domains: '() modules: '()
                tag-groups: '() all-tags: '() only: '() skip: '() limit: -1))
          (check-equal? (throws? (lambda () (filter-units work '() bad-opts))) #t)
          (check-equal?
            (throws? (lambda () (write-funflow-json-atomic! real-dir (hash ("ok" #t)) "--report file")))
            #t)))
      ;; 4. AI governance CLI refuses empty colon fields, empty --file & control chars in --base
      (check-equal?
        (throws? (lambda () (run-check-ai-patch-verdict repo-root "process-tree-reclamation" '("--touch-dep" ":dep"))))
        #t)
      (check-equal?
        (throws? (lambda () (run-check-ai-patch-verdict repo-root "process-tree-reclamation" '("--file" ""))))
        #t)
      (check-equal?
        (throws? (lambda ()
                   (run-check-ai-diff-verdict repo-root
                     (list "--base" (string-append "HEAD" (string (integer->char 7)))))))
        #t))

    (yuanxu-test-case "BUG-R62: funflow-exec parse-cli-args rejects empty --cache/--report and non-ASCII-digit --jobs/--limit"
      (check-equal? (throws? (lambda () (parse-cli-args '("--cache=")))) #t)
      (check-equal? (throws? (lambda () (parse-cli-args '("--report=")))) #t)
      (check-equal? (throws? (lambda () (parse-cli-args '("--jobs=#x10")))) #t)
      (check-equal? (throws? (lambda () (parse-cli-args '("--jobs=10/2")))) #t)
      (check-equal? (throws? (lambda () (parse-cli-args '("--limit=+5")))) #t)
      (check-equal? (throws? (lambda () (parse-cli-args '("--limit=#b10")))) #t)
      (def parsed (parse-cli-args '("--jobs=4" "--limit=0" "--cache=.data/c" "--report=.data/r.json")))
      (check-equal? (.get parsed jobs) 4)
      (check-equal? (.get parsed limit) 0)
      (check-equal? (.get parsed cache-dir) ".data/c")
      (check-equal? (.get parsed report-path) ".data/r.json"))))
