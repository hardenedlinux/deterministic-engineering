;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Verification Runner — Fun-Flow DAG Pipeline, Fleet Orchestrator & Reuse Predictor (10.154).
(import
  :std/encoding/base64
  :std/encoding/json
  :clan/poo/object
  (only-in :clan/poo/type validate)
  (only-in :tao3k/agentic-ai-lab/modules/funflow/control-plane/api
           make-runtime-adapter
           make-adapter-result
           make-local-eager-strategy
           make-cached-local-eager-strategy
           make-runner
           runner-plan
           runner-run
           run-result-receipt
           validate-replay-report
           replay-report-valid?
           replay-report-status
           execution-request-name
           execution-request-request
           execution-request-plan-id
           execution-request-node-id)
  (only-in :deterministic-engineering/library/verification-flow/attestation
           dsse-v1-pae
           sort-by)
  :deterministic-engineering/library/verification-flow/types
  :deterministic-engineering/library/verification-flow/func
  :deterministic-engineering/library/verification-flow/rules
  :deterministic-engineering/library/verification-flow/sysml-compiler
  :deterministic-engineering/library/verification-flow/methods
  (only-in "../offline-verifier/crypto.ss"
           regular-non-symlink-file?
           assert-fresh-non-symlink-dir-path!
           write-json-file-atomic!)
  "engine-ops.ss"
  "cache-and-attestation.ss")
(export
  make-real-verification-runtime-adapter
  run-multi-method-verification-pipeline
  run-multi-method-fleet
  run-impacted-multi-method-fleet
  predict-fleet-reuse-plan)

(def (execute-parallel-frontier-waves repo-root subject-obj spec reuse-plan)
  (def pending-names (and reuse-plan (.get reuse-plan pending)))
  (def waves (partition-parallel-frontier-waves (.get subject-obj steps)
                                                (.get subject-obj dag-edges)
                                                pending-names))
  (def tspec-by-name (make-hash-table))
  (for-each (lambda (ts) (hash-put! tspec-by-name (.get ts name) ts)) (.get spec targets))
  (def precomputed (make-hash-table))
  (def sum-ms 0)
  (def t0 (real-time))
  (for-each
    (lambda (wave)
      (def (run-one step-str)
        (def ts (hash-get tspec-by-name step-str))
        (unless ts
          (error "execute-parallel-frontier-waves: unknown step target spec" step-str))
        (def st0 (real-time))
        (def raw (dispatch-verification-operation
                   repo-root
                   (string->symbol step-str)
                   (.get ts operation)
                   (target-spec->payload ts)))
        (def dt-ms (inexact->exact (round (* 1000.0 (- (real-time) st0)))))
        (list step-str raw dt-ms))
      (def results
        (if (> (length wave) 1)
          (let ((threads (map (lambda (s) (spawn run-one s)) wave)))
            (map thread-join! threads))
          (map run-one wave)))
      (for-each
        (lambda (r)
          (hash-put! precomputed (car r) (cadr r))
          (set! sum-ms (+ sum-ms (caddr r))))
        results))
    waves)
  (def wall-ms (inexact->exact (round (* 1000.0 (- (real-time) t0)))))
  (values precomputed
          (.o bind-these: #f
              parallel?: #t
              wave-count: (length waves)
              waves: waves
              wall-ms: wall-ms
              sum-step-ms: sum-ms)))

(def (make-real-verification-runtime-adapter repo-root (reuse-plan #f) (cached-by-step #f) (precomputed-by-step #f))
  (def reusable-list (if reuse-plan (.get reuse-plan reusable) '()))
  (def executed '())
  (def reused '())
  (def adapter
    (make-runtime-adapter
      'de-ops-contained-runner
      '(external)
      (lambda (request)
        (def step-name (execution-request-name request))
        (def step-str (symbol->string step-name))
        (def req-body (execution-request-request request))
        (def op (and (pair? req-body) (pair? (cdr req-body)) (cadr req-body)))
        (def payload (and (pair? req-body) (pair? (cdr req-body)) (pair? (cddr req-body)) (caddr req-body)))
        (def cached-rec (and cached-by-step
                             (member step-str reusable-list)
                             (hash-get cached-by-step step-str)))
        (def pre-rec (and precomputed-by-step (hash-get precomputed-by-step step-str)))
        (def raw-receipt
          (cond
           (cached-rec
            (set! reused (cons step-str reused))
            (validate VerificationRawReceiptType
              (.o step: step-name
                  exit-code: 0
                  artifacts: (list (cons 'cache-hit #t))
                  summary: (let ((prev (or (hash-get cached-rec "detail") "cached pass")))
                             (if (string-prefix? "[CACHE-HIT] " prev)
                               prev
                               (string-append "[CACHE-HIT] " prev))))))
           (pre-rec
            (set! executed (cons step-str executed))
            pre-rec)
           (else
            (set! executed (cons step-str executed))
            (dispatch-verification-operation repo-root step-name op payload))))
        (def ok? (= (.get raw-receipt exit-code) 0))
        (make-adapter-result
          (list 'de-ops-request step-name op)
          (if ok? 'ok 'failed)
          raw-receipt
          (list 'de-ops-artifact (execution-request-plan-id request) (execution-request-node-id request))
          (if ok? #f (.get raw-receipt summary))))
      (lambda (req-id)
        (make-adapter-result req-id 'ok #f #f #f))
      (lambda (request)
        (make-adapter-result (list 'de-ops-store (execution-request-name request)) 'ok #f #f #f))
      (lambda (handle)
        (make-adapter-result (list 'de-ops-get handle) 'ok #f handle #f))))
  (.o bind-these: #f
      adapter: adapter
      stats: (lambda ()
               (.o bind-these: #f
                   executed: (reverse executed)
                   reused: (reverse reused)))))

(def (wire-rows rows)
  (map (lambda (row)
         (map (lambda (v) (if (symbol? v) (symbol->string v) v)) row))
       rows))

(def (evidence-record->json-hash ev)
  (hash ("step" (symbol->string (.get ev step)))
        ("obligation" (symbol->string (.get ev obligation)))
        ("method" (symbol->string (.get ev method)))
        ("claimKind" (symbol->string (.get ev claim-kind)))
        ("outcome" (symbol->string (.get ev outcome)))
        ("detail" (.get ev detail))))

(def (run-multi-method-verification-pipeline
       repo-root
       subject-key: (subject-key 'process-tree-reclamation)
       output-dir: (output-dir #f)
       cache-dir: (cache-dir #f)
       policy-flags: (policy-flags '())
       parallel?: (parallel? #t)
       m3-ttl-seconds: (m3-ttl-seconds #f)
       now-epoch: (now-epoch #f)
       signing-keypair: (signing-keypair #f)
       trust-store: (trust-store #f)
       request-id: (request-id "req-pt-m5-001"))
  (def sysml-path (sysml-spec-path repo-root))
  (validate-sysml-strict-cached repo-root)
  (def sysml-projected (project-sysml-model repo-root))
  (def sysml-gov-sources (.get sysml-projected governance-sources))

  (def mr-result (reason-multi-method-governance sysml-gov-sources))
  (def mr-findings ((.ref mr-result 'rows-of) 'mr_finding))
  (def mr-open-premises ((.ref mr-result 'rows-of) 'mr03_open_premise))
  (unless (and (null? mr-findings) (null? mr-open-premises))
    (error "ASCENT MR01-MR08 pre-flight refused SysML v2 specification"
           (list mr-findings mr-open-premises)))
  (def ar-result (reason-ai-security-governance (.get sysml-projected ai-governance-sources)))
  (def ar-findings ((.ref ar-result 'rows-of) 'ar_finding))
  (unless (null? ar-findings)
    (error "ASCENT AR01-AR05 AI Security pre-flight refused SysML v2 specification"
           ar-findings))

  (let* ((bundle (compile-sysml-subject-by-key sysml-projected subject-key))
         (subject-obj (.get bundle subject))
         (step-mutability (.get bundle mutability))
         (step-input-files (.get bundle input-files)))
    (def subject-id (.get subject-obj identity))
    (def subject-gov-sources (filter-governance-sources-for-subject sysml-gov-sources subject-id))
    (def dag-receipt (subject->dag-receipt subject-obj))
    (def dag-manifest (subject->dag-runtime-manifest subject-obj request-id))

    (def resolved-cache-dir (and cache-dir (path-expand cache-dir repo-root)))
    (def cache-file
      (and resolved-cache-dir (path-expand "verification-cache.v1.json" resolved-cache-dir)))
    (def keypair
      (cond
       (signing-keypair signing-keypair)
       (resolved-cache-dir (ensure-cache-signing-keypair! resolved-cache-dir))
       (output-dir (ensure-cache-signing-keypair!
                     (path-expand ".data/verification-keys" repo-root)))
       (else #f)))
    (def cache-verifier (or trust-store (and keypair (.get keypair public-key))))
    (def current-digests (if cache-file (compute-step-input-digests repo-root step-input-files) '()))
    (def current-toolchains (compute-step-toolchain-fingerprints repo-root subject-gov-sources))
    (def effective-policy-flags
      (if (and cache-file (not (member "require-signed-cache" policy-flags)))
        (cons "require-signed-cache" policy-flags)
        policy-flags))
    (def effective-now (or now-epoch (current-unix-epoch-seconds)))
    (let-values (((cached-w-rows cached-i-rows cached-tc-rows attested-steps cached-issued-alist cached-by-step)
                  (load-verification-cache cache-file cache-verifier)))
      (def expired-steps (compute-expired-steps cached-issued-alist effective-now m3-ttl-seconds))
      (def reuse-plan
        (if cache-file
          (reuse-result->plan
            (reason-incremental-reuse
              (build-incremental-reuse-sources
                subject-gov-sources
                step-mutability
                effective-policy-flags
                current-digests
                cached-w-rows
                cached-i-rows
                current-toolchains
                cached-tc-rows
                attested-steps
                expired-steps)))
          #f))

      (let-values (((precomputed-by-step exec-metrics)
                    (if parallel?
                      (execute-parallel-frontier-waves repo-root subject-obj (.get bundle spec) reuse-plan)
                      (values #f (.o bind-these: #f parallel?: #f wave-count: 0 waves: '() wall-ms: 0 sum-step-ms: 0)))))
        (def strategy
          (if cache-file (make-cached-local-eager-strategy) (make-local-eager-strategy)))
        (def adapter-bundle
          (make-real-verification-runtime-adapter repo-root reuse-plan cached-by-step precomputed-by-step))
        (def runner (make-runner strategy (.get adapter-bundle adapter)))
        (def dag-flow (.get subject-obj dag-flow))
        (def input-env
          (validate VerificationInputEnvelopeType
            (.o subject: subject-id
                profile: (if cache-file 'multi-method.m5-cached 'multi-method.m5)
                input-digests: (list (cons 'sysml sysml-path)))))
        (def plan (runner-plan runner dag-flow))
        (def run-res (runner-run runner dag-flow input-env))
        (def root-receipt (run-result-receipt run-res))
        (def replay-rep (validate-replay-report plan root-receipt))

        (def evidence-records (receipt-tree->evidence-records root-receipt))
        (def er-sources (governance+evidence->admission-sources subject-gov-sources evidence-records))
        (def er-result (reason-verification-evidence-admission er-sources))
        (def exec-stats ((.get adapter-bundle stats)))

        (when cache-file
          (save-verification-cache!
            cache-file evidence-records current-digests cached-by-step
            current-toolchains keypair (.get exec-stats reused) effective-now))

        (def cache-summary
          (.o bind-these: #f
              enabled?: (and cache-file #t)
              cache-path: (or cache-file "")
              key-id: (if keypair (.get keypair key-id) "")
              attested-hits: attested-steps
              executed: (.get exec-stats executed)
              reused: (.get exec-stats reused)
              invalidations: (if reuse-plan (.get reuse-plan invalidations) '())))

        (def report-path
          (if output-dir
            (let ((resolved-out (path-expand output-dir repo-root)))
              (assert-fresh-non-symlink-dir-path! resolved-out "fresh verification output directory required")
              (create-directory resolved-out)
              (let* ((rpath (path-expand "report.json" resolved-out))
                     (admitted-rows (wire-rows ((.ref er-result 'rows-of) 'verification_admitted)))
                     (tc-hash (make-hash-table))
                     (tc-pairs (map (lambda (r)
                                      (hash-put! tc-hash (car r) (cadr r))
                                      (cons (car r) (cadr r)))
                                    current-toolchains))
                     (ev-rows (map (lambda (ev)
                                     (list (symbol->string (.get ev step))
                                           (symbol->string (.get ev obligation))
                                           (symbol->string (.get ev method))
                                           (symbol->string (.get ev claim-kind))
                                           (symbol->string (.get ev outcome))
                                           (.get ev detail)))
                                   evidence-records))
                     (canonical-rep
                       (canonical-report-signing-payload
                         (symbol->string subject-id)
                         request-id
                         (symbol->string (replay-report-status replay-rep))
                         (replay-report-valid? replay-rep)
                         (map car admitted-rows)
                         ev-rows
                         tc-pairs))
                     (report-doc
                       (hash
                         ("schema" "deterministic-engineering.multi-method-verification-report.v2")
                         ("subject" (symbol->string subject-id))
                         ("requestId" request-id)
                         ("sysmlSource" sysml-path)
                         ("funflowManifestSchema" (symbol->string (cdr (assoc 'schema dag-manifest))))
                         ("replayStatus" (symbol->string (replay-report-status replay-rep)))
                         ("replayValid" (replay-report-valid? replay-rep))
                         ("toolchainFingerprints" tc-hash)
                         ("mrFindings" (wire-rows mr-findings))
                         ("mrOpenPremises" (wire-rows mr-open-premises))
                         ("erFindings" (wire-rows ((.ref er-result 'rows-of) 'er_finding)))
                         ("obligationsPassed" (wire-rows ((.ref er-result 'rows-of) 'obligation_passed)))
                         ("premisesVerified" (wire-rows ((.ref er-result 'rows-of) 'premise_verified)))
                         ("verificationAdmitted" admitted-rows)
                         ("cacheSummary"
                          (hash ("enabled" (.get cache-summary enabled?))
                                ("cachePath" (.get cache-summary cache-path))
                                ("keyId" (.get cache-summary key-id))
                                ("executed" (.get cache-summary executed))
                                ("reused" (.get cache-summary reused))
                                ("invalidations" (wire-rows (.get cache-summary invalidations)))))
                         ("evidence" (map evidence-record->json-hash evidence-records)))))
                (when keypair
                  (hash-put! report-doc "attestation"
                    (hash ("algorithm" "Ed25519")
                          ("keyId" (.get keypair key-id))
                          ("publicKeyPath" (.get keypair public-key))
                          ("payloadSha256" (sha256-of-string canonical-rep))
                          ("signature" (ed25519-sign-string (.get keypair private-key) canonical-rep)))))
                (write-json-file-atomic! rpath report-doc)
                rpath))
            #f))

        (.o bind-these: #f
            sysml-projected: sysml-projected
            mr-result: mr-result
            reuse-plan: reuse-plan
            cache-summary: cache-summary
            execution-metrics: exec-metrics
            dag-receipt: dag-receipt
            dag-manifest: dag-manifest
            run-result: run-res
            replay-report: replay-rep
            evidence-records: evidence-records
            er-result: er-result
            report-path: report-path)))))

(def (run-multi-method-fleet
       repo-root
       output-dir
       cache-dir: (cache-dir #f)
       policy-flags: (policy-flags '())
       signing-keypair: (signing-keypair #f)
       trust-store: (trust-store #f)
       subject-keys: (explicit-subject-keys #f)
       emit-bundles?: (emit-bundles? #f)
       fleet-id: (fleet-id "fleet-m5-001"))
  (def sysml-path (sysml-spec-path repo-root))
  (def sysml-sha (sha256-of-file sysml-path))
  (def projected (project-sysml-model repo-root))
  (def subject-keys
    (or explicit-subject-keys
        (map (lambda (sp) (string->symbol (.get sp subject-key)))
             (.get projected subject-specs))))
  (unless (and (list? subject-keys)
               (pair? subject-keys)
               (andmap symbol? subject-keys))
    (error "run-multi-method-fleet requires a non-empty list of symbol subject-keys" subject-keys))
  (let ((seen (make-hash-table)))
    (for-each
      (lambda (sk)
        (when (hash-key? seen sk)
          (error "run-multi-method-fleet refuses duplicate subject-key" sk))
        (hash-put! seen sk #t))
      subject-keys))
  (def resolved-out (path-expand output-dir repo-root))
  (assert-fresh-non-symlink-dir-path! resolved-out "fresh fleet output directory required")
  (create-directory* resolved-out)
  (def resolved-cache-dir (and cache-dir (path-expand cache-dir repo-root)))
  (def keypair
    (or signing-keypair
        (ensure-cache-signing-keypair!
          (or resolved-cache-dir (path-expand ".data/verification-keys" repo-root)))))

  (def subject-hashes '())
  (def subject-canonical-entries '())
  (def child-docs-ht (make-hash-table))
  (def total-executed 0)
  (def total-reused 0)
  (def all-admitted? #t)

  (for-each
    (lambda (skey)
      (let* ((skey-str (symbol->string skey))
             (sub-out (path-expand skey-str resolved-out))
             (outcome (run-multi-method-verification-pipeline repo-root
                        subject-key: skey
                        output-dir: sub-out
                        cache-dir: cache-dir
                        policy-flags: policy-flags
                        signing-keypair: keypair
                        trust-store: trust-store
                        request-id: (string-append fleet-id "-" skey-str)))
             (rpath (.get outcome report-path))
             (rdoc (call-with-input-file rpath (cut read-json <> object-as-hash: #t)))
             (ratt (hash-get rdoc "attestation"))
             (rsha (or (and (hash-table? ratt) (hash-get ratt "payloadSha256")) ""))
             (sid (or (hash-get rdoc "subject") ""))
             (rvalid? (replay-report-valid? (.get outcome replay-report)))
             (er-res (.get outcome er-result))
             (admitted? (and rvalid?
                             (null? ((.ref er-res 'rows-of) 'er_finding))
                             (pair? ((.ref er-res 'rows-of) 'verification_admitted))))
             (csum (.get outcome cache-summary))
             (exec-list (.get csum executed))
             (reuse-list (.get csum reused)))
        (set! total-executed (+ total-executed (length exec-list)))
        (set! total-reused (+ total-reused (length reuse-list)))
        (unless admitted? (set! all-admitted? #f))
        (set! subject-canonical-entries
          (cons (list skey-str sid rsha rvalid? admitted?) subject-canonical-entries))
        (when emit-bundles?
          (hash-put! child-docs-ht (string-append skey-str "/report.json") rdoc))
        (set! subject-hashes
          (cons (hash ("subjectKey" skey-str)
                      ("subjectId" sid)
                      ("reportRelativePath" (string-append skey-str "/report.json"))
                      ("reportPayloadSha256" rsha)
                      ("replayValid" rvalid?)
                      ("admitted" admitted?)
                      ("executed" exec-list)
                      ("reused" reuse-list))
                subject-hashes)))
      (##gc))
    subject-keys)

  (def ordered-entries (reverse subject-canonical-entries))
  (def canonical-fleet (canonical-fleet-signing-payload fleet-id sysml-sha ordered-entries))
  (def fleet-sha (sha256-of-string canonical-fleet))
  (def fleet-sig (ed25519-sign-string (.get keypair private-key) canonical-fleet))
  (def fleet-doc
    (hash ("schema" "deterministic-engineering.multi-method-fleet-report.v1")
          ("fleetId" fleet-id)
          ("sysmlSource" sysml-path)
          ("sysmlSha256" sysml-sha)
          ("allAdmitted" all-admitted?)
          ("totalExecuted" total-executed)
          ("totalReused" total-reused)
          ("subjects" (reverse subject-hashes))
          ("attestation"
           (hash ("algorithm" "Ed25519")
                 ("keyId" (.get keypair key-id))
                 ("publicKeyPath" (.get keypair public-key))
                 ("payloadSha256" fleet-sha)
                 ("signature" fleet-sig)))))
  (def fleet-report-path (path-expand "fleet-report.json" resolved-out))
  (write-json-file-atomic! fleet-report-path fleet-doc)
  (def fleet-bundle-path #f)
  (def trust-bundle-path #f)
  (def dsse-statement-path #f)
  (when (and emit-bundles? all-admitted?)
    (set! fleet-bundle-path (path-expand "fleet-evidence-bundle.v1.json" resolved-out))
    (write-json-file-atomic! fleet-bundle-path
      (hash ("schema" "de.attestation.fleet-evidence-bundle.v1")
            ("fleetReport" fleet-doc)
            ("childReports" child-docs-ht)))
    (set! trust-bundle-path (path-expand "trust-bundle.v1.json" resolved-out))
    (let ((effective-ts (or trust-store
                            (make-ed25519-trust-store (list (.get keypair public-key))))))
      (write-ed25519-trust-store-json effective-ts trust-bundle-path inline-pem?: #t))
    (set! dsse-statement-path (path-expand "verification-summary.intoto.dsse.json" resolved-out))
    (let* ((ver-subs
             (sort-by
               (map (lambda (s)
                      (let* ((rel (hash-get s "reportRelativePath"))
                             (cdoc (hash-get child-docs-ht rel))
                             (catt (and (hash-table? cdoc) (hash-get cdoc "attestation")))
                             (cev (and (hash-table? cdoc) (hash-get cdoc "evidence"))))
                        (hash ("subjectKey" (hash-get s "subjectKey"))
                              ("subjectId" (hash-get s "subjectId"))
                              ("keyId" (or (and (hash-table? catt) (hash-get catt "keyId"))
                                           (.get keypair key-id)))
                              ("evidenceCount" (if (list? cev) (length cev) 0)))))
                    (reverse subject-hashes))
               (lambda (a b) (string<? (hash-get a "subjectKey") (hash-get b "subjectKey")))))
           (stmt
             (hash ("_type" "https://in-toto.io/Statement/v1")
                   ("subject"
                    (list (hash ("name" "sysml:10.154-multi-method-funflow-runnable-architecture")
                                ("digest" (hash ("sha256" sysml-sha))))
                          (hash ("name" (string-append "fleet:" fleet-id))
                                ("digest" (hash ("sha256" fleet-sha))))))
                   ("predicateType"
                    "https://deterministic-engineering.hardenedlinux.org/attestation/fleet-verification-summary/v1")
                   ("predicate"
                    (hash ("verifier" "de.offline-attestation-verifier.v1")
                          ("fleetId" fleet-id)
                          ("sysmlSha256" sysml-sha)
                          ("fleetPayloadSha256" fleet-sha)
                          ("rootKeyId" (.get keypair key-id))
                          ("subjectCount" (length ver-subs))
                          ("verifiedSubjects" ver-subs)))))
           (stmt-json (call-with-output-string (lambda (p) (write-json p stmt))))
           (ptype "application/vnd.in-toto+json")
           (pae (dsse-v1-pae ptype stmt-json))
           (dsse-sig (ed25519-sign-string (.get keypair private-key) pae))
           (dsse-env
             (hash ("payloadType" ptype)
                   ("payload" (base64-encode (string->utf8 stmt-json)))
                   ("signatures"
                    (list (hash ("keyid" (.get keypair key-id))
                                ("sig" dsse-sig)))))))
      (write-json-file-atomic! dsse-statement-path dsse-env)))
  (.o bind-these: #f
      fleet-report-path: fleet-report-path
      fleet-bundle-path: fleet-bundle-path
      trust-bundle-path: trust-bundle-path
      dsse-statement-path: dsse-statement-path
      sysml-sha256: sysml-sha
      public-key-path: (.get keypair public-key)
      key-id: (.get keypair key-id)
      subject-keys: subject-keys
      all-admitted?: all-admitted?
      total-executed: total-executed
      total-reused: total-reused))

(def (run-impacted-multi-method-fleet
       repo-root
       changed-paths
       output-dir: (output-dir #f)
       cache-dir: (cache-dir #f)
       policy-flags: (policy-flags '())
       fleet-id: (fleet-id "impact-fleet-001"))
  (def projected (project-sysml-model repo-root))
  (def impact (changed-files->affected-frontier projected changed-paths))
  (def affected-specs (filter (lambda (s) (pair? (.get s affected-steps))) impact))
  (def affected-keys (map (lambda (s) (.get s subject-key)) affected-specs))
  (def resolved-out (and output-dir (path-expand output-dir repo-root)))
  (when resolved-out
    (assert-fresh-non-symlink-dir-path! resolved-out "fresh impact output directory required")
    (create-directory* resolved-out))
  (def total-executed 0)
  (def total-reused 0)
  (def all-admitted? #t)
  (def ran-reports '())
  (for-each
    (lambda (skey)
      (let* ((skey-str (symbol->string skey))
             (sub-out (and resolved-out (path-expand skey-str resolved-out)))
             (outcome (run-multi-method-verification-pipeline repo-root
                        subject-key: skey
                        output-dir: sub-out
                        cache-dir: cache-dir
                        policy-flags: policy-flags
                        request-id: (string-append fleet-id "-" skey-str)))
             (er-res (.get outcome er-result))
             (admitted? (and (replay-report-valid? (.get outcome replay-report))
                             (null? ((.ref er-res 'rows-of) 'er_finding))
                             (pair? ((.ref er-res 'rows-of) 'verification_admitted))))
             (csum (.get outcome cache-summary)))
        (set! total-executed (+ total-executed (length (.get csum executed))))
        (set! total-reused (+ total-reused (length (.get csum reused))))
        (unless admitted? (set! all-admitted? #f))
        (when (.get outcome report-path)
          (set! ran-reports (cons (cons skey (.get outcome report-path)) ran-reports))))
      (##gc))
    affected-keys)
  (.o bind-these: #f
      changed-paths: changed-paths
      affected-keys: affected-keys
      all-admitted?: all-admitted?
      total-executed: total-executed
      total-reused: total-reused
      reports: (reverse ran-reports)))

(def (predict-fleet-reuse-plan
       repo-root
       cache-dir: (cache-dir #f)
       policy-flags: (policy-flags '()))
  (def projected (project-sysml-model repo-root))
  (def sysml-gov-sources (.get projected governance-sources))
  (def resolved-cache-dir (and cache-dir (path-expand cache-dir repo-root)))
  (def cache-file
    (and resolved-cache-dir (path-expand "verification-cache.v1.json" resolved-cache-dir)))
  (def pub-key
    (and resolved-cache-dir
         (let ((p (path-expand "attestation-ed25519.pub.pem" resolved-cache-dir)))
           (and (regular-non-symlink-file? p) p))))
  (def effective-flags
    (if (and cache-file (not (member "require-signed-cache" policy-flags)))
      (cons "require-signed-cache" policy-flags)
      policy-flags))
  (let-values (((cached-w-rows cached-i-rows cached-tc-rows attested-steps _issued _by-step)
                (load-verification-cache cache-file pub-key)))
    (def total-pending 0)
    (def total-reusable 0)
    (def per-subject
      (map (lambda (spec)
             (def skey (string->symbol (.get spec subject-key)))
             (def sid (string->symbol (.get spec identity)))
             (def sub-gov (filter-governance-sources-for-subject sysml-gov-sources sid))
             (def mut (subject-spec->mutability spec))
             (def in-files (subject-spec->input-files spec))
             (def cur-digests (compute-step-input-digests repo-root in-files))
             (def cur-tc (compute-step-toolchain-fingerprints repo-root sub-gov))
             (def plan
               (reuse-result->plan
                 (reason-incremental-reuse
                   (build-incremental-reuse-sources
                     sub-gov mut effective-flags
                     cur-digests cached-w-rows cached-i-rows
                     cur-tc cached-tc-rows attested-steps))))
             (def p-steps (.get plan pending))
             (def r-steps (.get plan reusable))
             (set! total-pending (+ total-pending (length p-steps)))
             (set! total-reusable (+ total-reusable (length r-steps)))
             (.o bind-these: #f
                 subject-key: skey
                 identity: sid
                 pending: p-steps
                 reusable: r-steps
                 invalidations: (.get plan invalidations)))
           (.get projected subject-specs)))
    (.o bind-these: #f
        subjects: per-subject
        total-pending: total-pending
        total-reusable: total-reusable)))
