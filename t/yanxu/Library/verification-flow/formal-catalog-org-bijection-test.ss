;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; PR07 Bidirectional Static Binding Suite:
;;;   `catalog/engineering-library.org` (30 DE modules, 10 subdomains)
;;;   <-> `VerificationFlow` (`DeFormalLibraryCatalog`, `DeCanonicalAspLenses`,
;;;       `project-formal-library`, `evaluate-dynamic-dag`)
;;;   <-> Real `.qnt` & `.lean` artifacts on disk.
(import :std/test
        :clan/poo/object
        (only-in :clan/poo/type validate)
        (only-in :gerbil/core string-prefix? string-split string-join)
        (only-in :std/io/file read-file-string)
        (only-in :tao3k/yuanxu/testing yuanxu-test-case)
        (only-in "../../../support/repo-paths.ss" resolve-repo-root)
        (only-in :deterministic-engineering/library/verification-flow/interface
                 VerificationFlow))

(export verification-flow-formal-catalog-org-bijection-test)

(def vf-exports (.get VerificationFlow core exports))
(def vf-scope-contract (.get VerificationFlow core scope-contract))
(def formal-library-catalog (.get vf-exports formal-library-catalog))
(def lookup-formal-library (.get vf-exports lookup-formal-library))
(def project-formal-library (.get vf-exports project-formal-library))
(def canonical-asp-lenses (.get vf-exports canonical-asp-lenses))
(def evaluate-dynamic-dag (.get vf-exports evaluate-dynamic-dag))

(def repo-root (resolve-repo-root))
(def org-catalog-path (path-expand "catalog/engineering-library.org" repo-root))

(def (trim-ws s)
  (let* ((n (string-length s))
         (start (let loop ((i 0))
                  (if (and (< i n) (char-whitespace? (string-ref s i))) (loop (+ i 1)) i)))
         (end (let loop ((j n))
                (if (and (> j start) (char-whitespace? (string-ref s (- j 1)))) (loop (- j 1)) j))))
    (substring s start end)))

(def (split-csv s)
  (filter (lambda (x) (> (string-length x) 0))
          (map trim-ws (string-split s #\,))))

;; Minimal Org drawer reader for the static bijection test (zero I/O, zero eval).
(def (read-org-catalog-rows org-text)
  (def rows '())
  (def cur-props '())
  (def in-entry? #f)
  (def in-props? #f)
  (def (flush!)
    (when (and in-entry? (pair? cur-props))
      (set! rows (cons (reverse cur-props) rows)))
    (set! cur-props '())
    (set! in-entry? #f)
    (set! in-props? #f))
  (for-each
    (lambda (raw)
      (let* ((s (trim-ws raw))
             (u (string-upcase s)))
        (cond
         ((string-prefix? "* " s)
          (flush!)
          (set! in-entry? #t))
         ((and in-entry? (equal? u ":PROPERTIES:"))
          (set! in-props? #t))
         ((and in-props? (equal? u ":END:"))
          (set! in-props? #f))
         ((and in-props? (>= (string-length s) 3) (char=? (string-ref s 0) #\:))
          (let ((n (string-length s)))
            (let loop ((i 1))
              (when (< i n)
                (if (char=? (string-ref s i) #\:)
                  (let ((k (string-upcase (substring s 1 i)))
                        (v (trim-ws (substring s (+ i 1) n))))
                    (set! cur-props (cons (cons k v) cur-props)))
                  (loop (+ i 1))))))))))
    (string-split org-text #\newline))
  (flush!)
  (reverse rows))

(def (prop row key)
  (let ((hit (assoc key row)))
    (if hit (cdr hit) "")))

(def (lean-module->rel-path lean-mod)
  (string-append "packages/lean-models/"
                 (string-join (string-split lean-mod #\.) "/")
                 ".lean"))

(def (quint-import->rel-path qimp)
  (string-append "packages/quint-models/"
                 (substring qimp 13 (string-length qimp))
                 ".qnt"))

(def verification-flow-formal-catalog-org-bijection-test
  (test-suite "DE Formal Library Catalog <-> engineering-library.org PR07 Bijection & Dynamic DAG Closure"

    (yuanxu-test-case "100% of engineering-library.org modules resolve 1:1 in DeFormalLibraryCatalog, DeCanonicalAspLenses & on disk"
      ;; VerificationFlow scope contract stays valid
      (check (object? (validate vf-scope-contract vf-exports)) => #t)
      (check (>= (length formal-library-catalog) 57) => #t)

      (def rows (read-org-catalog-rows (read-file-string org-catalog-path)))
      (check (>= (length rows) 30) => #t)

      ;; Every :DE_MODULE:, :QUINT_MODEL_ID:, :QUINT_MODULE:, :QUINT_IMPORT_PATH:, :LEAN_MODULE:, and :ASP_LENSES:
      ;; in catalog/engineering-library.org binds 1:1 to Scheme SSOT & real files on disk.
      (for-each
        (lambda (row)
          (def de-mod (prop row "DE_MODULE"))
          (def qid (prop row "QUINT_MODEL_ID"))
          (def qmod (prop row "QUINT_MODULE"))
          (def qimp (prop row "QUINT_IMPORT_PATH"))
          (def lmod (prop row "LEAN_MODULE"))
          (def lenses (split-csv (prop row "ASP_LENSES")))

          ;; 1. Lookup by :QUINT_MODEL_ID: resolves with exact Quint module & import path parity
          (def by-qid (lookup-formal-library qid))
          (check (object? by-qid) => #t)
          (check-equal? (.get by-qid quint-module) qmod)
          (check-equal? (.get by-qid quint-import-path) qimp)

          ;; 2. Lookup by :DE_MODULE: resolves to the exact same formal library entry!
          (def by-mod (lookup-formal-library de-mod))
          (check (object? by-mod) => #t)
          (check-equal? (.get by-mod model-id) qid)

          ;; 3. project-formal-library includes this entry when driven directly by :DE_MODULE:
          (def projected (project-formal-library (list de-mod)))
          (check-equal? (and (ormap (lambda (e) (equal? (.get e model-id) qid)) projected) #t) #t)

          ;; 4. All declared ASP lenses are registered in DE's canonical Marlin ASP lens SSOT
          (check (pair? lenses) => #t)
          (for-each
            (lambda (lens)
              (check-equal? (and (member lens canonical-asp-lenses) #t) #t))
            lenses)

          ;; 5. Declared Quint and Lean 4 artifacts exist on disk (PR04 relative resolution)
          (check-equal? (string-prefix? "./de-library/" qimp) #t)
          (check-equal? (file-exists? (path-expand (quint-import->rel-path qimp) repo-root)) #t)
          (check-equal? (file-exists? (path-expand (lean-module->rel-path lmod) repo-root)) #t))
        rows))

    (yuanxu-test-case "Dynamic Verification DAG admits newly bound .org models across storage, concurrency, parallel & consensus"
      (def dag
        `((subject . "marlin-aitia-org-catalog-closure")
          (deModules . ("storage-wal-crash-recovery"
                        "concurrency-singleflight-cancellation"
                        "consensus-raft-and-quorum-safety"
                        "parallel-epoch-and-hazard-reclamation"
                        "c-memory-lifecycle"))
          (factors . ("ai-executes-tools"))
          (aiControls . ("tool-confinement"))
          (nodes . (((step . "quint-wal")
                     (obligation . "ob-wal-replay")
                     (method . "de-quint")
                     (claimKind . "bounded-interleaving")
                     (deLibraryRef . "engineering.storage.wal-crash-recovery")
                     (countermodels . ("torn-tail-replay-divergence")))
                    ((step . "quint-singleflight")
                     (obligation . "ob-singleflight-cancel")
                     (method . "de-quint")
                     (claimKind . "bounded-interleaving")
                     (deLibraryRef . "engineering.concurrency.singleflight-cancellation-safety")
                     (countermodels . ("shared-leader-premature-cancel")))
                    ((step . "quint-raft")
                     (obligation . "ob-raft-quorum")
                     (method . "de-quint")
                     (claimKind . "bounded-interleaving")
                     (deLibraryRef . "engineering.consensus.raft-leader-commitment")
                     (countermodels . ("split-brain-stale-leader")))
                    ((step . "quint-epoch")
                     (obligation . "ob-epoch-uaf")
                     (method . "de-quint")
                     (claimKind . "bounded-interleaving")
                     (deLibraryRef . "engineering.parallel.epoch-reclamation")
                     (countermodels . ("premature-epoch-reclaim-uaf")))
                    ((step . "quint-c-mem")
                     (obligation . "ob-c-drain")
                     (method . "de-quint")
                     (claimKind . "bounded-interleaving")
                     (deLibraryRef . "c-memory-lifecycle")
                     (countermodels . ("active-handle-freed-before-quiescence")))))))
      (def res (evaluate-dynamic-dag dag))
      (check-equal? (.get res admitted?) #t)
      (check-equal? (.get res mr-admitted?) #t)
      (check-equal? (.get res ar-admitted?) #t)
      (check-equal? (.get res unresolved-library-refs) '())
      (check-equal? (.get res action-authorized?) #f)
      (def resolved-ids (map (lambda (e) (.get e model-id)) (.get res resolved-library-entries)))
      (for-each
        (lambda (expected-id)
          (check-equal? (and (member expected-id resolved-ids) #t) #t))
        '("engineering.storage.wal-crash-recovery"
          "engineering.concurrency.singleflight-cancellation-safety"
          "engineering.consensus.raft-leader-commitment"
          "engineering.parallel.epoch-reclamation"
          "engineering.concurrency.quiescence-resource-drain")))))
