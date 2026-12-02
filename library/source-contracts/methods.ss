;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure verification-plan declarations. Consumers own execution and evidence issuance.
(import
  :clan/poo/object
  (only-in :clan/poo/type validate)
  (only-in :clan/poo/mop/clos/generic-syntax .defgeneric .defmethod)
  "types.ss"
  "objects.ss"
  "config.ss")
(export contract-plan SourceContractsScopeExports)

(.defgeneric verification-steps (executor profile policy))
(.defgeneric instrumentation-steps (instrumentation profile))

(.defmethod (instrumentation-steps
              (instrumentation (prototype DirectContract.)) profile)
  (.o steps: '() solver-inputs: '(sources)))

;; Replacement inherits this method; its native prototype supplies the option.
(.defmethod (instrumentation-steps
              (instrumentation (prototype CheckedContract.)) profile)
  (.o
    steps:
    (list
      (.o tool: 'goto-cc
          arguments: (list "-D__CPROVER" "--function" (.get profile function)
                           "-o" 'raw-module 'sources)
          expected: 'zero
          artifacts: '(raw-module))
      (.o tool: 'goto-instrument
          arguments: (list "--dfcc" (.get profile function)
                           (.get instrumentation option) (.get profile enforce)
                           'raw-module 'checked-module)
          expected: 'zero
          artifacts: '(checked-module)))
    solver-inputs: '(checked-module)))

(.defmethod (verification-steps (executor (prototype CbmcExecutor.)) profile policy)
  (def preparation
    (instrumentation-steps (.get profile instrumentation) profile))
  (append
    (.get preparation steps)
    (list
      (.o tool: 'cbmc
          arguments:
          (append (.get preparation solver-inputs)
                  (.get profile language verifier-flags)
                  (list "--function" (.get profile function) "--json-ui")
                  (.get policy safety-flags))
          expected: 'solver
          artifacts: '()))))

(.defmethod (verification-steps (executor (prototype NativeExecutor.)) profile policy)
  (list
    (.o tool: (.get profile language compiler-key)
        arguments: (list (.get profile language native-standard)
                         "-Wall" "-Wextra" "-Werror" "-o" 'native-binary 'sources)
        expected: 'zero
        artifacts: '(native-binary))
    (.o tool: 'native-binary
        arguments: '()
        expected: 'zero
        artifacts: '())))

(def (safe-c-symbol-name? s) => :boolean
  (if (and (string? s)
           (> (string-length s) 0)
           (let ((c0 (string-ref s 0)))
             (or (char-alphabetic? c0) (char=? c0 #\_)))
           (andmap (lambda (c)
                     (or (char-alphabetic? c) (char-numeric? c)
                         (char=? c #\_) (char=? c #\:)))
                   (string->list s)))
      #t
      #f))

(def (safe-relative-source-path? p) => :boolean
  (if (and (string? p)
           (> (string-length p) 0)
           (not (char=? (string-ref p 0) #\-))
           (not (char=? (string-ref p 0) #\/))
           (not (char=? (string-ref p 0) #\\))
           (not (and (>= (string-length p) 2)
                     (char-alphabetic? (string-ref p 0))
                     (char=? (string-ref p 1) #\:)))
           (not (ormap (lambda (c) (or (char=? c #\\) (char=? c #\nul)))
                       (string->list p)))
           (let ((segs (string-split p #\/)))
             (and (pair? segs)
                  (andmap (lambda (seg)
                            (and (> (string-length seg) 0)
                                 (not (string=? seg "."))
                                 (not (string=? seg ".."))))
                          segs))))
      #t
      #f))

(def (contract-plan configuration executor profile)
  (def selected-config (validate SourceContractConfig configuration))
  (unless (.get selected-config enable)
    (error "source-contract capability is disabled; no plan issued"))
  (def selected-policy (.get selected-config settings))
  (def selected-profile (validate SourceContractProfile profile))
  (unless (and (eq? (.get selected-profile method) (.get executor method))
               (eq? (.get selected-profile executor identity) (.get executor identity)))
    (error "Profile and executor declare different methods"))
  (unless (eq? (.get selected-profile instrumentation requires-function?)
               (not (string=? (.get selected-profile enforce) "")))
    (error "Profile and instrumentation declare different function boundaries"))
  (unless (safe-c-symbol-name? (.get selected-profile function))
    (error "Profile function must be a safe C/C++ symbol name" (.get selected-profile function)))
  (when (not (string=? (.get selected-profile enforce) ""))
    (unless (safe-c-symbol-name? (.get selected-profile enforce))
      (error "Profile enforce target must be a safe C/C++ symbol name" (.get selected-profile enforce))))
  (unless (and (pair? (.get selected-profile units))
               (pair? (.get selected-profile inputs))
               (andmap safe-relative-source-path? (.get selected-profile units))
               (andmap safe-relative-source-path? (.get selected-profile inputs))
               (andmap (lambda (u) (and (member u (.get selected-profile inputs)) #t))
                       (.get selected-profile units)))
    (error "Profile units and inputs must be safe relative paths, non-empty, and closed"))
  (when (.get executor requires-properties?)
    (unless (pair? (.get selected-profile expected-properties))
      (error "Executor requires non-empty expected-properties")))
  (.o
    kind: 'verification-plan
    obligation: (.get selected-profile obligation)
    method: (.get selected-profile method)
    timeout: (.get selected-policy timeout)
    steps: (verification-steps executor selected-profile selected-policy)
    external-tools:
    (foldr
      (lambda (tool names)
        (if (or (eq? tool 'native-binary) (memq tool names))
            names
            (cons tool names)))
      '()
      (map (lambda (step) (.get step tool)) steps))
    expected-properties: (.get selected-profile expected-properties)
    boundary: "A plan declares checks; it neither executes tools nor issues evidence or authority."))

(def SourceContractsScopeExports
  (.o (:: scope)
    config: Config
    config-type: SourceContractConfig
    configure: (lambda (overrides) (resolve-config (.get scope config) overrides))
    strategies:
    (.o cbmc: CbmcExecutor.
        native: NativeExecutor.
        c11: C11Language.
        cpp11: Cpp11Language.
        direct: DirectContract.
        enforce: CheckedContract.
        replace: ReplacedContract.)
    scenario: SourceContractScenario.
    plan: (lambda (executor profile) (contract-plan (.get scope config) executor profile))
    contracts:
    (.o scope: SourceContractScopeType
        scenario: SourceContractScenario
        profile: SourceContractProfile
        tools: SourceContractTools
        plan: SourceContractPlan)))
