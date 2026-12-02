;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Fun-Flow Execution Control Plane — Zero-Hardcoding Multi-Language Unit Discovery.
(import
  :std/encoding/json
  :std/list/list
  (only-in :clan/poo/object .o .get)
  "utils.ss")
(export
  make-unit
  parse-init-mounts
  derive-mount-domain
  discover-yuanxu-units
  discover-polyglot-units
  discover-lean-units
  discover-package-units
  discover-all-units)

(def (make-unit id kind mount module domain tags inputs conflict-key timeout-sec script)
  (.o bind-these: #f
      id: id
      kind: kind
      mount: mount
      module: module
      domain: domain
      tags: (dedup-sorted-strings tags)
      inputs: inputs
      conflict-key: conflict-key
      timeout-sec: timeout-sec
      script: script))

(def (parse-init-mounts repo-root)
  (def init-path (path-expand "init.ss" repo-root))
  (def forms (if (regular-file? init-path) (read-all-sexprs init-path) '()))
  (def yuanxu-form (find (lambda (f) (and (pair? f) (eq? (car f) 'yuanxu!))) forms))
  (if (not yuanxu-form)
    '()
    (let loop ((rest (cdr yuanxu-form)) (acc '()))
      (cond
       ((null? rest) (reverse acc))
       ((eq? (car rest) ':load-modules)
        (let ((target (and (pair? (cdr rest)) (cadr rest))))
          (let scan ((cur (if (pair? (cdr rest)) (cddr rest) '()))
                     (mount #f)
                     (test-dir "./t")
                     (profiles '()))
            (cond
             ((or (null? cur) (eq? (car cur) ':load-modules))
              (loop cur
                    (if (and (string? target) mount)
                      (cons (.o bind-these: #f
                                rel-dir: (strip-dot-slash target)
                                mount: mount
                                test-dir: (strip-dot-slash test-dir)
                                profiles: profiles)
                            acc)
                      acc)))
             ((and (keyword? (car cur)) (equal? (keyword->string (car cur)) "mount") (pair? (cdr cur)))
              (scan (cddr cur) (sym-or-str->string (cadr cur)) test-dir profiles))
             ((and (eq? (car cur) ':test-dir) (pair? (cdr cur)) (string? (cadr cur)))
              (scan (cddr cur) mount (cadr cur) profiles))
             ((and (eq? (car cur) ':profiles) (pair? (cdr cur)) (list? (cadr cur)))
              (scan (cddr cur) mount test-dir (extract-quoted-symbol-list (cadr cur))))
             (else
              (scan (cdr cur) mount test-dir profiles))))))
       (else (loop (cdr rest) acc))))))

(def (derive-mount-domain mount tags)
  (def parts (string-split mount #\.))
  (cond
   ((>= (length parts) 3) (string-downcase-ascii (car (reverse parts))))
   ((or (member "defense" tags) (member "de.layer.defense" tags)) "defense")
   ((or (member "funflow" tags) (member "verification" tags)) "multi-method")
   (else (string-downcase-ascii mount))))

(def (discover-yuanxu-units repo-root)
  (def mounts (parse-init-mounts repo-root))
  (def lib-graph (build-library-dep-graph repo-root))
  (def acc '())
  (for-each
    (lambda (m)
      (def rel-dir (.get m rel-dir))
      (def mount (.get m mount))
      (def test-dir (.get m test-dir))
      (def profiles (.get m profiles))
      (def root-dir (path-expand rel-dir repo-root))
      (for-each
        (lambda (mod)
          (def mod-dir (path-join root-dir mod))
          (def iface-path (path-join mod-dir "interface.ss"))
          (when (and (dir-exists? mod-dir) (regular-file? iface-path))
            (let-values (((ident iface-tags) (extract-interface-meta iface-path)))
              (def mod-id (or ident mod))
              (def domain (derive-mount-domain mount iface-tags))
              (def owned-test-dir
                (path-expand (path-join test-dir (path-join "yanxu" (path-join mount mod)))
                             repo-root))
              (def test-files (find-files owned-test-dir (lambda (_ n) (string-suffix? "-test.ss" n))))
              (def dep-dirs
                (if (equal? mount "Library")
                  (map (lambda (d) (path-join "library" d)) (transitive-library-deps lib-graph mod))
                  (list (path-join rel-dir mod))))
              (for-each
                (lambda (tf)
                  (def rel-tf (rel-path repo-root tf))
                  (def stem (path-stem tf ".ss"))
                  (def env-tags (detect-mandatory-env-tags tf))
                  (def extra-defense
                    (if (or (member "de.layer.defense" iface-tags)
                            (member "quint.engineering.defense" iface-tags))
                      '("defense")
                      '()))
                  (def tags
                    (append iface-tags profiles env-tags extra-defense
                            (list "scheme" "lang:scheme"
                                  (string-append "mount:" mount)
                                  (string-append "module:" mod-id)
                                  (string-append "domain:" domain)
                                  domain
                                  (string-append "scheme:" domain))))
                  (def timeout-sec
                    (if (or (member "funflow" iface-tags) (string-contains stem "fleet")) 600 120))
                  (def inputs (collect-input-files repo-root (cons "init.ss" (cons rel-tf dep-dirs))))
                  (def script
                    (string-append "t/harness/run-gxtest.sh file "
                                   (shell-quote rel-tf) " '.*' "
                                   (number->string timeout-sec) "s"))
                  (set! acc
                    (cons (make-unit (string-append "scheme:" mount "/" mod "/" stem)
                                     'scheme mount mod-id domain tags inputs #f timeout-sec script)
                          acc)))
                test-files))))
        (list-dir-sorted root-dir)))
    mounts)

  (def int-root (path-expand "t/integration" repo-root))
  (for-each
    (lambda (group)
      (def group-dir (path-join int-root group))
      (when (dir-exists? group-dir)
        (for-each
          (lambda (tf)
            (def rel-tf (rel-path repo-root tf))
            (def stem (path-stem tf ".ss"))
            (def env-tags (detect-mandatory-env-tags tf))
            (def tags
              (append env-tags
                      (list "scheme" "lang:scheme" "integration"
                            (string-append "integration." group)
                            "mount:Integration"
                            (string-append "module:" group)
                            (string-append "domain:" group)
                            group)))
            (def inputs (collect-input-files repo-root (list "init.ss" rel-tf)))
            (def script
              (string-append "t/harness/run-gxtest.sh file " (shell-quote rel-tf) " '.*' 180s"))
            (set! acc
              (cons (make-unit (string-append "scheme:Integration/" group "/" stem)
                               'scheme "Integration" group group tags inputs #f 180 script)
                    acc)))
          (find-files group-dir (lambda (_ n) (string-suffix? "-test.ss" n))))))
    (list-dir-sorted int-root))
  (reverse acc))

(def (discover-polyglot-units repo-root)
  (def lang-root (path-expand "languages-engineering" repo-root))
  (def acc '())
  (for-each
    (lambda (lang)
      (def lang-dir (path-join lang-root lang))
      (when (dir-exists? lang-dir)
        (for-each
          (lambda (domain)
            (def domain-dir (path-join lang-dir domain))
            (when (dir-exists? domain-dir)
              (cond
               ((equal? lang "ts")
                (let* ((sub-dirs (filter dir-exists?
                                         (map (lambda (e) (path-join domain-dir e))
                                              (list-dir-sorted domain-dir))))
                       (candidates (if (pair? sub-dirs) sub-dirs (list domain-dir))))
                  (for-each
                    (lambda (sdir)
                      (def tests (find-files sdir (lambda (_ n) (string-suffix? ".test.ts" n))))
                      (when (pair? tests)
                        (let* ((mod (if (equal? sdir domain-dir) domain (path-basename sdir)))
                               (rel-dir (rel-path repo-root sdir))
                               (script
                                (string-append "export PATH=\"$HOME/.bun/bin:$PATH\"\nbun test " (shell-quote rel-dir))))
                          (set! acc
                            (cons (make-unit (string-append "ts:" domain "/" mod)
                                             'ts "Languages" mod domain
                                             (list "ts" "lang:ts" domain (string-append "domain:" domain)
                                                   (string-append "ts:" domain) "mount:Languages"
                                                   (string-append "module:" mod))
                                             (collect-input-files repo-root (list rel-dir))
                                             #f 600 script)
                                  acc)))))
                    candidates)))

               ((equal? lang "c")
                (for-each
                  (lambda (entry)
                    (def sdir (path-join domain-dir entry))
                    (when (dir-exists? sdir)
                      (let* ((c-files
                              (map (lambda (f) (path-join sdir f))
                                   (filter (lambda (f) (string-suffix? ".c" f)) (list-dir-sorted sdir))))
                             (driver (find (lambda (f)
                                             (let ((b (path-basename f)))
                                               (or (equal? b "contrast_test.c") (equal? b "native-test.c"))))
                                           c-files))
                             (proof (find (lambda (f) (equal? (path-basename f) "proof.c")) c-files))
                             (rel-dir (rel-path repo-root sdir))
                             (inputs (collect-input-files repo-root (list rel-dir))))
                        (when driver
                          (let* ((srcs (filter (lambda (f) (not (equal? (path-basename f) "proof.c"))) c-files))
                                 (bin (path-expand (string-append ".data/test-runs/funflow-exec/c_" domain "_" entry) repo-root))
                                 (script
                                  (string-append
                                    "mkdir -p " (shell-quote (path-directory bin)) "\n"
                                    "CC=\"$(command -v clang || command -v cc || command -v gcc)\"\n"
                                    "\"$CC\" -Wall -Wextra -Werror "
                                    (str-join (map shell-quote srcs) " ")
                                    " -o " (shell-quote bin) " && " (shell-quote bin))))
                            (set! acc
                              (cons (make-unit (string-append "c:" domain "/" entry)
                                               'c "Languages" entry domain
                                               (list "c" "lang:c" domain (string-append "domain:" domain)
                                                     (string-append "c:" domain) "mount:Languages"
                                                     (string-append "module:" entry))
                                               inputs #f 120 script)
                                    acc))))
                        (when proof
                          (let* ((impls (filter (lambda (f)
                                                  (let ((b (path-basename f)))
                                                    (and (not (equal? b "proof.c"))
                                                         (not (string-prefix? "bad_" b))
                                                         (not (string-suffix? "_test.c" b))
                                                         (not (equal? b "native-test.c")))))
                                                c-files))
                                 (script
                                  (string-append
                                    "export PATH=\"/opt/homebrew/bin:/usr/local/bin:$PATH\"\n"
                                    "cbmc " (str-join (map shell-quote (append impls (list proof))) " ")
                                    " --bounds-check --pointer-check --unsigned-overflow-check")))
                            (set! acc
                              (cons (make-unit (string-append "cbmc:" domain "/" entry)
                                               'cbmc "Languages" entry domain
                                               (list "cbmc" "lang:cbmc" domain (string-append "domain:" domain)
                                                     (string-append "cbmc:" domain) "mount:Languages"
                                                     (string-append "module:" entry))
                                               inputs #f 240 script)
                                    acc)))))))
                  (list-dir-sorted domain-dir)))

               ((equal? lang "cpp")
                (for-each
                  (lambda (entry)
                    (def sdir (path-join domain-dir entry))
                    (when (dir-exists? sdir)
                      (let ((driver
                             (or (let ((p (path-join sdir "contrast_test.cpp"))) (and (regular-file? p) p))
                                 (let ((p (path-join sdir "native-test.cpp"))) (and (regular-file? p) p)))))
                        (when driver
                          (let* ((rel-dir (rel-path repo-root sdir))
                                 (bin (path-expand (string-append ".data/test-runs/funflow-exec/cpp_" domain "_" entry) repo-root))
                                 (script
                                  (string-append
                                    "mkdir -p " (shell-quote (path-directory bin)) "\n"
                                    "CXX=\"$(command -v clang++ || command -v c++ || command -v g++)\"\n"
                                    "\"$CXX\" -std=c++20 -Wall -Wextra -Werror "
                                    (shell-quote driver) " -o " (shell-quote bin) " && " (shell-quote bin))))
                            (set! acc
                              (cons (make-unit (string-append "cpp:" domain "/" entry)
                                               'cpp "Languages" entry domain
                                               (list "cpp" "lang:cpp" domain (string-append "domain:" domain)
                                                     (string-append "cpp:" domain) "mount:Languages"
                                                     (string-append "module:" entry))
                                               (collect-input-files repo-root (list rel-dir))
                                               #f 120 script)
                                    acc)))))))
                  (list-dir-sorted domain-dir)))

               ((equal? lang "rust")
                (let* ((cargo-files (find-files domain-dir (lambda (_ n) (equal? n "Cargo.toml"))))
                       (crate-dirs (dedup-sorted-strings (map (lambda (f) (strip-trailing-slash (path-normalize (path-directory f)))) cargo-files)))
                       (standalone-files
                        (find-files domain-dir
                          (lambda (full n)
                            (and (equal? n "contrast.rs")
                                 (not (ormap (lambda (cd) (string-prefix? (string-append cd "/") full)) crate-dirs)))))))
                  (for-each
                    (lambda (cdir)
                      (def rel-dir (strip-trailing-slash (rel-path repo-root cdir)))
                      (def rel-sub (strip-trailing-slash (rel-path domain-dir cdir)))
                      (def mod (path-basename cdir))
                      (def script
                        (string-append
                          "export PATH=\"$HOME/.cargo/bin:$PATH\"\n"
                          "CARGO_BIN=\"${RESOURCE_CARGO:-$(\"$HOME/.cargo/bin/rustup\" which cargo 2>/dev/null || command -v cargo)}\"\n"
                          "export PATH=\"$(dirname \"$CARGO_BIN\"):$HOME/.cargo/bin:$PATH\"\n"
                          "cd " (shell-quote cdir) "\n"
                          "\"$CARGO_BIN\" clippy --all-targets -- -D warnings\n"
                          "\"$CARGO_BIN\" test --lib -- --nocapture\n"
                          "if [[ -d tests ]]; then for tf in tests/*.rs; do [[ -f \"$tf\" ]] || continue; stem=\"$(basename \"$tf\" .rs)\"; \"$CARGO_BIN\" test --test \"$stem\" -- --nocapture --test-threads=1; done; fi\n"))
                      (set! acc
                        (cons (make-unit (string-append "rust:" domain "/" rel-sub)
                                         'rust "Languages" mod domain
                                         (list "rust" "lang:rust" domain (string-append "domain:" domain)
                                               (string-append "rust:" domain) "mount:Languages"
                                               (string-append "module:" mod))
                                         (collect-input-files repo-root (list rel-dir))
                                         rel-dir 300 script)
                              acc)))
                    crate-dirs)
                  (for-each
                    (lambda (sfile)
                      (def sdir (strip-trailing-slash (path-normalize (path-directory sfile))))
                      (def rel-dir (strip-trailing-slash (rel-path repo-root sdir)))
                      (def rel-sub (strip-trailing-slash (rel-path domain-dir sdir)))
                      (def mod (path-basename sdir))
                      (def bin (path-expand (string-append ".data/test-runs/funflow-exec/rust_" domain "_" mod) repo-root))
                      (def script
                        (string-append
                          "mkdir -p " (shell-quote (path-directory bin)) "\n"
                          "RUSTC_BIN=\"${RESOURCE_RUSTC:-$(\"$HOME/.cargo/bin/rustup\" which rustc 2>/dev/null || command -v rustc)}\"\n"
                          "\"$RUSTC_BIN\" --test " (shell-quote sfile) " -o " (shell-quote bin) " && " (shell-quote bin)))
                      (set! acc
                        (cons (make-unit (string-append "rust:" domain "/" rel-sub)
                                         'rust "Languages" mod domain
                                         (list "rust" "lang:rust" domain (string-append "domain:" domain)
                                               (string-append "rust:" domain) "mount:Languages"
                                               (string-append "module:" mod))
                                         (collect-input-files repo-root (list rel-dir))
                                         #f 180 script)
                              acc)))
                    standalone-files)))

               ((equal? lang "go")
                (for-each
                  (lambda (mf)
                    (def mdir (strip-trailing-slash (path-normalize (path-directory mf))))
                    (def rel-dir (strip-trailing-slash (rel-path repo-root mdir)))
                    (def norm-domain (strip-trailing-slash (path-normalize domain-dir)))
                    (def rel-sub (if (equal? mdir norm-domain) "" (strip-trailing-slash (rel-path norm-domain mdir))))
                    (def id-suffix (if (> (string-length rel-sub) 0) (string-append domain "/" rel-sub) domain))
                    (def mod (if (> (string-length rel-sub) 0) (path-basename mdir) domain))
                    (def inner (string-append "cd " (shell-quote mdir) " && go vet ./... && go test -race -v ./..."))
                    (def script
                      (string-append
                        "if command -v go >/dev/null 2>&1; then " inner
                        "; elif command -v devenv >/dev/null 2>&1; then devenv shell -- bash -euo pipefail -c " (shell-quote inner)
                        "; elif [[ -x \"$HOME/.nix-profile/bin/devenv\" ]]; then \"$HOME/.nix-profile/bin/devenv\" shell -- bash -euo pipefail -c " (shell-quote inner)
                        "; elif command -v nix-shell >/dev/null 2>&1; then nix-shell -p go --run " (shell-quote inner)
                        "; else echo 'go/devenv/nix-shell not found' >&2; exit 1; fi"))
                    (set! acc
                      (cons (make-unit (string-append "go:" id-suffix)
                                       'go "Languages" mod domain
                                       (list "go" "lang:go" domain (string-append "domain:" domain)
                                             (string-append "go:" domain) "mount:Languages"
                                             (string-append "module:" mod))
                                       (collect-input-files repo-root (list rel-dir))
                                       rel-dir 240 script)
                            acc)))
                  (find-files domain-dir (lambda (_ n) (equal? n "go.mod"))))))))
          (list-dir-sorted lang-dir))))
    (list-dir-sorted lang-root))
  (reverse acc))

(def (discover-lean-units repo-root)
  (def lean-root (path-expand "packages/lean-models" repo-root))
  (def src-root (path-join lean-root "DeterministicEngineering"))
  (map
    (lambda (full)
      (def rel-from-lean (rel-path lean-root full))
      (def no-ext (substring rel-from-lean 0 (- (string-length rel-from-lean) 5)))
      (def mod-name (str-join (string-split no-ext #\/) "."))
      (def parts (map string-downcase-ascii (cdr (string-split mod-name #\.))))
      (def prefix-tags
        (let loop ((i 1) (res '()))
          (if (> i (length parts))
            res
            (loop (+ i 1)
                  (cons (string-append "lean." (str-join (list-take parts i) ".")) res)))))
      (def rel-file (rel-path repo-root full))
      (def script
        (string-append
          "export PATH=\"$HOME/.elan/bin:$HOME/.bun/bin:$PATH\"\n"
          "bun t/harness/verify-framework.ts run --lang=lean --module=" (shell-quote mod-name)))
      (make-unit (string-append "lean:" mod-name)
                 'lean "Lean" mod-name "lean"
                 (append (list "lean" "lang:lean" "mount:Lean" "domain:lean" (string-append "module:" mod-name))
                         prefix-tags)
                 (collect-input-files repo-root
                   (list rel-file
                         "packages/lean-models/lakefile.toml"
                         "packages/lean-models/lakefile.lean"
                         "packages/lean-models/lean-toolchain"))
                 "packages/lean-models" 600 script))
    (find-files src-root (lambda (_ n) (string-suffix? ".lean" n)))))

(def (discover-package-units repo-root)
  (def root-pkg-path (path-expand "package.json" repo-root))
  (def acc '())
  (when (regular-file? root-pkg-path)
    (let* ((root-pkg (call-with-input-file root-pkg-path (cut read-json <> object-as-hash: #t)))
           (root-scripts (or (and (hash-table? root-pkg) (hash-get root-pkg "scripts")) (make-hash-table)))
           (pkgs-dir (path-expand "packages" repo-root)))
      (for-each
        (lambda (pkg-name)
          (def pkg-dir (path-join pkgs-dir pkg-name))
          (def pkg-json-path (path-join pkg-dir "package.json"))
          (when (regular-file? pkg-json-path)
            (let* ((pj (call-with-input-file pkg-json-path (cut read-json <> object-as-hash: #t)))
                   (scripts (and (hash-table? pj) (hash-get pj "scripts")))
                   (keywords (and (hash-table? pj) (hash-get pj "keywords")))
                   (defense? (and (list? keywords) (member "defense" keywords) #t)))
              (when (hash-table? scripts)
                (let* ((quint? (string-prefix? "quint" pkg-name))
                       (domain (if quint? "quint" pkg-name))
                       (kind (if quint? 'quint 'pkg))
                       (kind-str (symbol->string kind))
                       (rel-pkg (rel-path repo-root pkg-dir))
                       (inputs (collect-input-files repo-root (list rel-pkg "package.json"))))
                  (for-each
                    (lambda (sname)
                      (def step-alias
                        (cond
                         ((equal? sname "test:export") "export")
                         ((equal? sname "test:examples") "examples-test")
                         (else sname)))
                      (def extra-tags
                        (if (and defense? (equal? sname "test"))
                          '("defense" "domain:defense")
                          '()))
                      (def script
                        (string-append "export PATH=\"$HOME/.bun/bin:$PATH\"\nbun run --cwd "
                                       (shell-quote rel-pkg) " " (shell-quote sname)))
                      (set! acc
                        (cons (make-unit (string-append kind-str ":" domain "/" sname)
                                         kind "Packages" pkg-name domain
                                         (append
                                           (list kind-str (string-append "lang:" kind-str)
                                                 domain (string-append "domain:" domain)
                                                 (string-append kind-str ":" domain)
                                                 "mount:Packages" (string-append "module:" pkg-name)
                                                 (string-append "step:" sname) (string-append "step:" step-alias)
                                                 sname step-alias)
                                           extra-tags)
                                         inputs rel-pkg (if defense? 600 300) script)
                              acc)))
                    (sort-strings (hash-keys scripts))))))))
        (list-dir-sorted pkgs-dir))

      (for-each
        (lambda (sname)
          (cond
           ((string-prefix? "example:" sname)
            (let* ((owner "render")
                   (rel-owner (string-append "packages/" owner))
                   (script (string-append "export PATH=\"$HOME/.bun/bin:$PATH\"\nbun run " (shell-quote sname))))
              (set! acc
                (cons (make-unit (string-append "pkg:" owner "/" sname)
                                 'pkg "Packages" owner owner
                                 (list "pkg" "lang:pkg" owner (string-append "domain:" owner)
                                       (string-append "pkg:" owner) "mount:Packages"
                                       (string-append "module:" owner)
                                       "step:examples" "examples"
                                       (string-append "step:" sname) sname)
                                 (collect-input-files repo-root (list rel-owner "package.json"))
                                 rel-owner 180 script)
                      acc))))
           ((or (string-prefix? "fleet:" sname) (string-prefix? "mbt:" sname))
            (let* ((parts (string-split sname #\:))
                   (verb (car parts))
                   (target (cadr parts))
                   (kind (if (equal? target "quint") 'quint 'pkg))
                   (kind-str (symbol->string kind))
                   (script (string-append "export PATH=\"$HOME/.bun/bin:$PATH\"\nbun run " (shell-quote sname))))
              (set! acc
                (cons (make-unit (string-append kind-str ":" target "/" verb)
                                 kind "Packages" sname target
                                 (list kind-str (string-append "lang:" kind-str)
                                       target (string-append "domain:" target)
                                       (string-append kind-str ":" target)
                                       "mount:Packages" (string-append "step:" verb) verb sname)
                                 (collect-input-files repo-root
                                   '("packages/quint-models" "packages/quint-modules-resolver" "package.json"))
                                 (string-append "root:" target) 600 script)
                      acc))))))
        (sort-strings (hash-keys root-scripts)))))
  (reverse acc))

(def (discover-all-units repo-root)
  (append (discover-yuanxu-units repo-root)
          (discover-polyglot-units repo-root)
          (discover-lean-units repo-root)
          (discover-package-units repo-root)))
