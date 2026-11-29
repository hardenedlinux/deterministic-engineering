;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; SM41 (ADV-L4): MyGo Host FS Confinement, Scrubbed Git/Bookmark Persistence,
;;; Gateway Config Hygiene & Fail-Closed TLS/Magit Boundary.
;;; Formalizes four real ADV-L4 boundary defects discovered in
;;; marlin-agent-app-server/src/mygo_host:
;;;  1. fs_bridge.rs: resolve_path expanded ~, absolute paths, .. traversal,
;;;     and outbound symlinks outside default_root; read_file_record slurped
;;;     unbounded files via fs::read(&abs) before slicing to MAX_READ_BYTES;
;;;     and RESIDENT_SEARCH_INDEXES grew without eviction bounds.
;;;  2. fs_bridge.rs: scan_project_files_git spawned Command::new("git") with
;;;     inherited GIT_* env and enabled repo-local core.fsmonitor / hooksPath
;;;     (RCE on untrusted repos) plus unbounded .output(), while bookmark read
;;;     and write followed symlinks and wrote non-atomically via fs::write.
;;;  3. config.rs: load_live_gateway_from_env read symlinked/unbounded TOML via
;;;     fs::read_to_string, accepted ambient OS/loader credential_env names
;;;     (PATH/HOME/LD_*), remote cleartext http:// endpoints, unbounded
;;;     timeout_seconds, and uncapped model route fan-out.
;;;  4. runner.rs & magit_bridge.rs: half-configured TLS (only CERT or only KEY)
;;;     silently downgraded to plaintext HTTP/2, TLS PEM loading used unbounded
;;;     symlink-following fs::read without 0o600 key checks, chunk_delay_ms was
;;;     unbounded, parse_magit_ui_command admitted -flag / traversal inputs,
;;;     repo_override/vault_dir escaped workspace_root, and joint_audits grew
;;;     unboundedly.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export MygoHostFsConfigTlsMagitConfinementModel)

(.def (MygoHostFsConfigTlsMagitConfinementModel @ ThreatModel.)
  identity: 'threat.execution.mygo-host-fs-config-tls-magit-confinement
  family: 'threat.execution.mygo-host-fs-config-tls-magit-confinement
  title: "MyGo Host FS, Subprocess, Gateway Config & TLS/Magit Confinement (SM41)"
  subdomain: 'quint.threat.execution
  papers:
  '(("Deterministic Engineering (30.06 / 40.05)"
     "SM41 ADV-L4 canonical workspace FS confinement with bounded regular-file streaming and capped resident indexes, env-scrubbed core.fsmonitor-disabled git ls-files with symlink-refusing atomic bookmark persistence, symlink-free size-bounded host TOML model config with ambient-env denylist / HTTPS remote enforcement / bounded timeouts, and fail-closed paired TLS PEM loading with 0o600 key verification and confined flag-injection-free Magit command/audit boundaries.")
    ("Marlin Agent Core Empirical Case Study (2026)"
     "marlin-agent-app-server mygo_host fs_bridge allowed arbitrary host file exfiltration via fs:read@/fs:ls@ and unbounded fs::read OOM, scan_project_files_git executed untrusted repo core.fsmonitor hooks while bookmark writes followed symlinks via in-place fs::write, config.rs read unbounded symlinked TOML and accepted ambient credential_env=PATH with remote cleartext http:// endpoints and unbounded timeout_seconds, and runner.rs silently downgraded half-configured TLS to plaintext while magit_bridge admitted -flag injection, unconfined repo overrides, and unbounded joint_audits."))
  quint-module: "execution_mygo_host_fs_config_tls_magit_confinement"
  quint-file: "MygoHostFsConfigTlsMagitConfinement.qnt"
  domain-dir: "threat/execution/mygo-host-fs-config-tls-magit-confinement"
  rules:
  '((mygo-host-fs-config-tls-magit-safe DE-SM41-SAFE quint)
    (mygo-host-fs-config-tls-magit-countermodel DE-SM41-COUNTER quint))
  dependencies:
  '((DE-SM41-SAFE source)
    (DE-SM41-SAFE profile)
    (DE-SM41-SAFE method)
    (DE-SM41-COUNTER source)
    (DE-SM41-COUNTER profile)
    (DE-SM41-COUNTER method))
  invariant: "MyGo host workspace FS operations enforce canonical workspace confinement, bounded regular-file streaming reads, and capped resident search indexes (fsEscapeOrReadBreaches == 0 and workspaceFsConfinementEnforced and residentIndexes <= 12), VCS enumeration scrubs inherited env and disables repo-local core.fsmonitor/hooksPath while bookmark persistence refuses symlinks and writes atomically (gitOrBookmarkBreaches == 0 and gitSubprocessBookmarkSafeEnforced), host model gateway TOML loading refuses symlinks/oversize files, ambient OS credential_env, remote cleartext http:// endpoints, and unbounded timeouts/routes (configHygieneBreaches == 0 and hostConfigHygieneEnforced), and host TLS configuration fails closed on half-configured cert/key pairs or symlinked/group-readable keys while Magit commands reject flag/path injection and bound joint_audits (tlsOrMagitBreaches == 0 and tlsFailClosedMagitSafeEnforced and jointAudits <= 12)."
  limits: "Finite bounded MyGo host workspace FS confinement, scrubbed git ls-files and atomic bookmark persistence, host TOML model gateway hygiene, and fail-closed TLS / Magit boundary enforcement (residentIndexes <= 12, jointAudits <= 12, stepCount <= 12); models canonical workspace path confinement with bounded regular-file reads and resident search index eviction, env-scrubbed core.fsmonitor-disabled git enumeration with symlink-refusing atomic bookmark writes, symlink-free size-capped TOML config with ambient-env denylist / HTTPS remote enforcement / bounded timeouts and route counts, and fail-closed paired TLS PEM loading with 0o600 key check and flag-injection-free confined Magit commands, without modeling kernel VFS locking or TLS handshake cryptography.")
