;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; SM42 (ADV-L4): Scheme Bridge Workspace Read/Write-Back Confinement,
;;; Bounded SwrCache/Actor Mailbox, Trusted Scheme Boot & Bounded AOT Runner.
;;; Formalizes four real ADV-L4 boundary defects discovered across
;;; marlin-agent-app-server and marlin-gerbil-scheme:
;;;  1. bridge_framework.rs: UnifiedSchemeBridge::expand_workspace_path expanded
;;;     ~/ and arbitrary absolute/.. paths outside workspace_root, resolve_file_payload
;;;     and execute_command read outside/symlinked/unbounded files via fs::read,
;;;     and collect_workspace_org_bundle followed symlinked dirs and .org files.
;;;  2. bridge_framework.rs: write_workspace_file_atomic called fs::create_dir_all
;;;     BEFORE checking starts_with(&ws_canon) (creating escaped dirs outside root),
;;;     staged to shared PID-only tmp via symlink-following non-fsynced fs::write
;;;     (SM21), and SwrCache grew without entry cap or panic-safe in_flight drop.
;;;  3. scheme_bridge_actor.rs & bin/marlin_app_server.rs: SchemeBridgeActor used
;;;     an unbounded mpsc::channel() without payload/control bounds, while
;;;     marlin-app-server::resolve_scheme_dir loaded untrusted workspace/CWD
;;;     ./scheme/gerbil.pkg ahead of binary-owned gerbil_package_root() (RCE).
;;;  4. aot_runtime/linked/run.rs: run_aot_command ran Command::new().output()
;;;     without Stdio::null(), output byte limits, or timeout, while
;;;     object_file_symbol_names read symlinked/unbounded files via fs::read.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export SchemeBridgeWritebackActorAotConfinementModel)

(.def (SchemeBridgeWritebackActorAotConfinementModel @ ThreatModel.)
  identity: 'threat.execution.scheme-bridge-writeback-actor-aot-confinement
  family: 'threat.execution.scheme-bridge-writeback-actor-aot-confinement
  title: "Scheme Bridge Write-Back, Bounded Actor/Boot & AOT Runner Confinement (SM42)"
  subdomain: 'quint.threat.execution
  papers:
  '(("Deterministic Engineering (30.06 / 40.05)"
     "SM42 ADV-L4 canonical workspace-confined non-symlink Scheme bridge reads and org bundling, pre-mkdir confined create_new(true)+fsync atomic write-back with bounded panic-safe SwrCache eviction, bounded sync_channel SchemeBridgeActor backpressure with binary-owned trusted non-symlink Scheme bootstrap precedence, and bounded-pipe timeout-guarded AOT compiler subprocesses with non-symlink object symbol auditing.")
    ("Marlin Agent Core Empirical Case Study (2026)"
     "marlin-agent-app-server UnifiedSchemeBridge exfiltrated outside/symlinked files via resolve_file_payload, execute_command, and collect_workspace_org_bundle, created escaped directories outside workspace_root prior to starts_with checks and overwrote symlinked targets via shared-tmp fs::write while SwrCache grew unboundedly; marlin-gerbil-scheme SchemeBridgeActor queued requests on unbounded mpsc::channel(), marlin-app-server prioritized untrusted workspace/CWD ./scheme/gerbil.pkg over binary-owned gerbil_package_root(), and aot_runtime/linked/run.rs ran unbounded command.output() and symlink-following fs::read on objects."))
  quint-module: "execution_scheme_bridge_writeback_actor_aot_confinement"
  quint-file: "SchemeBridgeWritebackActorAotConfinement.qnt"
  domain-dir: "threat/execution/scheme-bridge-writeback-actor-aot-confinement"
  rules:
  '((scheme-bridge-writeback-actor-aot-safe DE-SM42-SAFE quint)
    (scheme-bridge-writeback-actor-aot-countermodel DE-SM42-COUNTER quint))
  dependencies:
  '((DE-SM42-SAFE source)
    (DE-SM42-SAFE profile)
    (DE-SM42-SAFE method)
    (DE-SM42-COUNTER source)
    (DE-SM42-COUNTER profile)
    (DE-SM42-COUNTER method))
  invariant: "UnifiedSchemeBridge confines all reads, command payloads, and org workspace bundles strictly inside canonical workspace_root refusing symlinks and oversize files (schemeReadBundleBreaches == 0 and schemeReadBundleConfined), atomic write-back validates confinement before any directory creation and persists via non-symlink create_new(true)+sync_all+rename while SwrCache bounds entry count and releases in_flight via RAII (writebackOrSwrBreaches == 0 and atomicWritebackAndSwrBounded and swrCacheEntries <= 12), SchemeBridgeActor enforces bounded sync_channel backpressure with payload bounds while marlin-app-server prioritizes non-symlink binary-owned gerbil_package_root over untrusted workspace/CWD scheme directories (actorOrBootHijackBreaches == 0 and actorQueueAndTrustedBootEnforced and pendingActorReqs <= 12), and AOT link-unit commands enforce Stdio::null(), bounded concurrent stdout/stderr capture, timeout termination, and non-symlink bounded object reads (aotSubprocessOrSymlinkBreaches == 0 and aotSubprocessAndObjectSafeEnforced)."
  limits: "Finite bounded UnifiedSchemeBridge workspace read/bundle confinement, pre-mkdir atomic write-back and SwrCache eviction bounding, bounded SchemeBridgeActor sync_channel mailbox with trusted binary-first non-symlink Scheme bootstrap, and bounded AOT compiler subprocess capture with non-symlink object symbol auditing (swrCacheEntries <= 12, pendingActorReqs <= 12, stepCount <= 12); models workspace confinement, atomic create_new+fsync staging, bounded mailbox backpressure, trusted package-root precedence, and bounded pipe/object reads, without modeling Gambit GC or OS scheduler internals.")
