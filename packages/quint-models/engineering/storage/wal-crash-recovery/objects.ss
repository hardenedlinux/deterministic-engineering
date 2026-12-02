;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Write-Ahead Log (WAL) & Page-Cache fsync Crash-Recovery engineering model.
;;; Co-located Yuanxu unit: single source of truth alongside WalCrashRecovery.qnt and README.org.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export WalCrashRecoveryModel)

(.def (WalCrashRecoveryModel @ ThreatModel.)
  identity: 'engineering.storage.wal-crash-recovery
  family: 'engineering.storage.wal-crash-recovery
  title: "Write-Ahead Log (WAL) & OS Page-Cache Crash Recovery"
  subdomain: 'quint.engineering.storage
  papers:
  '(("C. Mohan et al. (ACM TODS 1992)"
     "ARIES: A Transaction Recovery Method Supporting Fine-Granularity Locking and Partial Rollbacks Using Write-Ahead Logging.")
    ("T. S. Pillai et al. (USENIX OSDI 2014)"
     "All File Systems Are Not Created Equal (BOB/ALICE): out-of-order page-cache writeback and missing-fsync crash anomalies.")
    ("J. Bornholt et al. (ASPLOS 2016)"
     "Specifying and Checking File System Crash-Consistency Models."))
  quint-module: "storage_wal_crash_recovery"
  quint-file: "WalCrashRecovery.qnt"
  domain-dir: "engineering/storage/wal-crash-recovery"
  rules: '((wal-fsync-before-data STO-WAL-ORDER quint)
           (commit-fsync-before-ack STO-WAL-DURABLE quint))
  dependencies: '((STO-WAL-ORDER source) (STO-WAL-ORDER profile) (STO-WAL-ORDER method)
                  (STO-WAL-DURABLE source) (STO-WAL-DURABLE profile) (STO-WAL-DURABLE method))
  invariant: "On-disk data pages never overtake the persisted WAL (write-ahead rule), and crash recovery preserves every commit acknowledged to clients."
  limits: "Finite single-page WAL and OS page-cache writeback abstraction; does not model torn 512B/4KB sectors, ext4/XFS directory-entry fsync, or NVMe volatile write-cache lies."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/storage/wal-crash-recovery"
      preset-id: "prussian-cyanotype-strata-blueprint"
      venues: '(iclr icml neurips)
      patterns: '(architecture pipeline framework)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'ts-ecosystem
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "storage-wal-cyanotype-blueprint"
            render-kind: "open-canvas-svg-scene"
            title: "Write-Ahead Log (WAL) & OS Page-Cache Crash Recovery"
            purpose: "Show volatile RAM page-cache buffers separated by a jagged drafting-yellow power-loss fracture and safety-orange fsync(WAL) interlock clamp from durable cross-hatched disk WAL & ARIES Redo bedrock, paired with a cyanotype ECharts 6 recovery version step-ladder."
            target-image: "figure.png"))
      visual:
      (.o style: 'isometric-3d
          text-density: 'minimal
          metaphor-mode: 'symbolic-icons
          color-mood: 'blueprint-technical
          layout-archetype: 'protocol-swimlane
          explanation-depth: 'mechanism-principle
          max-words-per-label: 5
          mechanism-primitives:
          '("Deep Prussian-indigo cyanotype sun-print engineering blueprint (#0E3A63) with chalk-white isometric drafting & 45-degree architectural cross-hatching splitting Volatile RAM above a jagged drafting-yellow POWER LOSS fracture from Durable Disk WAL & Redo bedrock below"
            "Full-width cyanotype Apache ECharts 6 SSR crash-recovery version step-ladder tracing walBufVer, walDiskVer, dataDiskVer, and ackedCommitVer across powerLossAndRecover"))
      prompt-hint: "Deep Prussian-indigo (#0E3A63) cyanotype sun-print architectural blueprint arranged as a vertical top-to-bottom geological storage cross-section (zero parchment, zero obsidian, zero white gallery, zero right sidebar)."))
