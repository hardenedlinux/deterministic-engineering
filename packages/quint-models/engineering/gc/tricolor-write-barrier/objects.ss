;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Concurrent tri-color GC marking model with Dijkstra insertion write barrier.
;;; Co-located Yuanxu unit: single source of truth alongside TricolorWriteBarrier.qnt and README.org.
(import :clan/poo/object
        (only-in :deterministic-engineering/library/quint-methods/objects ThreatModel.))
(export TricolorWriteBarrierModel)

(.def (TricolorWriteBarrierModel @ ThreatModel.)
  identity: 'engineering.gc.tricolor-write-barrier
  family: 'engineering.gc.tricolor-write-barrier
  title: "Concurrent Tri-Color GC & Dijkstra Write Barrier"
  subdomain: 'quint.engineering.gc
  papers:
  '(("E. W. Dijkstra, L. Lamport, A. J. Martin, C. S. Scholten & E. F. M. Steffens (CACM 1978)"
     "On-the-Fly Garbage Collection: An Exercise in Cooperation — strong tri-color invariant and insertion barrier.")
    ("R. Jones, A. Hosking & E. Moss (2011)"
     "The Garbage Collection Handbook: concurrent marking invariants and write-barrier soundness."))
  quint-module: "gc_tricolor_barrier"
  quint-file: "TricolorWriteBarrier.qnt"
  domain-dir: "engineering/gc/tricolor-write-barrier"
  rules:
  '((gc-tricolor-strong GC-TRICOLOR-STRONG quint)
    (gc-tricolor-no-barrier GC-NO-BARRIER quint))
  dependencies:
  '((GC-TRICOLOR-STRONG source)
    (GC-TRICOLOR-STRONG profile)
    (GC-TRICOLOR-STRONG method)
    (GC-NO-BARRIER source)
    (GC-NO-BARRIER profile)
    (GC-NO-BARRIER method))
  invariant: "Strong tri-color invariant holds during marking (no Black->White edge) and sweep never reclaims a reachable live object."
  limits: "Finite 3-object tri-color marking abstraction; does not model hardware weak memory ordering, compaction, or allocator fragmentation."
  gallery-profile:
  (.o scope-kind: 'case
      subject-path: "packages/quint-models/engineering/gc/tricolor-write-barrier"
      preset-id: "swiss-bauhaus-triptych-poster"
      venues: '(iclr icml neurips)
      patterns: '(conceptual framework pipeline)
      tiers: '(oral spotlight)
      license-filter: 'cc-by-only
      runtime-mode: 'ts-ecosystem
      target-image: "figure.png"
      artifacts:
      (list
        (.o id: "gc-tricolor-bauhaus-triptych"
            render-kind: "open-canvas-svg-scene"
            title: "Concurrent Tri-Color GC & Dijkstra Write Barrier"
            purpose: "Dramatize the forbidden Black->White premature sweep trap against Dijkstra's Cobalt insertion write barrier and safe sweep convergence across three equal Swiss Bauhaus vertical poster columns on pure gallery white."
            target-image: "figure.png"))
      visual:
      (.o style: 'story-storyboard
          text-density: 'minimal
          metaphor-mode: 'symbolic-icons
          color-mood: 'high-contrast-vivid
          layout-archetype: 'state-transition-lattice
          explanation-depth: 'mechanism-principle
          max-words-per-label: 5
          mechanism-primitives:
          '("1960s Swiss International / Josef Müller-Brockmann Bauhaus paper-cut geometric relief triptych on stark gallery white (#FFFFFF) dramatizing Black (A), Grey (B), and White (C) tri-color object states across 3 equal vertical storyboard columns"
            "Zero-sidebar bold Swiss constructivist typography contrasting the unguarded Black->White premature sweep trap against Dijkstra's Cobalt write-barrier grey shading"))
      prompt-hint: "1960s Swiss International / Bauhaus matte paper-cut relief triptych poster on pure stark gallery white (#FFFFFF) — zero parchment, zero dark obsidian, zero right sidebar."))
