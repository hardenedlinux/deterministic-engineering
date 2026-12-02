// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import sharp from 'sharp';
import {describe, expect, test} from 'bun:test';
import {defineDesign, type FigureInput} from '../src';
import {
  buildGalleryIndex,
  queryGalleryFromFigure,
  type GalleryBm25,
  type GalleryFigure,
  type MaterializedReference,
} from '../src/gallery';
import {
  VIVID_VISUAL_PRESETS,
  buildScopeImageProfile,
  compileBitmapPrompt,
  createTsEcosystemGenerator,
  defineRenderGalleryProfile,
  defineStyleGrammar,
  defineVisualOptions,
  deriveImageProfilePath,
  extractSemanticSpec,
  finalizeGenerativeBitmap,
  loadLucideInnerSvg,
  loadScopeImageProfile,
  loadStyleGrammar,
  prepareInductionPacket,
  renderGenerativeBitmap,
  renderWithTsEcosystem,
  resolveSurfaceStyleFromVisual,
  saveStyleGrammar,
  writeScopeImageProfile,
  type StyleGrammarInput,
} from '../src/generative';

const FIXTURE_FIGURES: readonly GalleryFigure[] = [
  {
    id: 'iclr2026-0175',
    venue: 'iclr',
    year: 2026,
    title: 'Modular Agent Decision Framework',
    authors: ['Alice Lin', 'Bob Zhang'],
    pattern: 'framework',
    image: 'images/iclr/final/iclr2026-0175.jpg',
    paper: 'https://openreview.net/forum?id=iclr2026-0175',
    pdf_source: 'https://openreview.net/pdf?id=iclr2026-0175',
    w: 1200,
    h: 500,
    score: 85,
    tier: 'oral',
  },
  {
    id: 'neurips2025-0290',
    venue: 'neurips',
    year: 2025,
    title: 'Deterministic Library Boundary Overview',
    authors: ['Carol Park'],
    pattern: 'architecture',
    image: 'images/neurips/final/neurips2025-0290.jpg',
    paper: 'https://openreview.net/forum?id=neurips2025-0290',
    pdf_source: 'https://openreview.net/pdf?id=neurips2025-0290',
    w: 1100,
    h: 560,
    score: 82,
    tier: 'spotlight',
  },
];

const FIXTURE_BM25: GalleryBm25 = {
  idf: {modular: 1.5, framework: 1.2, boundary: 1.8},
  avgdl: 8,
  docs: [
    ['modular', 'agent', 'decision', 'framework', 'library', 'profile'],
    ['deterministic', 'library', 'boundary', 'overview', 'scenario', 'inputs'],
  ],
};

function makeFigureInput(includeEvidence = true): FigureInput {
  return {
    view: {
      source: 'views/boundary.d2',
      title: 'Library / Profile / Scenario Boundary',
      purpose: 'architecture',
      kind: 'boundary-overview',
      question: {ref: 'ownership', text: 'How do Library definitions bind to project inputs?'},
      basis: {
        captureRef: 'cap-1',
        modelRefs: [],
        obligationRefs: [],
        evidenceRefs: includeEvidence ? ['obs-capture'] : [],
      },
    },
    width: 1200,
    language: 'en',
    sources: {
      'views/boundary.d2': 'Library <- Profile <- Scenario -> Inputs',
      'obs.txt': 'capture-blocked: capture = #f',
    },
    references: {source: 'views/boundary.d2', 'obs-capture': 'obs.txt'},
    questions: [
      {ref: 'ownership', text: 'How do Library definitions bind to project inputs?', focusRefs: ['source']},
    ],
    design: defineDesign({
      audience: 'Systems adopters',
      medium: 'README overview',
      message: 'Published Library definitions stay separate from project-bound Profile and Scenario inputs.',
      questionRefs: ['ownership'],
      requiredSubjects: ['library', 'profile', 'scenario', 'inputs'],
      requiredRelations: ['selects', 'binds', 'uses'],
      focalSubjects: ['library'],
    }),
    ...(includeEvidence
      ? {
          evidence: [
            {
              sourceRef: 'obs-capture',
              excerpt: 'capture-blocked: capture = #f',
              state: 'missing',
              subjectRefs: ['scenario'],
              relationRefs: ['uses'],
            },
          ],
        }
      : {}),
    model: {
      subjects: [
        {id: 'library', type: 'rectangle', label: 'Published Library'},
        {id: 'project', type: 'rectangle', label: 'Project Boundary'},
        {id: 'profile', type: 'rectangle', label: 'Selected Profile', parent: 'project'},
        {id: 'scenario', type: 'rectangle', label: 'Executable Scenario', parent: 'project'},
        {id: 'inputs', type: 'rectangle', label: 'Repository Inputs'},
      ],
      relations: [
        {id: 'selects', src: 'profile', dst: 'library', label: 'selects definitions'},
        {id: 'binds', src: 'scenario', dst: 'profile', label: 'binds profile'},
        {id: 'uses', src: 'scenario', dst: 'inputs', label: 'reads actual inputs'},
      ],
    },
  };
}

function makeMaterialized(pack: ReturnType<typeof queryGalleryFromFigure>): readonly MaterializedReference[] {
  return pack.items.map(item => ({
    id: item.figure.id,
    rank: item.rank,
    imagePath: item.figure.image,
    absolutePath: `/tmp/mock-gallery/${item.figure.image}`,
    mimeType: 'image/jpeg',
    byteLength: 4096,
    sha256: 'a'.repeat(64),
    attribution: item.attribution,
  }));
}

const SAMPLE_GRAMMAR: StyleGrammarInput = {
  name: 'ICLR/NeurIPS Clean Modular Framework',
  sourceProfile: {
    venues: ['iclr', 'neurips'],
    pattern: 'framework',
    representativeRefIds: ['iclr2026-0175', 'neurips2025-0290'],
  },
  layoutStructure: {
    organization: 'Two-zone horizontal flow: upper published layer feeding a framed project zone on the right',
    panelCount: 2,
    flowDirection: 'left-to-right',
    aspectRatio: '16:9',
    whitespaceStrategy: 'Generous outer margin with clean breathing room around dashed boundary frames',
  },
  visualMetaphor: 'Layered architectural blueprint with distinct publication zone vs project execution enclosure',
  typography: {
    hierarchy: 'Bold sans-serif section headers, medium entity titles, crisp muted relation labels',
    labelStyle: 'Short high-contrast horizontal labels placed cleanly inside or beside arrows',
    calloutStyle: 'Compact rounded pill badges for status notes without visual clutter',
  },
  colorPalette: {
    background: 'Pure clean off-white (#FAFBFD)',
    primaryAccent: 'Deep academic indigo (#2B4C7E)',
    secondaryAccent: 'Muted teal (#1E7F74)',
    neutralSurface: 'Soft slate tint (#F1F5F9) with thin crisp borders (#CBD5E1)',
    warningOrGapAccent: 'Warm amber (#D97706) with dashed border for missing/blocked observations',
    restraintRule: 'Maximum 3 chromatic hues; keep 75%+ canvas light and neutral',
  },
  elements: {
    containerStyle: 'Rounded cards (10px radius) with subtle tinted headers; dashed container for project boundary',
    connectorStyle: 'Clean orthogonal/curved solid arrows for internal links, dashed arrows across boundaries',
    iconStyle: 'Minimal flat line icons paired with module titles',
    focalHighlight: 'Slightly bolder indigo border and soft header tint on focal subject',
  },
  negativeConstraints: [
    'No 3D glossy gradients, neon dark themes, or decorative clutter.',
    'No distorted miniature text or crowded boxes.',
  ],
  rationale: 'Both ICLR/NeurIPS references rely on crisp card containers, restrained 2-hue palettes, and explicit zone framing.',
};

async function createSamplePngBytes(width = 64, height = 36): Promise<Uint8Array> {
  return await sharp({
    create: {width, height, channels: 4, background: {r: 250, g: 251, b: 253, alpha: 1}},
  })
    .png()
    .toBuffer();
}

describe('Agent-Native Generative Bitmap Pipeline (P1)', () => {
  test('extractSemanticSpec enforces Design and Evidence bindings', () => {
    const input = makeFigureInput(true);
    const spec = extractSemanticSpec(input);
    expect(spec.subjects.find(s => s.id === 'library')?.focal).toBe(true);
    expect(spec.subjects.find(s => s.id === 'profile')?.parent).toBe('project');
    expect(spec.evidence).toHaveLength(1);
    expect(spec.evidence[0]!.state).toBe('missing');

    // Missing Design refuses
    expect(() => extractSemanticSpec({...input, design: undefined})).toThrow('Design brief');

    // Tampered evidence excerpt refuses
    expect(() =>
      extractSemanticSpec({...input, sources: {...input.sources, 'obs.txt': 'changed excerpt'}}),
    ).toThrow('source/excerpt');
  });

  test('prepareInductionPacket validates bindings and builds self-contained multimodal packet', () => {
    const index = buildGalleryIndex({
      figures: FIXTURE_FIGURES,
      ids: FIXTURE_FIGURES.map(f => f.id),
      bm25: FIXTURE_BM25,
    });
    const input = makeFigureInput();
    const pack = queryGalleryFromFigure(index, input, {limit: 2});
    const refs = makeMaterialized(pack);

    const packet = prepareInductionPacket(input, pack, refs);
    expect(packet.references).toHaveLength(2);
    expect(packet.instructions).toContain('StyleGrammarInputSchema');
    expect(Object.isFrozen(packet)).toBe(true);

    // Stale pack against modified input refuses
    const changedInput = {...input, view: {...input.view, title: 'Changed Title'}};
    expect(() => prepareInductionPacket(changedInput, pack, refs)).toThrow('Stale ReferencePack');

    // Orphan materialized reference refuses
    expect(() =>
      prepareInductionPacket(input, pack, [{...refs[0]!, id: 'unknown-fig-999'}]),
    ).toThrow('not in ReferencePack');
  });

  test('defineStyleGrammar and compileBitmapPrompt produce deterministic, evidence-honest briefs', () => {
    const index = buildGalleryIndex({
      figures: FIXTURE_FIGURES,
      ids: FIXTURE_FIGURES.map(f => f.id),
      bm25: FIXTURE_BM25,
    });
    const input = makeFigureInput();
    const pack = queryGalleryFromFigure(index, input, {limit: 2});
    const refs = makeMaterialized(pack);

    // Unknown representativeRefId refuses
    expect(() =>
      defineStyleGrammar(
        {...SAMPLE_GRAMMAR, sourceProfile: {...SAMPLE_GRAMMAR.sourceProfile, representativeRefIds: ['hallucinated-id']}},
        pack,
      ),
    ).toThrow('not in ReferencePack');

    const grammar = defineStyleGrammar(SAMPLE_GRAMMAR, pack);
    expect(Object.isFrozen(grammar)).toBe(true);

    const briefA = compileBitmapPrompt(input, pack, refs, grammar);
    const briefB = compileBitmapPrompt(input, pack, refs, grammar);
    expect(briefA.briefSHA256).toBe(briefB.briefSHA256);
    expect(briefA.prompt).toContain('Published Library');
    expect(briefA.prompt).toContain('selects definitions');
    expect(briefA.prompt).toContain('[MISSING] sourceRef="obs-capture"');
    expect(briefA.prompt).toContain('Do not depict missing, counter, conflict');
    expect(briefA.exactTextChecklist).toContain('Published Library');
    expect(briefA.exactTextChecklist).toContain('missing: obs-capture');
  });

  test('finalizeGenerativeBitmap and renderGenerativeBitmap verify raster bytes and emit non-deterministic receipts', async () => {
    const index = buildGalleryIndex({
      figures: FIXTURE_FIGURES,
      ids: FIXTURE_FIGURES.map(f => f.id),
      bm25: FIXTURE_BM25,
    });
    const input = makeFigureInput();
    const pack = queryGalleryFromFigure(index, input, {limit: 2});
    const refs = makeMaterialized(pack);
    const grammar = defineStyleGrammar(SAMPLE_GRAMMAR, pack);
    const samplePng = await createSamplePngBytes(120, 68);

    const {brief, result} = await renderGenerativeBitmap(
      {input, pack, materializedRefs: refs, grammar},
      async receivedBrief => {
        expect(receivedBrief.aspectRatio).toBe('16:9');
        return {
          bytes: samplePng,
          generator: {mode: 'agent-native', runtime: 'antigravity', model: 'image-generator'},
        };
      },
    );

    expect(result.width).toBe(120);
    expect(result.height).toBe(68);
    expect(result.receipt.kind).toBe('generative-bitmap');
    expect(result.receipt.deterministic).toBe(false);
    expect(result.receipt.authority).toBe('candidate-only');
    expect(result.receipt.briefSHA256).toBe(brief.briefSHA256);
    expect(result.receipt.grammarSHA256).toBe(grammar.grammarSHA256);
    expect(result.receipt.gallery.packSHA256).toBe(pack.packSHA256);
    expect(result.receipt.output.webpSHA256).toBeDefined();
    expect(result.preferredRaster.bytes.byteLength).toBeGreaterThan(0);

    // JPEG input is automatically normalized to PNG + WebP
    const sampleJpeg = await sharp(samplePng).jpeg({quality: 90}).toBuffer();
    const jpegResult = await finalizeGenerativeBitmap({
      input,
      pack,
      materializedRefs: refs,
      grammar,
      brief,
      imageBytes: sampleJpeg,
      generator: {mode: 'agent-native', runtime: 'antigravity', model: 'image-generator'},
    });
    expect(jpegResult.receipt.output.sourceFormat).toBe('jpeg');
    expect(jpegResult.png[0]).toBe(0x89); // valid PNG magic byte

    // Corrupted image bytes must refuse
    await expect(
      finalizeGenerativeBitmap({
        input,
        pack,
        materializedRefs: refs,
        grammar,
        brief,
        imageBytes: new TextEncoder().encode('not-an-image'),
        generator: {mode: 'agent-native', runtime: 'antigravity', model: 'image-generator'},
      }),
    ).rejects.toThrow('Invalid generated raster image bytes');

    // Stale brief refuses
    await expect(
      finalizeGenerativeBitmap({
        input,
        pack,
        materializedRefs: refs,
        grammar,
        brief: {...brief, grammarSHA256: '0'.repeat(64)},
        imageBytes: samplePng,
        generator: {mode: 'agent-native', runtime: 'antigravity', model: 'image-generator'},
      }),
    ).rejects.toThrow('grammarSHA256 does not match');
  });

  test('StyleGrammar cache roundtrips cleanly and refuses tampering or traversal', () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'de-grammar-cache-'));
    try {
      const grammar = defineStyleGrammar(SAMPLE_GRAMMAR);
      const savedPath = saveStyleGrammar(tmpDir, 'iclr-oral-framework', grammar);
      const loaded = loadStyleGrammar(tmpDir, 'iclr-oral-framework');
      expect(loaded).toEqual(grammar);
      expect(loadStyleGrammar(tmpDir, 'nonexistent-key')).toBeUndefined();

      // Tampering cached JSON refuses
      const tampered = JSON.parse(readFileSync(savedPath, 'utf8')) as Record<string, unknown>;
      tampered.name = 'Tampered Name';
      writeFileSync(savedPath, JSON.stringify(tampered), 'utf8');
      expect(() => loadStyleGrammar(tmpDir, 'iclr-oral-framework')).toThrow('Tampered');

      // Traversal key refuses
      expect(() => saveStyleGrammar(tmpDir, '../escape', grammar)).toThrow('Invalid StyleGrammar cache key');
    } finally {
      rmSync(tmpDir, {recursive: true, force: true});
    }
  });

  test('VisualOptions relieve text pressure, inject vivid storytelling motifs, and reject invalid values', () => {
    const index = buildGalleryIndex({
      figures: FIXTURE_FIGURES,
      ids: FIXTURE_FIGURES.map(f => f.id),
      bm25: FIXTURE_BM25,
    });
    const input = makeFigureInput();
    const pack = queryGalleryFromFigure(index, input, {limit: 2});
    const refs = makeMaterialized(pack);
    const grammar = defineStyleGrammar(SAMPLE_GRAMMAR, pack);

    const visual = defineVisualOptions({
      ...VIVID_VISUAL_PRESETS['editorial-narrative'],
      vividMotifs: ['Heavy golden padlock chaining Library definitions to Project boundary'],
    });
    const packet = prepareInductionPacket(input, pack, refs, visual);
    expect(packet.visual?.style).toBe('editorial-illustrated');
    expect(packet.instructions).toContain('Prioritize vivid visual storytelling');

    const defaultBrief = compileBitmapPrompt(input, pack, refs, grammar);
    const vividBrief = compileBitmapPrompt(input, pack, refs, grammar, {visual});
    expect(vividBrief.briefSHA256).not.toBe(defaultBrief.briefSHA256);
    expect(vividBrief.prompt).toContain('Vivid Visual & Text-Relief Options');
    expect(vividBrief.prompt).toContain('MINIMAL TEXT PRESSURE');
    expect(vividBrief.prompt).toContain('Heavy golden padlock');
    expect(vividBrief.negativeConstraints.some(c => c.includes('wall-of-text'))).toBe(true);

    // Invalid visual options refuse strictly
    expect(() => defineVisualOptions({style: 'unknown-style'})).toThrow();
    expect(() => defineVisualOptions({maxWordsPerLabel: 99})).toThrow();
  });

  test('ScopeImageProfile binds Scope identity, layoutArchetype, mechanismPrimitives, Gallery refs, and image SHA-256', async () => {
    const index = buildGalleryIndex({
      figures: FIXTURE_FIGURES,
      ids: FIXTURE_FIGURES.map(f => f.id),
      bm25: FIXTURE_BM25,
    });
    const input = makeFigureInput();
    const pack = queryGalleryFromFigure(index, input, {limit: 2});
    const refs = makeMaterialized(pack);
    const grammar = defineStyleGrammar(SAMPLE_GRAMMAR, pack);

    const visual = defineVisualOptions({
      style: 'editorial-illustrated',
      textDensity: 'minimal',
      metaphorMode: 'symbolic-icons',
      colorMood: 'academic-pastel',
      maxWordsPerLabel: 4,
      layoutArchetype: 'phase-plane-and-circuit',
      explanationDepth: 'mechanism-principle',
      mechanismPrimitives: [
        '2D payoff curve U_guess(p) vs U_abstain=0 with threshold t=c/(1+c)',
        '2D Vacuity-Dissonance phase plane',
      ],
    });
    const brief = compileBitmapPrompt(input, pack, refs, grammar, {visual});
    expect(brief.prompt).toContain('Mandatory Layout Archetype (phase-plane-and-circuit)');
    expect(brief.prompt).toContain('Explanation Depth (mechanism-principle)');
    expect(brief.prompt).toContain('Required Mechanism-Principle Visual Primitives');
    expect(brief.prompt).toContain('2D Vacuity-Dissonance phase plane');

    expect(deriveImageProfilePath('figure.png')).toBe('figure.profile.json');
    expect(deriveImageProfilePath('docs/arch.webp')).toBe('docs/arch.profile.json');

    const samplePng = await createSamplePngBytes(96, 54);
    const refHashes = Object.fromEntries(refs.map(r => [r.id, r.sha256]));
    const profile = buildScopeImageProfile({
      scopeIdentity: 'engineering.defense.epistemic-answer-calibration',
      scopeKind: 'case',
      subjectPath: 'engineering/defense/epistemic-answer-calibration',
      targetImage: 'figure.png',
      imageBytes: samplePng,
      layoutArchetype: 'phase-plane-and-circuit',
      explanationDepth: 'mechanism-principle',
      mechanismPrimitives: visual.mechanismPrimitives!,
      pack,
      referenceImageHashes: refHashes,
      visual,
      styleGrammar: grammar,
      briefSHA256: brief.briefSHA256,
      generator: {mode: 'agent-native', runtime: 'antigravity', model: 'image-generator'},
    });
    expect(Object.isFrozen(profile)).toBe(true);
    expect(profile.gallery.references).toHaveLength(2);

    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'de-scope-profile-'));
    try {
      const imgPath = path.join(tmpDir, 'figure.png');
      const profilePath = path.join(tmpDir, deriveImageProfilePath('figure.png'));
      writeFileSync(imgPath, samplePng);
      writeScopeImageProfile(profilePath, profile);

      const loaded = loadScopeImageProfile(profilePath, imgPath);
      expect(loaded).toEqual(profile);

      // Mutating image bytes breaks SHA-256 binding
      writeFileSync(imgPath, await createSamplePngBytes(64, 64));
      expect(() => loadScopeImageProfile(profilePath, imgPath)).toThrow('Image bytes hash mismatch');

      // Mutating profile JSON breaks profileSHA256
      writeFileSync(imgPath, samplePng);
      const tampered = JSON.parse(readFileSync(profilePath, 'utf8')) as Record<string, unknown>;
      tampered.layoutArchetype = 'contrast-matrix';
      writeFileSync(profilePath, JSON.stringify(tampered), 'utf8');
      expect(() => loadScopeImageProfile(profilePath, imgPath)).toThrow('Tampered ScopeImageProfile');
    } finally {
      rmSync(tmpDir, {recursive: true, force: true});
    }
  });

  test('Unified Scheme runtimeMode (ts-ecosystem | hybrid) renders deterministic D3+ECharts+ELK+Rough+Lucide+Resvg directly via renderGenerativeBitmap', async () => {
    const profile = defineRenderGalleryProfile({
      moduleId: 'frontier-defense-ts-eco',
      runtimeMode: 'ts-ecosystem',
      visual: {
        style: 'hand-drawn-academic',
        colorMood: 'vibrant-editorial',
        metaphorMode: 'symbolic-icons',
        layoutArchetype: 'multi-panel-paper',
      },
      presets: [{id: 'frontier', label: 'Frontier'}],
    });
    expect(profile.runtimeMode).toBe('ts-ecosystem');

    const resolved = resolveSurfaceStyleFromVisual(profile.visual);
    expect(resolved.sketchDefault).toBe(true);
    expect(resolved.showIcons).toBe(true);
    expect(resolved.colorMood).toBe('vibrant-editorial');

    const hybridProfile = defineRenderGalleryProfile({
      moduleId: 'frontier-hybrid',
      runtimeMode: 'hybrid',
      presets: [{id: 'hybrid', label: 'Hybrid'}],
    });
    expect(hybridProfile.runtimeMode).toBe('hybrid');

    // Direct Lucide traversal defense
    expect(loadLucideInnerSvg('shield-check').length).toBeGreaterThan(10);
    expect(() => loadLucideInnerSvg('../etc/passwd')).toThrow(/Invalid Lucide icon name/);

    // Deterministic multi-engine render driven strictly by Scheme VisualOptions
    const req = {
      scopeIdentity: 'engineering.defense.mcp-tool-supply-chain-integrity',
      title: 'Scheme-Driven TS Ecosystem Figure',
      subtitle: 'runtime-mode: ts-ecosystem | D3 + ECharts + ELK + Rough + Lucide + Resvg',
      visual: profile.visual,
      width: 1200,
      height: 520,
      scale: 1,
      headerIcon: 'shield-check',
      panels: [
        {
          kind: 'd3-math' as const,
          x: 24,
          y: 86,
          width: 370,
          height: 390,
          header: {tag: '(a)', title: 'Kalai Payoff', icon: 'scale', tone: 'cobalt' as const},
          xDomain: [0, 1] as const,
          yDomain: [-2, 1] as const,
          xLabel: 'p',
          yLabel: 'U(p)',
          zeroLineY: 0,
          series: [
            {
              id: 'c4',
              label: 'c=4',
              tone: 'cobalt' as const,
              points: [
                [0, -4],
                [0.8, 0],
                [1, 1],
              ] as const,
              thresholdMarker: {x: 0.8, y: 0, label: 't=0.80'},
            },
          ],
        },
        {
          kind: 'echarts' as const,
          x: 414,
          y: 86,
          width: 370,
          height: 390,
          header: {tag: '(b)', title: 'Benchmarks', icon: 'bar-chart-3', tone: 'amber' as const},
          option: {
            xAxis: {type: 'category', data: ['Dafny', 'Verus', 'Lean 4']},
            yAxis: {type: 'value', max: 100},
            series: [{type: 'bar', data: [82, 44, 27]}],
          },
        },
        {
          kind: 'elk-graph' as const,
          x: 804,
          y: 86,
          width: 372,
          height: 390,
          header: {tag: '(c)', title: 'ShareLock Graph', icon: 'network', tone: 'crimson' as const},
          nodes: [
            {id: 'a', title: 'Tool A', tone: 'crimson' as const, icon: 'alert-triangle', sketch: true},
            {id: 'g', title: 'Gate', tone: 'emerald' as const, icon: 'lock', sketch: false},
          ],
          edges: [{id: 'e1', source: 'a', target: 'g', label: 'k>=2', tone: 'crimson' as const, sketch: true}],
        },
      ],
    };

    const first = await renderWithTsEcosystem(req);
    const second = await renderWithTsEcosystem(req);
    expect(first.svgSHA256).toBe(second.svgSHA256);
    expect(first.pngSHA256).toBe(second.pngSHA256);
    expect(first.enginesUsed).toEqual(['d3', 'echarts', 'elkjs', 'lucide', 'resvg', 'roughjs']);

    // Plug seamlessly into the unified renderGenerativeBitmap pipeline (no separate API!)
    const index = buildGalleryIndex({
      figures: FIXTURE_FIGURES,
      ids: FIXTURE_FIGURES.map(f => f.id),
      bm25: FIXTURE_BM25,
    });
    const input = makeFigureInput();
    const pack = queryGalleryFromFigure(index, input, {limit: 2});
    const refs = makeMaterialized(pack);
    const grammar = defineStyleGrammar(SAMPLE_GRAMMAR, pack);

    const unifiedResult = await renderGenerativeBitmap(
      {
        input,
        pack,
        materializedRefs: refs,
        grammar,
        promptOptions: {visual: profile.visual},
      },
      createTsEcosystemGenerator(() => req),
    );
    expect(unifiedResult.result.receipt.generator.mode).toBe('ts-ecosystem');
    expect(unifiedResult.result.width).toBe(1200);
    expect(unifiedResult.result.height).toBe(520);
    expect(unifiedResult.result.receipt.output.pngSHA256.length).toBe(64);
  }, 15_000);
});
