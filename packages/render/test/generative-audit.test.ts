// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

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
  compileBitmapPrompt,
  composeComparisonSheet,
  createDispatchEnvelope,
  defineRenderGalleryProfile,
  defineStyleGrammar,
  evaluateGalleryCoverage,
  finalizeGenerativeBitmap,
  prepareAuditPacket,
  prepareInductionPacket,
  presetToGalleryQueryOptions,
  recordFidelityAudit,
  scanDirectoryModulesRenderCoverage,
  scanQuintModelsGalleryCoverage,
  type StyleGrammarInput,
} from '../src/generative';

const FIGURES: readonly GalleryFigure[] = [
  {
    id: 'iclr2026-0175',
    venue: 'iclr',
    year: 2026,
    title: 'Modular Agent Framework',
    authors: ['Alice Lin'],
    pattern: 'framework',
    image: 'images/iclr/final/iclr2026-0175.jpg',
    paper: 'https://openreview.net/forum?id=1',
    pdf_source: 'https://openreview.net/pdf?id=1',
    w: 1200,
    h: 500,
    score: 85,
    tier: 'oral',
  },
  {
    id: 'cvpr2025-0400',
    venue: 'cvpr',
    year: 2025,
    title: 'Multi-Stage Verification Pipeline',
    authors: ['Bob Wu'],
    pattern: 'pipeline',
    image: 'images/cvpr/final/cvpr2025-0400.jpg',
    paper: 'https://openaccess.thecvf.com/cvpr2025/400',
    pdf_source: 'https://openaccess.thecvf.com/cvpr2025/400.pdf',
    w: 1300,
    h: 620,
    score: 83,
  },
];

const BM25: GalleryBm25 = {
  idf: {modular: 1.4, verification: 1.6, pipeline: 1.5},
  avgdl: 6,
  docs: [
    ['modular', 'agent', 'framework', 'library', 'profile', 'boundary'],
    ['multi-stage', 'verification', 'pipeline', 'scenario', 'inputs', 'audit'],
  ],
};

function makeInput(): FigureInput {
  return {
    view: {
      source: 'views/boundary.d2',
      title: 'Library / Profile / Scenario',
      purpose: 'architecture',
      kind: 'boundary-overview',
      question: {ref: 'ownership', text: 'Who owns the reusable definitions?'},
      basis: {captureRef: 'cap-1', modelRefs: [], obligationRefs: [], evidenceRefs: ['capture-gap']},
    },
    width: 1200,
    language: 'en',
    sources: {'views/boundary.d2': 'Library <- Profile', 'obs.txt': 'design-only'},
    references: {source: 'views/boundary.d2', 'capture-gap': 'obs.txt'},
    questions: [{ref: 'ownership', text: 'Who owns the reusable definitions?', focusRefs: ['source']}],
    design: defineDesign({
      audience: 'Library adopter',
      medium: 'README',
      message: 'Library publishes; Profile selects.',
      questionRefs: ['ownership'],
      requiredSubjects: ['library', 'profile'],
      requiredRelations: ['selects'],
      focalSubjects: ['library'],
    }),
    evidence: [
      {
        sourceRef: 'capture-gap',
        excerpt: 'design-only',
        state: 'missing',
        subjectRefs: ['profile'],
        relationRefs: [],
      },
    ],
    model: {
      subjects: [
        {id: 'library', type: 'rectangle', label: 'Library'},
        {id: 'profile', type: 'rectangle', label: 'Profile'},
      ],
      relations: [{id: 'selects', src: 'profile', dst: 'library', label: 'selects'}],
    },
  };
}

function makeGrammar(name: string, refId: string, venue: 'iclr' | 'cvpr', pattern: 'framework' | 'pipeline'): StyleGrammarInput {
  return {
    name,
    sourceProfile: {venues: [venue], pattern, representativeRefIds: [refId]},
    layoutStructure: {
      organization: 'Clean horizontal two-zone layout',
      panelCount: 2,
      flowDirection: 'left-to-right',
      aspectRatio: '16:9',
      whitespaceStrategy: 'Generous white margins',
    },
    visualMetaphor: 'Modular academic cards',
    typography: {hierarchy: 'Bold titles', labelStyle: 'Horizontal pill labels', calloutStyle: 'Dashed amber tag'},
    colorPalette: {
      background: '#FFFFFF',
      primaryAccent: '#2563EB',
      secondaryAccent: '#059669',
      neutralSurface: '#F8FAFC',
      warningOrGapAccent: '#D97706',
      restraintRule: 'Pastel academic palette',
    },
    elements: {
      containerStyle: 'Rounded cards',
      connectorStyle: 'Crisp arrows',
      iconStyle: 'Minimal flat icons',
      focalHighlight: 'Bold cobalt border',
    },
    negativeConstraints: ['No green checkmarks on missing observations.'],
    rationale: 'Clean conference layout grammar.',
  };
}

async function solidPng(r: number, g: number, b: number): Promise<Uint8Array> {
  return await sharp({create: {width: 320, height: 180, channels: 4, background: {r, g, b, alpha: 1}}})
    .png()
    .toBuffer();
}

describe('P2 Semantic Fidelity Audit, Comparison Sheet & Two-Layer Dispatch', () => {
  test('prepareAuditPacket and recordFidelityAudit enforce complete accounting and fail-closed verdicts', async () => {
    const index = buildGalleryIndex({figures: FIGURES, ids: FIGURES.map(f => f.id), bm25: BM25});
    const input = makeInput();
    const pack = queryGalleryFromFigure(index, input, {venues: ['iclr'], patterns: ['framework'], limit: 1});
    const refs: readonly MaterializedReference[] = pack.items.map(item => ({
      id: item.figure.id,
      rank: item.rank,
      imagePath: item.figure.image,
      absolutePath: `/tmp/${item.figure.image}`,
      mimeType: 'image/jpeg',
      byteLength: 1024,
      sha256: 'b'.repeat(64),
      attribution: item.attribution,
    }));
    const grammar = defineStyleGrammar(makeGrammar('ICLR Framework', 'iclr2026-0175', 'iclr', 'framework'), pack);
    const brief = compileBitmapPrompt(input, pack, refs, grammar);
    const finalized = await finalizeGenerativeBitmap({
      input,
      pack,
      materializedRefs: refs,
      grammar,
      brief,
      imageBytes: await solidPng(245, 248, 255),
      generator: {mode: 'agent-native', runtime: 'antigravity', model: 'image-generator'},
    });

    const packet = prepareAuditPacket(input, brief, finalized.receipt, '/tmp/candidate.png');
    expect(packet.requiredSubjects).toHaveLength(2);
    expect(packet.requiredRelations).toHaveLength(1);
    expect(packet.evidenceConstraints).toHaveLength(1);

    // Wrong candidate hash refuses
    expect(() =>
      prepareAuditPacket(input, brief, finalized.receipt, '/tmp/candidate.png', '0'.repeat(64)),
    ).toThrow('does not match any output hash');

    const auditor = {mode: 'agent-native' as const, runtime: 'antigravity', model: 'native-vision'};

    // Valid passing candidate audit
    const report = recordFidelityAudit(
      packet,
      {
        subjectChecks: [
          {id: 'library', present: true, legible: true},
          {id: 'profile', present: true, legible: true},
        ],
        relationChecks: [{id: 'selects', present: true, directionAccurate: true, labelAccurate: true}],
        textDefects: [],
        evidenceHonestyViolations: [],
        hallucinatedElements: [],
        visualQualityNotes: ['Crisp alignment and balanced whitespace.'],
        verdict: 'acceptable-candidate',
        summary: 'All required entities, relations, and missing capture-gap status rendered honestly.',
      },
      auditor,
    );
    expect(report.authority).toBe('candidate-audit-only');
    expect(report.metrics.requiredSubjectCoverage).toBe(1);
    expect(report.metrics.requiredRelationCoverage).toBe(1);
    expect(Object.isFrozen(report)).toBe(true);

    // Incomplete subject accounting refuses
    expect(() =>
      recordFidelityAudit(
        packet,
        {
          subjectChecks: [{id: 'library', present: true, legible: true}],
          relationChecks: [{id: 'selects', present: true, directionAccurate: true, labelAccurate: true}],
          textDefects: [],
          evidenceHonestyViolations: [],
          hallucinatedElements: [],
          visualQualityNotes: [],
          verdict: 'needs-revision',
          summary: 'Missing profile check.',
        },
        auditor,
      ),
    ).toThrow('missing required subject check');

    // Fail-closed: cannot mark acceptable-candidate if evidence honesty was violated!
    expect(() =>
      recordFidelityAudit(
        packet,
        {
          subjectChecks: [
            {id: 'library', present: true, legible: true},
            {id: 'profile', present: true, legible: true},
          ],
          relationChecks: [{id: 'selects', present: true, directionAccurate: true, labelAccurate: true}],
          textDefects: [],
          evidenceHonestyViolations: [{sourceRef: 'capture-gap', description: 'Drew green checkmark on missing gap'}],
          hallucinatedElements: [],
          visualQualityNotes: [],
          verdict: 'acceptable-candidate',
          summary: 'Tried to pass despite violation.',
        },
        auditor,
      ),
    ).toThrow('Fail-closed audit refusal');

    // Same violation with verdict 'needs-revision' is honestly recorded
    const revisionReport = recordFidelityAudit(
      packet,
      {
        subjectChecks: [
          {id: 'library', present: true, legible: true},
          {id: 'profile', present: true, legible: true},
        ],
        relationChecks: [{id: 'selects', present: true, directionAccurate: true, labelAccurate: true}],
        textDefects: [],
        evidenceHonestyViolations: [{sourceRef: 'capture-gap', description: 'Drew green checkmark on missing gap'}],
        hallucinatedElements: [],
        visualQualityNotes: [],
        verdict: 'needs-revision',
        summary: 'Must remove green checkmark from missing capture-gap.',
      },
      auditor,
    );
    expect(revisionReport.verdict).toBe('needs-revision');
    expect(revisionReport.metrics.evidenceHonestyViolationCount).toBe(1);
  });

  test('composeComparisonSheet stitches multi-style candidates and verifies receipt bindings', async () => {
    const index = buildGalleryIndex({figures: FIGURES, ids: FIGURES.map(f => f.id), bm25: BM25});
    const input = makeInput();

    const makeCandidate = async (
      presetName: string,
      label: string,
      venue: 'iclr' | 'cvpr',
      pattern: 'framework' | 'pipeline',
      refId: string,
      rgb: [number, number, number],
    ) => {
      const pack = queryGalleryFromFigure(index, input, {venues: [venue], patterns: [pattern], limit: 1});
      const refs: readonly MaterializedReference[] = pack.items.map(item => ({
        id: item.figure.id,
        rank: item.rank,
        imagePath: item.figure.image,
        absolutePath: `/tmp/${item.figure.image}`,
        mimeType: 'image/jpeg',
        byteLength: 1024,
        sha256: 'c'.repeat(64),
        attribution: item.attribution,
      }));
      const grammar = defineStyleGrammar(makeGrammar(label, refId, venue, pattern), pack);
      const brief = compileBitmapPrompt(input, pack, refs, grammar);
      const finalized = await finalizeGenerativeBitmap({
        input,
        pack,
        materializedRefs: refs,
        grammar,
        brief,
        imageBytes: await solidPng(...rgb),
        generator: {mode: 'agent-native', runtime: 'antigravity', model: 'image-generator'},
      });
      const packet = prepareAuditPacket(input, brief, finalized.receipt, `/tmp/${presetName}.png`);
      const audit = recordFidelityAudit(
        packet,
        {
          subjectChecks: [
            {id: 'library', present: true, legible: true},
            {id: 'profile', present: true, legible: true},
          ],
          relationChecks: [{id: 'selects', present: true, directionAccurate: true, labelAccurate: true}],
          textDefects: [],
          evidenceHonestyViolations: [],
          hallucinatedElements: [],
          visualQualityNotes: ['Clean contrast.'],
          verdict: 'acceptable-candidate',
          summary: 'Clean candidate.',
        },
        {mode: 'agent-native', runtime: 'antigravity', model: 'native-vision'},
      );
      return {presetName, label, png: finalized.png, receipt: finalized.receipt, audit};
    };

    const c1 = await makeCandidate('iclr-framework', 'ICLR Oral Framework', 'iclr', 'framework', 'iclr2026-0175', [239, 246, 255]);
    const c2 = await makeCandidate('cvpr-pipeline', 'CVPR Multi-Stage Pipeline', 'cvpr', 'pipeline', 'cvpr2025-0400', [236, 253, 245]);

    const sheet = await composeComparisonSheet([c1, c2], {title: 'Two-Style Architecture Comparison', tileWidth: 300});
    expect(sheet.width).toBeGreaterThan(600);
    expect(sheet.height).toBeGreaterThan(240);
    expect(sheet.receipt.kind).toBe('generative-comparison-sheet');
    expect(sheet.receipt.authority).toBe('candidate-comparison-only');
    expect(sheet.receipt.candidates).toHaveLength(2);
    expect(sheet.receipt.candidates[0]!.auditVerdict).toBe('acceptable-candidate');
    expect(sheet.preferredRaster.bytes.byteLength).toBeGreaterThan(0);

    // Fewer than 2 candidates refuses
    await expect(composeComparisonSheet([c1])).rejects.toThrow('between 2 and 6');

    // Duplicate preset names refuse
    await expect(composeComparisonSheet([c1, c1])).rejects.toThrow('Duplicate comparison presetName');
  }, 15_000);

  test('defineRenderGalleryProfile & createDispatchEnvelope support AR-Native default and Marlin Agent Core routing with zero credentials', () => {
    const profile = defineRenderGalleryProfile({
      moduleId: 'project-formation',
      marlin: {
        activeModel: 'gemini-pro',
        visionModelAlias: 'claude-sonnet',
        imageModelAlias: 'gpt-image',
        profile: 'render-lab',
      },
      presets: [
        {
          id: 'iclr-framework',
          label: 'ICLR Oral Framework',
          venues: ['iclr', 'neurips'],
          patterns: ['framework'],
          tiers: ['oral'],
          licenseFilter: 'cc-by-only',
          limit: 4,
        },
        {
          id: 'cvpr-pipeline',
          label: 'CVPR Pipeline',
          venues: ['cvpr'],
          patterns: ['pipeline'],
          limit: 4,
        },
      ],
    });

    // Defaults to ar-native & requireAudit: true
    expect(profile.runtimeMode).toBe('ar-native');
    expect(profile.requireAudit).toBe(true);
    expect(Object.isFrozen(profile)).toBe(true);

    // Strict schema refuses API keys or unknown secret fields
    expect(() =>
      defineRenderGalleryProfile({
        moduleId: 'bad-profile',
        apiKey: 'sk-should-never-be-here',
        presets: [{id: 'p1', label: 'P1'}],
      }),
    ).toThrow();

    const index = buildGalleryIndex({figures: FIGURES, ids: FIGURES.map(f => f.id), bm25: BM25});
    const input = makeInput();
    const queryOpts = presetToGalleryQueryOptions(profile.presets[0]!);
    const pack = queryGalleryFromFigure(index, input, queryOpts);
    const refs: readonly MaterializedReference[] = pack.items.map(item => ({
      id: item.figure.id,
      rank: item.rank,
      imagePath: item.figure.image,
      absolutePath: `/tmp/${item.figure.image}`,
      mimeType: 'image/jpeg',
      byteLength: 512,
      sha256: 'd'.repeat(64),
      attribution: item.attribution,
    }));
    const packet = prepareInductionPacket(input, pack, refs);

    // Layer 1: AR-native default envelope
    const arEnvelope = createDispatchEnvelope(profile, 'iclr-framework', {stage: 'induce-style', packet});
    expect(arEnvelope.protocol).toBe('de.render.dispatch.v1');
    expect(arEnvelope.runtimeMode).toBe('ar-native');
    expect(arEnvelope.routeHint.target).toBe('host-agent-native');
    expect(arEnvelope.routeHint.modelAlias).toBeUndefined();

    // Layer 2: Marlin Agent Core dispatch routes vision vs image alias cleanly
    const marlinVision = createDispatchEnvelope(
      profile,
      'iclr-framework',
      {stage: 'induce-style', packet},
      'marlin-agent-core',
    );
    expect(marlinVision.runtimeMode).toBe('marlin-agent-core');
    expect(marlinVision.routeHint.target).toBe('marlin-agent-core');
    expect(marlinVision.routeHint.modelAlias).toBe('claude-sonnet');
    expect(marlinVision.routeHint.marlinProfile).toBe('render-lab');

    const grammar = defineStyleGrammar(makeGrammar('ICLR Framework', 'iclr2026-0175', 'iclr', 'framework'), pack);
    const brief = compileBitmapPrompt(input, pack, refs, grammar);
    const marlinImage = createDispatchEnvelope(
      profile,
      'iclr-framework',
      {stage: 'generate-bitmap', brief},
      'marlin-agent-core',
    );
    expect(marlinImage.routeHint.modelAlias).toBe('gpt-image');
  });

  test('evaluateGalleryCoverage & scanQuintModelsGalleryCoverage emit progressive LLM prompts for undeclared or missing figures', () => {
    const report = evaluateGalleryCoverage(
      [
        {
          identity: 'engineering.consensus.bft-quorum-lock',
          domain: 'engineering',
          subdomain: 'consensus',
          caseDir: 'engineering/consensus/bft-quorum-lock',
          title: 'BFT Quorum Lock',
          galleryProfile: {
            id: 'iclr-framework',
            label: 'ICLR Framework',
            venues: ['iclr', 'neurips'],
            patterns: ['architecture', 'framework'],
          },
          targetImage: 'figure.png',
        },
        {
          identity: 'engineering.gc.tricolor-write-barrier',
          domain: 'engineering',
          subdomain: 'gc',
          caseDir: 'engineering/gc/tricolor-write-barrier',
          title: 'Tricolor Write Barrier',
        },
        {
          identity: 'threat.identity.oauth-token-lifecycle',
          domain: 'threat',
          subdomain: 'identity',
          caseDir: 'threat/identity/oauth-token-lifecycle',
          galleryProfile: {
            id: 'neurips-conceptual',
            label: 'NeurIPS Conceptual',
            venues: ['neurips'],
            patterns: ['conceptual'],
          },
        },
      ],
      {imageExists: caseDir => caseDir.endsWith('oauth-token-lifecycle')},
    );

    expect(report.total).toBe(3);
    expect(report.present).toBe(1);
    expect(report.missingImage).toBe(1);
    expect(report.undeclaredProfile).toBe(1);
    expect(Object.isFrozen(report)).toBe(true);

    const bft = report.obligations.find(o => o.identity.includes('bft-quorum-lock'))!;
    expect(bft.status).toBe('missing-image');
    expect(bft.progressivePrompt).toContain('iclr-framework');
    expect(bft.progressivePrompt).toContain('figure.png');

    const gc = report.obligations.find(o => o.identity.includes('tricolor-write-barrier'))!;
    expect(gc.status).toBe('undeclared-gallery-profile');
    expect(gc.suggestedPreset.id).toBe('cvpr-pipeline');
    expect(gc.schemeDeclarationSnippet).toContain('gallery-profile:');
    expect(gc.progressivePrompt).toContain('Step 1:');

    // Multi-artifact module / directory / project scope support with open renderKind
    const projectReport = evaluateGalleryCoverage(
      [
        {
          identity: 'render-package',
          scopeKind: 'project',
          subjectPath: 'packages/render',
          title: 'Deterministic Engineering Render',
          galleryProfile: {
            id: 'iclr-framework',
            label: 'ICLR Framework',
            venues: ['iclr', 'neurips'],
            patterns: ['architecture', 'framework'],
          },
          artifacts: [
            {id: 'dir-map', renderKind: 'directory-structure-map', targetImage: 'docs/dir-map.png'},
            {id: 'flow', renderKind: 'two-layer-dispatch-flow', targetImage: 'docs/flow.png'},
          ],
        },
      ],
      {imageExists: (_p, img) => img === 'docs/dir-map.png'},
    );
    expect(projectReport.obligations[0]!.scopeKind).toBe('project');
    expect(projectReport.obligations[0]!.status).toBe('missing-image');
    expect(projectReport.obligations[0]!.artifacts).toHaveLength(2);
    expect(projectReport.obligations[0]!.progressivePrompt).toContain('docs/flow.png');

    // Scan real repository library/ modules AND packages/quint-models/ cases
    const realLibraryRoot = new URL('../../../library', import.meta.url).pathname;
    const moduleScan = scanDirectoryModulesRenderCoverage(realLibraryRoot);
    expect(moduleScan.total).toBeGreaterThan(5);
    expect(moduleScan.obligations.every(o => o.scopeKind === 'module')).toBe(true);

    const realRoot = new URL('../../quint-models', import.meta.url).pathname;
    const liveScan = scanQuintModelsGalleryCoverage(realRoot);
    expect(liveScan.total).toBeGreaterThan(20);
    const liveBft = liveScan.obligations.find(o => o.identity === 'engineering.consensus.bft-quorum-lock');
    expect(liveBft).toBeDefined();
    expect(liveBft!.declaredPresetId).toBe('iclr-framework');
    expect(liveBft!.status).toBe('present');
    expect(liveBft!.artifacts[0]!.present).toBe(true);

    // Strict ScopeImageProfile enforcement flags images without valid figure.profile.json as 'unprofiled-image'
    const strictReport = evaluateGalleryCoverage(
      [
        {
          identity: 'engineering.defense.unprofiled-case',
          scopeKind: 'case',
          subjectPath: 'engineering/defense/unprofiled-case',
          galleryProfile: {
            id: 'iclr-framework',
            label: 'ICLR Framework',
            venues: ['iclr'],
            patterns: ['framework'],
          },
          targetImage: 'figure.png',
        },
        {
          identity: 'engineering.defense.profiled-case',
          scopeKind: 'case',
          subjectPath: 'engineering/defense/profiled-case',
          galleryProfile: {
            id: 'iclr-framework',
            label: 'ICLR Framework',
            venues: ['iclr'],
            patterns: ['framework'],
          },
          targetImage: 'figure.png',
          scopeImageProfileBound: true,
        },
      ],
      {
        requireImageProfile: true,
        imageExists: () => true,
        profileExists: subjectPath => subjectPath.endsWith('/profiled-case'),
      },
    );
    expect(strictReport.present).toBe(1);
    expect(strictReport.unprofiledImage).toBe(1);
    const unprofiled = strictReport.obligations.find(o => o.identity.includes('unprofiled-case'))!;
    expect(unprofiled.status).toBe('unprofiled-image');
    expect(unprofiled.artifacts[0]!.profileFile).toBe('figure.profile.json');
    expect(unprofiled.artifacts[0]!.profileValid).toBe(false);
    expect(unprofiled.progressivePrompt).toContain('figure.profile.json');
    expect(unprofiled.progressivePrompt).toContain('interface.ss Scope');
  });
});
