// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {execFileSync} from 'node:child_process';
import {existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {describe, expect, test} from 'bun:test';
import {defineDesign, type FigureInput} from '../src';
import {
  buildGalleryIndex,
  classifyFigureLicense,
  loadGalleryFromDir,
  materializeReferenceImages,
  queryGallery,
  queryGalleryFromFigure,
  syncGalleryIndex,
  type GalleryBm25,
  type GalleryFigure,
} from '../src/gallery';

const SAMPLE_FIGURES: readonly GalleryFigure[] = [
  {
    id: 'neurips2025-101',
    venue: 'neurips',
    year: 2025,
    title: 'Multi-Agent Formal Verification Pipeline with Closed-Loop Feedback',
    authors: ['Alice Smith', 'Bob Chen'],
    pattern: 'pipeline',
    image: 'images/neurips/final/neurips2025-101.jpg',
    paper: 'https://openreview.net/forum?id=neurips2025-101',
    pdf_source: 'https://openreview.net/pdf?id=neurips2025-101',
    w: 1400,
    h: 620,
    score: 88.5,
    tier: 'oral',
    award: 'best',
  },
  {
    id: 'iclr2026-202',
    venue: 'iclr',
    year: 2026,
    title: 'Modular Architecture for Deterministic Software Boundary Defense',
    authors: ['Carol Lee'],
    pattern: 'architecture',
    image: 'images/iclr/final/iclr2026-202.jpg',
    paper: 'https://openreview.net/forum?id=iclr2026-202',
    pdf_source: 'https://openreview.net/pdf?id=iclr2026-202',
    w: 1200,
    h: 700,
    score: 81.2,
    tier: 'spotlight',
  },
  {
    id: 'aaai2024-303',
    venue: 'aaai',
    year: 2024,
    title: 'Hierarchical Security Confinement Framework for Agent Workflows',
    authors: ['Dan Wu'],
    pattern: 'framework',
    image: 'images/aaai/final/aaai2024-303.jpg',
    paper: 'https://ojs.aaai.org/index.php/AAAI/article/view/303',
    pdf_source: 'https://ojs.aaai.org/index.php/AAAI/article/view/303/pdf',
    w: 1000,
    h: 950,
    score: 79.0,
  },
  {
    id: 'cvpr2025-404',
    venue: 'cvpr',
    year: 2025,
    title: 'Conceptual Dual-Branch Visual Reasoning over 3D Scenes',
    authors: ['Eve Park'],
    pattern: 'conceptual',
    image: 'images/cvpr/final/cvpr2025-404.jpg',
    paper: 'https://openaccess.thecvf.com/content/CVPR2025/html/404.html',
    pdf_source: 'https://arxiv.org/pdf/2503.00404',
    w: 700,
    h: 1100,
    score: null,
  },
];

const SAMPLE_IDS = SAMPLE_FIGURES.map(f => f.id);

const SAMPLE_BM25: GalleryBm25 = {
  idf: {verification: 2.1, pipeline: 1.5, architecture: 1.4, security: 1.8},
  avgdl: 12,
  k1: 1.5,
  b: 0.75,
  docs: [
    ['multi-agent', 'formal', 'verification', 'pipeline', 'closed-loop', 'feedback', 'evidence', 'audit'],
    ['modular', 'architecture', 'deterministic', 'software', 'boundary', 'defense', 'library', 'profile'],
    ['hierarchical', 'security', 'confinement', 'framework', 'agent', 'workflow', 'policy', 'multi-stage'],
    ['conceptual', 'dual-branch', 'visual', 'reasoning', '3d', 'scenes', 'diffusion', 'vision-language'],
  ],
};

function sampleFigureInput(purpose: 'architecture' | 'workflow' = 'architecture'): FigureInput {
  return {
    view: {
      source: 'views/sample.d2',
      title: 'Deterministic Software Boundary Architecture',
      purpose,
      kind: purpose === 'workflow' ? 'verification-pipeline' : 'boundary-map',
      question: {ref: 'ownership', text: 'How does the library enforce deterministic software boundary defense?'},
      basis: {captureRef: 'sample-capture', modelRefs: [], obligationRefs: [], evidenceRefs: []},
    },
    width: 1100,
    language: 'en',
    sources: {'views/sample.d2': 'Library -> Profile'},
    references: {source: 'views/sample.d2'},
    questions: [
      {ref: 'ownership', text: 'How does the library enforce deterministic software boundary defense?', focusRefs: ['source']},
    ],
    design: defineDesign({
      audience: 'Systems architects',
      medium: 'README overview',
      message: 'Modular architecture binds library definitions to software boundary defense.',
      questionRefs: ['ownership'],
      requiredSubjects: ['library', 'profile'],
      requiredRelations: ['selects'],
      focalSubjects: ['library'],
    }),
    model: {
      subjects: [
        {id: 'library', type: 'rectangle', label: 'Deterministic Library'},
        {id: 'profile', type: 'rectangle', label: 'Defense Profile'},
      ],
      relations: [{id: 'selects', src: 'profile', dst: 'library', label: 'selects boundary'}],
    },
  };
}

describe('Gallery Reference Library (P0)', () => {
  test('validates index alignment, uniqueness, and rejects path traversal', () => {
    const index = buildGalleryIndex({figures: SAMPLE_FIGURES, ids: SAMPLE_IDS, bm25: SAMPLE_BM25});
    expect(index.provenance.figureCount).toBe(4);
    expect(Object.isFrozen(index)).toBe(true);
    expect(Object.isFrozen(index.figures)).toBe(true);

    // Mismatched ids length
    expect(() =>
      buildGalleryIndex({figures: SAMPLE_FIGURES, ids: SAMPLE_IDS.slice(0, 3), bm25: SAMPLE_BM25}),
    ).toThrow('row count mismatch');

    // Misaligned id ordering
    expect(() =>
      buildGalleryIndex({
        figures: SAMPLE_FIGURES,
        ids: [...SAMPLE_IDS].reverse(),
        bm25: SAMPLE_BM25,
      }),
    ).toThrow('alignment mismatch');

    // Path traversal in image field
    expect(() =>
      buildGalleryIndex({
        figures: [{...SAMPLE_FIGURES[0]!, image: '../secrets/escape.jpg'}, ...SAMPLE_FIGURES.slice(1)],
        ids: SAMPLE_IDS,
        bm25: SAMPLE_BM25,
      }),
    ).toThrow();
  });

  test('classifies figure licenses accurately and respects licenseFilter', () => {
    expect(classifyFigureLicense(SAMPLE_FIGURES[0]!)).toBe('cc-by-4.0');
    expect(classifyFigureLicense(SAMPLE_FIGURES[1]!)).toBe('cc-by-4.0');
    expect(classifyFigureLicense(SAMPLE_FIGURES[2]!)).toBe('fair-use-only'); // AAAI
    expect(classifyFigureLicense(SAMPLE_FIGURES[3]!)).toBe('arxiv-check-required'); // arXiv pdf_source

    const index = buildGalleryIndex({figures: SAMPLE_FIGURES, ids: SAMPLE_IDS, bm25: SAMPLE_BM25});

    const allPack = queryGallery(index, {text: 'security confinement agent framework', licenseFilter: 'all'});
    expect(allPack.items[0]!.figure.id).toBe('aaai2024-303');
    expect(allPack.items[0]!.attribution.licenseClassification).toBe('fair-use-only');
    expect(allPack.candidateCount).toBe(4);

    const ccByPack = queryGallery(index, {text: 'security confinement agent framework', licenseFilter: 'cc-by-only'});
    expect(ccByPack.candidateCount).toBe(2);
    expect(ccByPack.items.every(item => item.attribution.licenseClassification === 'cc-by-4.0')).toBe(true);
    expect(ccByPack.items.some(item => item.figure.id === 'aaai2024-303')).toBe(false);
    expect(ccByPack.items.some(item => item.figure.id === 'cvpr2025-404')).toBe(false);
  });

  test('supports multi-axis filtering, CLIP score fusion, and deterministic freezing', () => {
    const index = buildGalleryIndex({figures: SAMPLE_FIGURES, ids: SAMPLE_IDS, bm25: SAMPLE_BM25});

    // Venue + tier + awardsOnly
    const awardsPack = queryGallery(index, {
      text: '',
      venues: ['neurips', 'iclr'],
      awardsOnly: true,
    });
    expect(awardsPack.items.map(i => i.figure.id)).toEqual(['neurips2025-101']);

    // Aspect ratio filter
    const portraitPack = queryGallery(index, {text: '', aspectRatio: 'portrait'});
    expect(portraitPack.items.map(i => i.figure.id)).toEqual(['cvpr2025-404']);

    // Optional CLIP image/text score fusion boosts visual match deterministically
    const clipA = queryGallery(index, {
      text: 'verification',
      imageScores: [0.15, 0.2, 0.1, 0.52],
      textScores: [0.2, 0.15, 0.1, 0.48],
    });
    const clipB = queryGallery(index, {
      text: 'verification',
      imageScores: [0.15, 0.2, 0.1, 0.52],
      textScores: [0.2, 0.15, 0.1, 0.48],
    });
    expect(clipA.packSHA256).toBe(clipB.packSHA256);
    expect(Object.isFrozen(clipA)).toBe(true);
    expect(Object.isFrozen(clipA.items[0])).toBe(true);

    // Wrong embedding vector length refuses
    expect(() => queryGallery(index, {text: 'verification', imageScores: [0.1, 0.2]})).toThrow('length mismatch');
  });

  test('bridges FigureInput + Design into a bound ReferencePack', () => {
    const index = buildGalleryIndex({figures: SAMPLE_FIGURES, ids: SAMPLE_IDS, bm25: SAMPLE_BM25});

    const archPack = queryGalleryFromFigure(index, sampleFigureInput('architecture'), {limit: 4});
    expect(archPack.inputBindingSHA256).toBeDefined();
    expect(archPack.query.patterns).toEqual(['architecture', 'framework']);
    expect(archPack.items[0]!.figure.id).toBe('iclr2026-202');

    const workflowPack = queryGalleryFromFigure(index, sampleFigureInput('workflow'), {
      extraKeywords: ['closed-loop', 'formal', 'verification', 'pipeline'],
      limit: 4,
    });
    expect(workflowPack.query.patterns).toEqual(['pipeline', 'framework']);
    expect(workflowPack.items[0]!.figure.id).toBe('neurips2025-101');
    expect(workflowPack.inputBindingSHA256).not.toBe(archPack.inputBindingSHA256);
  });

  test('sparse-git sync checks out index only and lazily materializes selected images', async () => {
    const tmpRoot = mkdtempSync(path.join(os.tmpdir(), 'de-gallery-test-'));
    try {
      const upstreamDir = path.join(tmpRoot, 'upstream');
      const cacheDir = path.join(tmpRoot, 'cache');
      mkdirSync(path.join(upstreamDir, 'forge/data'), {recursive: true});
      mkdirSync(path.join(upstreamDir, 'images/neurips/final'), {recursive: true});
      mkdirSync(path.join(upstreamDir, 'images/iclr/final'), {recursive: true});
      mkdirSync(path.join(upstreamDir, 'images/aaai/final'), {recursive: true});
      mkdirSync(path.join(upstreamDir, 'images/cvpr/final'), {recursive: true});

      writeFileSync(path.join(upstreamDir, 'forge/data/figures.json'), JSON.stringify(SAMPLE_FIGURES));
      writeFileSync(path.join(upstreamDir, 'forge/data/ids.json'), JSON.stringify(SAMPLE_IDS));
      writeFileSync(path.join(upstreamDir, 'forge/data/bm25.json'), JSON.stringify(SAMPLE_BM25));
      writeFileSync(path.join(upstreamDir, 'LICENSE'), 'MIT License');
      writeFileSync(path.join(upstreamDir, 'IMAGES_POLICY.md'), 'Images Policy');

      // Write dummy JPEG payloads for all 4 figures in upstream
      for (const fig of SAMPLE_FIGURES) {
        writeFileSync(path.join(upstreamDir, fig.image), Buffer.from(`fake-jpeg:${fig.id}`));
      }

      const gitEnv: NodeJS.ProcessEnv = {
        ...process.env,
        GIT_AUTHOR_NAME: 'Test',
        GIT_AUTHOR_EMAIL: 'test@example.com',
        GIT_COMMITTER_NAME: 'Test',
        GIT_COMMITTER_EMAIL: 'test@example.com',
      };
      for (const k of [
        'GIT_DIR',
        'GIT_WORK_TREE',
        'GIT_INDEX_FILE',
        'GIT_COMMON_DIR',
        'GIT_OBJECT_DIRECTORY',
        'GIT_ALTERNATE_OBJECT_DIRECTORIES',
        'GIT_PREFIX',
        'GIT_SUPER_PREFIX',
      ]) {
        delete gitEnv[k];
      }
      const git = (cwd: string, args: string[]) =>
        execFileSync('git', args, {
          cwd,
          encoding: 'utf8',
          env: gitEnv,
        }).trim();

      git(upstreamDir, ['init', '-q']);
      git(upstreamDir, ['add', '.']);
      git(upstreamDir, ['commit', '-q', '-m', 'init fixture gallery']);
      const pinnedCommit = git(upstreamDir, ['rev-parse', 'HEAD']);

      // 1. Initial sparse sync pulls ONLY index files, NOT images/
      const firstSync = await syncGalleryIndex({
        targetDir: cacheDir,
        repoUrl: upstreamDir,
        commit: pinnedCommit,
        partialClone: false,
      });
      expect(firstSync.reused).toBe(false);
      expect(firstSync.commit).toBe(pinnedCommit);
      expect(existsSync(path.join(cacheDir, 'forge/data/figures.json'))).toBe(true);
      expect(existsSync(path.join(cacheDir, 'images/iclr/final/iclr2026-202.jpg'))).toBe(false);

      // 2. Repeated sync at same commit reuses cache without network/fetch
      const secondSync = await syncGalleryIndex({
        targetDir: cacheDir,
        repoUrl: upstreamDir,
        commit: pinnedCommit,
        partialClone: false,
      });
      expect(secondSync.reused).toBe(true);

      // 3. Load index with commit verification
      const loaded = await loadGalleryFromDir(cacheDir, {expectedCommit: pinnedCommit, repoUrl: upstreamDir});
      expect(loaded.provenance.commit).toBe(pinnedCommit);
      expect(loaded.provenance.figureCount).toBe(4);

      // Wrong expectedCommit must refuse
      await expect(
        loadGalleryFromDir(cacheDir, {expectedCommit: '0'.repeat(40)}),
      ).rejects.toThrow('commit mismatch');

      // 4. Query top 1 figure and lazily materialize ONLY that image
      const pack = queryGalleryFromFigure(loaded, sampleFigureInput('architecture'), {limit: 1});
      expect(pack.items).toHaveLength(1);
      expect(pack.items[0]!.figure.id).toBe('iclr2026-202');

      const materialized = await materializeReferenceImages(cacheDir, pack);
      expect(materialized).toHaveLength(1);
      expect(materialized[0]!.id).toBe('iclr2026-202');
      expect(materialized[0]!.mimeType).toBe('image/jpeg');
      expect(materialized[0]!.byteLength).toBeGreaterThan(0);
      expect(existsSync(materialized[0]!.absolutePath)).toBe(true);

      // Other images remain unmaterialized!
      expect(existsSync(path.join(cacheDir, 'images/neurips/final/neurips2025-101.jpg'))).toBe(false);
      expect(existsSync(path.join(cacheDir, 'images/aaai/final/aaai2024-303.jpg'))).toBe(false);
    } finally {
      rmSync(tmpRoot, {recursive: true, force: true});
    }
  });
});
