// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {readFileSync} from 'node:fs';
import path from 'node:path';
import {compileFigureSource} from '../src';
import {
  DEFAULT_GALLERY_SOURCE,
  loadGalleryFromDir,
  materializeReferenceImages,
  queryGalleryFromFigure,
  syncGalleryIndex,
  type FigureGalleryQueryOptions,
} from '../src/gallery';

const REPO_ROOT = path.resolve(import.meta.dir, '../../..');
const GALLERY_CACHE_DIR = path.join(REPO_ROOT, '.cache/figure-gallery');
const VIEW_PATH = 'docs/90-99-views/90-architecture-views/90.138-library-design-taste-choices.d2';

async function main(): Promise<void> {
  const sync = await syncGalleryIndex({
    targetDir: GALLERY_CACHE_DIR,
    repoUrl: DEFAULT_GALLERY_SOURCE.repoUrl,
    commit: DEFAULT_GALLERY_SOURCE.commit,
  });
  console.log(
    `[gallery] synced ${sync.commit.slice(0, 12)} (${sync.reused ? 'cached' : 'fresh sparse clone'}) -> ${sync.galleryDir}`,
  );

  const index = await loadGalleryFromDir(sync.galleryDir, {
    expectedCommit: DEFAULT_GALLERY_SOURCE.commit,
    repoUrl: DEFAULT_GALLERY_SOURCE.repoUrl,
  });
  console.log(`[gallery] indexed ${index.provenance.figureCount} top-conference figures (sha256=${index.provenance.indexSHA256.slice(0, 12)})`);

  const viewText = readFileSync(path.join(REPO_ROOT, VIEW_PATH), 'utf8');
  const sources: Record<string, string> = {[VIEW_PATH]: viewText};
  const refMatches = [...viewText.matchAll(/"([^"\n]+\.(?:sysml|ss|ts|org|d2))"/g)].map(m => m[1]!);
  for (const rel of new Set(refMatches)) {
    const abs = path.join(REPO_ROOT, rel);
    try {
      sources[rel] = readFileSync(abs, 'utf8');
    } catch {
      // Optional non-file string match ignored; compileFigureSource checks required references.
    }
  }

  const figureInput = await compileFigureSource(sources, VIEW_PATH);

  const presets: readonly {readonly name: string; readonly options: FigureGalleryQueryOptions}[] = [
    {
      name: 'ICLR/NeurIPS Oral Framework (CC-BY only)',
      options: {
        venues: ['iclr', 'neurips'],
        tiers: ['oral', 'spotlight'],
        patterns: ['framework', 'architecture'],
        licenseFilter: 'cc-by-only',
        aspectRatio: 'landscape',
        limit: 4,
      },
    },
    {
      name: 'CVPR/ICML Multi-Stage Pipeline',
      options: {
        venues: ['cvpr', 'icml'],
        patterns: ['pipeline', 'architecture'],
        extraKeywords: ['multi-stage', 'verification', 'modular'],
        limit: 4,
      },
    },
    {
      name: 'NeurIPS/ACL Conceptual Overview',
      options: {
        venues: ['neurips', 'acl'],
        patterns: ['conceptual', 'teaser'],
        limit: 4,
      },
    },
  ];

  for (const preset of presets) {
    const pack = queryGalleryFromFigure(index, figureInput, preset.options);
    console.log(`\n=== ${preset.name} (candidates=${pack.candidateCount}, pack=${pack.packSHA256.slice(0, 12)}) ===`);
    for (const item of pack.items) {
      console.log(
        `  #${item.rank} [${item.figure.venue.toUpperCase()} ${item.figure.year}${item.figure.tier ? ' ' + item.figure.tier : ''}${item.figure.award ? ' ' + item.figure.award : ''}] ` +
          `pattern=${item.figure.pattern} score=${item.score} license=${item.attribution.licenseClassification} ` +
          `(${item.figure.w}x${item.figure.h}) :: ${item.figure.id} — ${item.figure.title}`,
      );
    }
    if (preset === presets[0] && pack.items.length > 0) {
      const materialized = await materializeReferenceImages(sync.galleryDir, pack);
      console.log(
        `  -> lazily materialized ${materialized.length} reference image(s): ` +
          materialized.map(m => `${m.id} (${(m.byteLength / 1024).toFixed(1)} KiB)`).join(', '),
      );
    }
  }
}

if (import.meta.main) {
  await main();
}
