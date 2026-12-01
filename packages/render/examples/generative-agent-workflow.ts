// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import {compileFigureSource} from '../src';
import {
  loadGalleryFromDir,
  materializeReferenceImages,
  queryGalleryFromFigure,
  syncGalleryIndex,
} from '../src/gallery';
import {
  compileBitmapPrompt,
  composeComparisonSheet,
  createDispatchEnvelope,
  defineRenderGalleryProfile,
  defineStyleGrammar,
  finalizeGenerativeBitmap,
  prepareAuditPacket,
  prepareInductionPacket,
  presetToGalleryQueryOptions,
  recordFidelityAudit,
  saveStyleGrammar,
  type ComparisonCandidate,
  type FidelityAuditReport,
  type GenerativeReceipt,
  type RuntimeMode,
} from '../src/generative';

const REPO_ROOT = path.resolve(import.meta.dir, '../../..');
const GALLERY_DIR = path.join(REPO_ROOT, '.cache/figure-gallery');
const DEMO_ROOT = path.join(REPO_ROOT, '.cache/render/generative-demo');
const GRAMMAR_CACHE_DIR = path.join(REPO_ROOT, '.cache/render/style-grammars');
const VIEW_PATH = 'docs/90-99-views/90-architecture-views/90.138-library-design-taste-choices.d2';

/**
 * Example mechanism-level RenderGalleryProfile (mirrors what a DE Scheme interface.ss
 * projects for a mechanism). Defaults to AR-native execution; Marlin routes are aliases only.
 */
const DEMO_PROFILE = defineRenderGalleryProfile({
  moduleId: 'library-design-taste-choices',
  runtimeMode: 'ar-native',
  marlin: {
    activeModel: 'gemini-pro',
    visionModelAlias: 'claude-sonnet',
    imageModelAlias: 'gpt-image',
    profile: 'render-gallery',
  },
  presets: [
    {
      id: 'iclr-framework',
      label: 'ICLR / NeurIPS Oral Framework',
      venues: ['iclr', 'neurips'],
      tiers: ['oral', 'spotlight'],
      patterns: ['framework', 'architecture'],
      licenseFilter: 'cc-by-only',
      aspectRatio: 'landscape',
      limit: 4,
    },
    {
      id: 'cvpr-pipeline',
      label: 'CVPR / ICML Multi-Stage Pipeline',
      venues: ['cvpr', 'icml'],
      patterns: ['pipeline', 'architecture'],
      extraKeywords: ['multi-stage', 'verification', 'modular'],
      aspectRatio: 'landscape',
      limit: 4,
    },
    {
      id: 'neurips-conceptual',
      label: 'NeurIPS / ACL Conceptual Overview',
      venues: ['neurips', 'acl'],
      patterns: ['conceptual', 'teaser'],
      limit: 4,
    },
  ],
});

async function loadFigureInput() {
  const viewText = readFileSync(path.join(REPO_ROOT, VIEW_PATH), 'utf8');
  const sources: Record<string, string> = {[VIEW_PATH]: viewText};
  for (const rel of new Set([...viewText.matchAll(/"([^"\n]+\.(?:sysml|ss|ts|org|d2))"/g)].map(m => m[1]!))) {
    try {
      sources[rel] = readFileSync(path.join(REPO_ROOT, rel), 'utf8');
    } catch {
      // Optional non-file match ignored.
    }
  }
  return await compileFigureSource(sources, VIEW_PATH);
}

async function loadPresetContext(presetId: string) {
  const preset = DEMO_PROFILE.presets.find(p => p.id === presetId);
  if (!preset) {
    throw new Error(`Unknown preset "${presetId}". Available: ${DEMO_PROFILE.presets.map(p => p.id).join(', ')}`);
  }
  const sync = await syncGalleryIndex({
    targetDir: GALLERY_DIR,
    repoUrl: DEMO_PROFILE.gallerySource.repoUrl,
    commit: DEMO_PROFILE.gallerySource.commit,
  });
  const index = await loadGalleryFromDir(sync.galleryDir, {
    expectedCommit: DEMO_PROFILE.gallerySource.commit,
    repoUrl: DEMO_PROFILE.gallerySource.repoUrl,
  });
  const input = await loadFigureInput();
  const pack = queryGalleryFromFigure(index, input, presetToGalleryQueryOptions(preset));
  const materializedRefs = await materializeReferenceImages(sync.galleryDir, pack);
  const outDir = path.join(DEMO_ROOT, preset.id);
  mkdirSync(outDir, {recursive: true});
  return {preset, input, pack, materializedRefs, outDir};
}

async function main(): Promise<void> {
  const [command, arg1 = 'iclr-framework', arg2] = process.argv.slice(2);
  if (
    !command ||
    !['prepare', 'compile', 'finalize', 'audit-prepare', 'audit-record', 'compare'].includes(command)
  ) {
    console.error(
      'Usage: bun packages/render/examples/generative-agent-workflow.ts ' +
        '<prepare|compile|finalize|audit-prepare|audit-record|compare> <preset|presets...> [arg2]',
    );
    process.exit(1);
  }

  if (command === 'compare') {
    const presetIds = process.argv.slice(3);
    const chosen = presetIds.length >= 2 ? presetIds : ['iclr-framework', 'cvpr-pipeline'];
    const candidates: ComparisonCandidate[] = chosen.map(id => {
      const preset = DEMO_PROFILE.presets.find(p => p.id === id);
      if (!preset) throw new Error(`Unknown preset: ${id}`);
      const dir = path.join(DEMO_ROOT, id);
      const png = new Uint8Array(readFileSync(path.join(dir, 'candidate.png')));
      const receipt = JSON.parse(readFileSync(path.join(dir, 'receipt.json'), 'utf8')) as GenerativeReceipt;
      const auditPath = path.join(dir, 'audit-report.json');
      const audit = existsSync(auditPath)
        ? (JSON.parse(readFileSync(auditPath, 'utf8')) as FidelityAuditReport)
        : undefined;
      return {presetName: id, label: preset.label, png, receipt, ...(audit ? {audit} : {})};
    });

    const sheet = await composeComparisonSheet(candidates, {
      title: 'Library / Profile / Scenario — Top-Conf Gallery Style Comparison',
      tileWidth: 760,
    });
    const pngPath = path.join(DEMO_ROOT, 'comparison-sheet.png');
    const webpPath = path.join(DEMO_ROOT, 'comparison-sheet.webp');
    const receiptPath = path.join(DEMO_ROOT, 'comparison-receipt.json');
    writeFileSync(pngPath, sheet.png);
    if (sheet.webp) writeFileSync(webpPath, sheet.webp);
    writeFileSync(receiptPath, JSON.stringify(sheet.receipt, null, 2) + '\n', 'utf8');
    console.log(
      `[compare] ${sheet.width}x${sheet.height} (${candidates.length} presets) | png=${(sheet.png.byteLength / 1024).toFixed(1)} KiB | webp=${sheet.webp ? (sheet.webp.byteLength / 1024).toFixed(1) + ' KiB' : 'disabled'} -> ${pngPath}`,
    );
    return;
  }

  const runtimeModeOverride: RuntimeMode | undefined =
    process.env.DE_RENDER_RUNTIME === 'marlin-agent-core'
      ? 'marlin-agent-core'
      : process.env.DE_RENDER_RUNTIME === 'ar-native'
        ? 'ar-native'
        : undefined;

  const {preset, input, pack, materializedRefs, outDir} = await loadPresetContext(arg1);

  if (command === 'prepare') {
    const packet = prepareInductionPacket(input, pack, materializedRefs);
    const envelope = createDispatchEnvelope(
      DEMO_PROFILE,
      preset.id,
      {stage: 'induce-style', packet},
      runtimeModeOverride,
    );
    const packetPath = path.join(outDir, 'induction-packet.json');
    const envPath = path.join(outDir, 'dispatch-induce.json');
    writeFileSync(packetPath, JSON.stringify(packet, null, 2) + '\n', 'utf8');
    writeFileSync(envPath, JSON.stringify(envelope, null, 2) + '\n', 'utf8');
    console.log(`[prepare] wrote ${packetPath} (runtime=${envelope.runtimeMode})`);
    for (const ref of packet.references) {
      console.log(`  - ${ref.id} [${ref.venue.toUpperCase()} ${ref.year}] -> ${ref.absolutePath}`);
    }
    return;
  }

  const grammarPath = path.join(outDir, 'style-grammar.json');
  const rawGrammar = JSON.parse(readFileSync(grammarPath, 'utf8')) as unknown;
  const {grammarSHA256: _ignored, ...rawInput} = (
    rawGrammar && typeof rawGrammar === 'object' ? rawGrammar : {}
  ) as Record<string, unknown>;
  const grammar = defineStyleGrammar(rawInput, pack);

  if (command === 'compile') {
    const cachedPath = saveStyleGrammar(GRAMMAR_CACHE_DIR, `${preset.id}-${pack.packSHA256.slice(0, 12)}`, grammar);
    const brief = compileBitmapPrompt(input, pack, materializedRefs, grammar);
    const envelope = createDispatchEnvelope(
      DEMO_PROFILE,
      preset.id,
      {stage: 'generate-bitmap', brief},
      runtimeModeOverride,
    );
    const briefPath = path.join(outDir, 'render-brief.json');
    const envPath = path.join(outDir, 'dispatch-generate.json');
    writeFileSync(briefPath, JSON.stringify(brief, null, 2) + '\n', 'utf8');
    writeFileSync(envPath, JSON.stringify(envelope, null, 2) + '\n', 'utf8');
    console.log(`[compile] cached StyleGrammar -> ${cachedPath}`);
    console.log(`[compile] wrote BitmapRenderBrief (sha256=${brief.briefSHA256.slice(0, 12)}, runtime=${envelope.runtimeMode}) -> ${briefPath}`);
    return;
  }

  const brief = compileBitmapPrompt(input, pack, materializedRefs, grammar);

  if (command === 'finalize') {
    if (!arg2) throw new Error('finalize requires <raw-image-path> as 3rd argument');
    const rawBytes = new Uint8Array(readFileSync(path.resolve(arg2)));
    const result = await finalizeGenerativeBitmap({
      input,
      pack,
      materializedRefs,
      grammar,
      brief,
      imageBytes: rawBytes,
      generator: {
        mode: 'agent-native',
        runtime: 'antigravity',
        model: 'image-generator',
        notes: `Generated from ${preset.id} gallery StyleGrammar (${grammar.grammarSHA256.slice(0, 12)})`,
      },
    });
    writeFileSync(path.join(outDir, 'candidate.png'), result.png);
    if (result.webp) writeFileSync(path.join(outDir, 'candidate.webp'), result.webp);
    writeFileSync(path.join(outDir, 'receipt.json'), JSON.stringify(result.receipt, null, 2) + '\n', 'utf8');
    console.log(
      `[finalize] ${result.width}x${result.height} | png=${(result.png.byteLength / 1024).toFixed(1)} KiB | webp=${result.webp ? (result.webp.byteLength / 1024).toFixed(1) + ' KiB' : 'disabled'} | preferred=${result.preferredRaster.format}`,
    );
    return;
  }

  const receipt = JSON.parse(readFileSync(path.join(outDir, 'receipt.json'), 'utf8')) as GenerativeReceipt;
  const candidatePngPath = path.join(outDir, 'candidate.png');
  const auditPacket = prepareAuditPacket(input, brief, receipt, candidatePngPath);

  if (command === 'audit-prepare') {
    const envelope = createDispatchEnvelope(
      DEMO_PROFILE,
      preset.id,
      {stage: 'audit-fidelity', packet: auditPacket},
      runtimeModeOverride,
    );
    const packetPath = path.join(outDir, 'audit-packet.json');
    writeFileSync(packetPath, JSON.stringify(auditPacket, null, 2) + '\n', 'utf8');
    writeFileSync(path.join(outDir, 'dispatch-audit.json'), JSON.stringify(envelope, null, 2) + '\n', 'utf8');
    console.log(`[audit-prepare] wrote ${packetPath} (runtime=${envelope.runtimeMode})`);
    return;
  }

  // audit-record
  const auditInputPath = arg2 ? path.resolve(arg2) : path.join(outDir, 'audit-input.json');
  const rawAudit = JSON.parse(readFileSync(auditInputPath, 'utf8')) as unknown;
  const report = recordFidelityAudit(auditPacket, rawAudit, {
    mode: 'agent-native',
    runtime: 'antigravity',
    model: 'native-vision',
  });
  const reportPath = path.join(outDir, 'audit-report.json');
  writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  console.log(
    `[audit-record] verdict=${report.verdict} | subjects=${report.metrics.requiredSubjectPassed}/${report.metrics.requiredSubjectTotal} | relations=${report.metrics.requiredRelationPassed}/${report.metrics.requiredRelationTotal} -> ${reportPath}`,
  );
}

if (import.meta.main) {
  await main();
}
