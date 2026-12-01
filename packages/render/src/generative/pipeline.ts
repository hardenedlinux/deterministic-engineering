// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import sharp, {type Metadata} from 'sharp';
import * as v from 'valibot';
import {bindDesign} from '../design';
import type {FigureInput} from '../figure';
import {computeFigureInputBinding} from '../gallery/retrieval';
import type {MaterializedReference} from '../gallery/sync';
import type {ReferencePack} from '../gallery/types';
import {deepFreeze} from '../immutable';
import {compressPNG, type PNGCompression} from '../png';
import {digest} from '../source/catalog';
import {bindEvidence} from '../taste-selection';
import {encodeWebP, type WebPCompression} from '../webp';
import {
  GeneratorIdentitySchema,
  StyleGrammarInputSchema,
  VisualOptionsSchema,
  type AspectRatio,
  type BitmapRenderBrief,
  type GenerativeBitmapResult,
  type GenerativeReceipt,
  type GeneratorIdentity,
  type InductionPacket,
  type InductionReferenceEntry,
  type SemanticSpec,
  type StyleGrammar,
  type VisualOptions,
} from './types';

/** Reusable vivid visual presets to relieve text pressure and make mechanisms come alive. */
export const VIVID_VISUAL_PRESETS = deepFreeze({
  'editorial-narrative': {
    style: 'editorial-illustrated' as const,
    textDensity: 'minimal' as const,
    metaphorMode: 'narrative-scene' as const,
    colorMood: 'vibrant-editorial' as const,
    maxWordsPerLabel: 4,
  },
  'isometric-architecture': {
    style: 'isometric-3d' as const,
    textDensity: 'concise' as const,
    metaphorMode: 'symbolic-icons' as const,
    colorMood: 'vibrant-editorial' as const,
    maxWordsPerLabel: 5,
  },
  'storyboard-contrast': {
    style: 'story-storyboard' as const,
    textDensity: 'minimal' as const,
    metaphorMode: 'narrative-scene' as const,
    colorMood: 'high-contrast-vivid' as const,
    maxWordsPerLabel: 3,
  },
  'academic-sketch': {
    style: 'hand-drawn-academic' as const,
    textDensity: 'concise' as const,
    metaphorMode: 'symbolic-icons' as const,
    colorMood: 'academic-pastel' as const,
    maxWordsPerLabel: 5,
  },
} satisfies Record<string, VisualOptions>);

export function defineVisualOptions(raw: unknown): VisualOptions {
  return deepFreeze(structuredClone(v.parse(VisualOptionsSchema, raw)));
}

function assertPackMatchesInput(input: FigureInput, pack: ReferencePack): string {
  const inputBindingSHA256 = computeFigureInputBinding(input);
  if (pack.items.length === 0) {
    throw new Error('ReferencePack must contain at least one reference figure');
  }
  if (pack.inputBindingSHA256 && pack.inputBindingSHA256 !== inputBindingSHA256) {
    throw new Error(
      `Stale ReferencePack binding: pack expects ${pack.inputBindingSHA256.slice(0, 12)}, current FigureInput is ${inputBindingSHA256.slice(0, 12)}`,
    );
  }
  return inputBindingSHA256;
}

function assertMaterializedMatchPack(
  pack: ReferencePack,
  materializedRefs: readonly MaterializedReference[],
): readonly MaterializedReference[] {
  if (materializedRefs.length === 0) {
    throw new Error('At least one materialized reference image is required');
  }
  const byId = new Map(pack.items.map(item => [item.figure.id, item]));
  const seen = new Set<string>();
  for (const ref of materializedRefs) {
    if (seen.has(ref.id)) {
      throw new Error(`Duplicate materialized reference id: ${ref.id}`);
    }
    seen.add(ref.id);
    const expected = byId.get(ref.id);
    if (!expected) {
      throw new Error(`Materialized reference is not in ReferencePack: ${ref.id}`);
    }
    if (expected.figure.image !== ref.imagePath) {
      throw new Error(`Materialized reference image path mismatch for ${ref.id}`);
    }
  }
  return materializedRefs;
}

/**
 * Pure semantic extraction from a captured FigureInput + Design + EvidenceProjection.
 * Reuses repository bindDesign/bindEvidence closure checks so unbound identities refuse.
 */
export function extractSemanticSpec(input: FigureInput): SemanticSpec {
  if (!input.design) {
    throw new Error('Generative rendering requires a declared Design brief on FigureInput');
  }
  if (!input.model) {
    throw new Error('Generative rendering requires a captured model on FigureInput');
  }
  const design = bindDesign(input.design, input.questions, input.model);
  const evidence = bindEvidence(input);
  const requiredSubjects = new Set(design.requiredSubjects);
  const focalSubjects = new Set(design.focalSubjects);
  const requiredRelations = new Set(design.requiredRelations);
  const labelById = new Map(input.model.subjects.map(s => [s.id, s.label ?? s.id]));

  const selectedQuestions = design.questionRefs.map(ref => {
    const q = input.questions.find(item => item.ref === ref)!;
    return {ref: q.ref, text: q.text};
  });

  const subjects = input.model.subjects.map(subject => ({
    id: subject.id,
    label: subject.label ?? subject.id,
    required: requiredSubjects.has(subject.id),
    focal: focalSubjects.has(subject.id),
    ...(subject.parent ? {parent: subject.parent} : {}),
  }));

  const relations = input.model.relations.map(relation => ({
    id: relation.id,
    src: relation.src,
    srcLabel: labelById.get(relation.src) ?? relation.src,
    dst: relation.dst,
    dstLabel: labelById.get(relation.dst) ?? relation.dst,
    label: relation.label,
    required: requiredRelations.has(relation.id),
  }));

  return deepFreeze({
    title: input.view.title,
    purpose: input.view.purpose,
    kind: input.view.kind,
    language: input.language,
    audience: design.audience,
    medium: design.medium,
    message: design.message,
    questions: selectedQuestions,
    subjects,
    relations,
    evidence: evidence.map(item => ({
      sourceRef: item.sourceRef,
      state: item.state,
      excerpt: item.excerpt,
      subjectRefs: [...item.subjectRefs],
      relationRefs: [...item.relationRefs],
    })),
    inputBindingSHA256: computeFigureInputBinding(input),
  });
}

/**
 * Validate, hash, and deeply freeze an induced StyleGrammar.
 * When a ReferencePack is provided, verifies representativeRefIds belong to that pack.
 */
export function defineStyleGrammar(raw: unknown, pack?: ReferencePack): StyleGrammar {
  const parsed = v.parse(StyleGrammarInputSchema, raw);
  if (pack) {
    const validIds = new Set(pack.items.map(item => item.figure.id));
    for (const id of parsed.sourceProfile.representativeRefIds) {
      if (!validIds.has(id)) {
        throw new Error(`StyleGrammar references figure not in ReferencePack: ${id}`);
      }
    }
  }
  const grammarSHA256 = digest(JSON.stringify(parsed));
  return deepFreeze(structuredClone({...parsed, grammarSHA256}));
}

/**
 * Stage 1 (Agent-Native): Prepare a self-contained multimodal InductionPacket so the
 * host LLM/Agent can inspect materialized top-conference reference images directly
 * and emit a validated StyleGrammar JSON — zero external API keys required.
 */
export function prepareInductionPacket(
  input: FigureInput,
  pack: ReferencePack,
  materializedRefs: readonly MaterializedReference[],
  rawVisual?: VisualOptions,
): InductionPacket {
  const semanticSpec = extractSemanticSpec(input);
  assertPackMatchesInput(input, pack);
  assertMaterializedMatchPack(pack, materializedRefs);
  const visual = rawVisual ? defineVisualOptions(rawVisual) : undefined;

  const packById = new Map(pack.items.map(item => [item.figure.id, item]));
  const references: InductionReferenceEntry[] = materializedRefs.map(ref => {
    const item = packById.get(ref.id)!;
    return {
      id: ref.id,
      rank: ref.rank,
      venue: item.figure.venue,
      year: item.figure.year,
      ...(item.figure.tier ? {tier: item.figure.tier} : {}),
      ...(item.figure.award ? {award: item.figure.award} : {}),
      pattern: item.figure.pattern,
      title: item.figure.title,
      absolutePath: ref.absolutePath,
      sha256: ref.sha256,
      mimeType: ref.mimeType,
      dimensions: {w: item.figure.w, h: item.figure.h},
    };
  });

  const visualHint = visual
    ? `Target visual options: style=${visual.style ?? 'default'}, textDensity=${visual.textDensity ?? 'concise'}, metaphorMode=${visual.metaphorMode ?? 'symbolic-icons'}, colorMood=${visual.colorMood ?? 'vibrant-editorial'}${visual.maxWordsPerLabel ? `, maxWordsPerLabel=${visual.maxWordsPerLabel}` : ''}. Prioritize vivid visual storytelling, concrete physical metaphors, and low text clutter over dry rectangular text boxes.`
    : 'Capture both spatial layout and expressive visual storytelling cues (avoid reducing everything to dry text-heavy rectangles).';

  const instructions = [
    'Inspect the listed top-conference Figure 1 reference images using your native vision capability.',
    'Induce their shared visual grammar (panel grid, reading flow, visual metaphor, typography hierarchy, restrained palette roles, container/connector styling) WITHOUT copying any paper-specific content.',
    `Target figure context: "${semanticSpec.title}" (${semanticSpec.purpose} / ${semanticSpec.kind}) for audience "${semanticSpec.audience}".`,
    visualHint,
    'Select representativeRefIds strictly from the provided reference IDs.',
    'Return a strict JSON object matching StyleGrammarInputSchema (keys: name, sourceProfile, layoutStructure, visualMetaphor, typography, colorPalette, elements, negativeConstraints, rationale).',
  ].join('\n');

  const packetSHA256 = digest(
    JSON.stringify({
      inputBindingSHA256: semanticSpec.inputBindingSHA256,
      packSHA256: pack.packSHA256,
      visual: visual ?? null,
      references: references.map(r => [r.id, r.sha256]),
    }),
  );

  return deepFreeze({
    semanticSpec,
    packSHA256: pack.packSHA256,
    references,
    ...(visual ? {visual} : {}),
    instructions,
    packetSHA256,
  });
}

export interface CompileBitmapPromptOptions {
  readonly aspectRatio?: AspectRatio;
  readonly targetLanguage?: string;
  readonly visual?: VisualOptions;
  readonly extraDirectives?: readonly string[];
}

function renderVisualDirectiveLines(visual: VisualOptions): string[] {
  const styleDesc: Record<NonNullable<VisualOptions['style']>, string> = {
    schematic: 'Clean flat academic schematic with crisp geometric precision.',
    'editorial-illustrated':
      'Vivid editorial magazine / top-conference illustrated narrative: expressive custom vector illustrations, tangible physical metaphors (locks, rings, bridges, shields, signal streams, distinct actors), rich depth and visual rhythm instead of plain text rectangles.',
    'isometric-3d':
      'Crisp 2.5D / isometric layered technical illustration: stacked architectural planes, volumetric modules, glowing directional data pipelines, and clear depth hierarchy.',
    'hand-drawn-academic':
      'Warm hand-crafted academic sketchbook illustration: expressive ink lines, subtle watercolor/pastel washes, annotated callout sketches, and approachable storytelling.',
    'story-storyboard':
      'Multi-beat visual storyboard contrasting normal safe flow vs. concrete failure/attack mechanism visually, with immediate graphic punch.',
  };
  const densityDesc: Record<NonNullable<VisualOptions['textDensity']>, string> = {
    minimal:
      'MINIMAL TEXT PRESSURE ("show, don\'t tell"): use ONLY short 1–4 word labels/tags; replace full sentences and explanations with vivid visual metaphors, color states, actor poses, and symbolic graphics. Keep at least 65% of the visual communication non-textual.',
    concise:
      'CONCISE TEXT: crisp short module titles and compact edge labels; avoid multi-line paragraphs or dense prose inside cards.',
    detailed:
      'DETAILED TECHNICAL SPEC: retain full exact identifiers, formal predicates, and explicit annotations where traceability is required.',
  };
  const metaphorDesc: Record<NonNullable<VisualOptions['metaphorMode']>, string> = {
    literal: 'Direct representation of software/protocol components.',
    'symbolic-icons':
      'Pair every core mechanism with a bespoke, memorable symbolic illustration (e.g., interlocking rings, padlocks, barriers, signal pulses, fractured chains) rather than generic boxes.',
    'narrative-scene':
      'Stage the mechanism as a living visual scene with recognizable actors, directional action cues, and unmistakable visual contrast between safe states and broken/adversarial states.',
  };
  const moodDesc: Record<NonNullable<VisualOptions['colorMood']>, string> = {
    'academic-pastel': 'Clean white canvas with calm academic pastel fills and crisp charcoal ink.',
    'vibrant-editorial':
      'Warm publication-grade off-white/ivory canvas with rich cobalt, emerald, coral, and warm gold editorial accents for high visual appeal.',
    'blueprint-technical': 'Crisp architectural drafting aesthetic with precision indigo/cyan lines and clean contrast.',
    'high-contrast-vivid':
      'Bold saturated focal accents against crisp bright neutral surfaces so the core mechanism pops instantly at thumbnail size.',
  };

  const lines: string[] = [];
  if (visual.style) lines.push(`- Visual Style (${visual.style}): ${styleDesc[visual.style]}`);
  if (visual.textDensity) lines.push(`- Text Pressure Control (${visual.textDensity}): ${densityDesc[visual.textDensity]}`);
  if (visual.metaphorMode) lines.push(`- Mechanism Storytelling (${visual.metaphorMode}): ${metaphorDesc[visual.metaphorMode]}`);
  if (visual.colorMood) lines.push(`- Color Mood (${visual.colorMood}): ${moodDesc[visual.colorMood]}`);
  if (visual.layoutArchetype) {
    lines.push(
      `- Mandatory Layout Archetype (${visual.layoutArchetype}): Follow this exact structural topology derived from the Gallery references — NEVER collapse into a generic left-to-right shield + bottom cards template.`,
    );
  }
  if (visual.explanationDepth) {
    const depthText =
      visual.explanationDepth === 'mechanism-principle'
        ? 'MECHANISM-PRINCIPLE DEPTH: Visually depict HOW the mathematical/protocol solution works (decision curves, 2D uncertainty planes, interception circuits, state-transition boundaries) rather than decorative metaphors.'
        : visual.explanationDepth === 'formal-proof'
          ? 'FORMAL-PROOF DEPTH: Show exact invariant boundaries, counterexample paths, and witness transitions visually.'
          : 'OVERVIEW DEPTH: High-level component boundaries and reading hierarchy.';
    lines.push(`- Explanation Depth (${visual.explanationDepth}): ${depthText}`);
  }
  if (visual.maxWordsPerLabel) {
    lines.push(
      `- Hard Label Budget: Keep visual callouts and non-identifier labels concise (target <= ${visual.maxWordsPerLabel} words per label) to eliminate clutter and text fatigue.`,
    );
  }
  if (visual.mechanismPrimitives?.length) {
    lines.push('- Required Mechanism-Principle Visual Primitives (draw the actual working structures):');
    for (const prim of visual.mechanismPrimitives) {
      lines.push(`  * ${prim}`);
    }
  }
  if (visual.vividMotifs?.length) {
    lines.push('- Concrete Vivid Visual Motifs (draw these visually rather than describing them in sentences):');
    for (const motif of visual.vividMotifs) {
      lines.push(`  * ${motif}`);
    }
  }
  return lines;
}

const DEFAULT_NEGATIVE_CONSTRAINTS = [
  'Do not invent extra architecture components, hidden fallback arrows, or claims not listed in the specification.',
  'Do not depict missing, counter, conflict, stale, or unknown observations as verified, approved, or green checkmarks.',
  'Do not render garbled, misspelled, clipped, or overlapping text labels.',
  'Do not copy paper titles, author names, or unrelated domain illustrations from the style reference images.',
] as const;

/**
 * Stage 2 (Pure Compiler): Deterministically fuse locked FigureInput semantics +
 * induced StyleGrammar + materialized reference images into a hashed BitmapRenderBrief.
 */
export function compileBitmapPrompt(
  input: FigureInput,
  pack: ReferencePack,
  materializedRefs: readonly MaterializedReference[],
  grammar: StyleGrammar,
  options: CompileBitmapPromptOptions = {},
): BitmapRenderBrief {
  const semanticSpec = extractSemanticSpec(input);
  const inputBindingSHA256 = assertPackMatchesInput(input, pack);
  assertMaterializedMatchPack(pack, materializedRefs);

  // Re-verify grammar integrity and pack membership
  const {grammarSHA256: claimedGrammarHash, ...rawGrammar} = grammar;
  const verifiedGrammar = defineStyleGrammar(rawGrammar, pack);
  if (verifiedGrammar.grammarSHA256 !== claimedGrammarHash) {
    throw new Error('StyleGrammar hash mismatch: grammar was modified after definition');
  }

  const representativeSet = new Set(verifiedGrammar.sourceProfile.representativeRefIds);
  const chosenRefs = materializedRefs.filter(ref => representativeSet.has(ref.id));
  const referenceImages = (chosenRefs.length > 0 ? chosenRefs : materializedRefs).map(ref => ({
    id: ref.id,
    absolutePath: ref.absolutePath,
    sha256: ref.sha256,
  }));

  const aspectRatio = options.aspectRatio ?? verifiedGrammar.layoutStructure.aspectRatio;
  const targetLanguage = options.targetLanguage ?? semanticSpec.language;
  const visual = options.visual ? defineVisualOptions(options.visual) : undefined;
  const lowTextMode = visual?.textDensity === 'minimal';

  const shortLabel = (raw: string): string => {
    const firstLine = raw.split('\n')[0]?.trim() || raw.trim();
    return lowTextMode ? firstLine : raw;
  };

  const exactTextChecklist = [
    ...new Set([
      semanticSpec.title,
      ...semanticSpec.subjects.filter(s => s.required).map(s => shortLabel(s.label)),
      ...semanticSpec.relations.filter(r => r.required && r.label.trim()).map(r => shortLabel(r.label)),
      ...semanticSpec.evidence
        .filter(e => e.state !== 'supported')
        .map(e => `${e.state}: ${e.sourceRef}`),
    ]),
  ];

  const visualNegativeExtras =
    visual && (visual.textDensity === 'minimal' || visual.style === 'editorial-illustrated' || visual.style === 'isometric-3d' || visual.style === 'story-storyboard')
      ? [
          'Do not produce a dry wall-of-text flowchart made only of plain rectangular boxes filled with sentences.',
          'Show mechanism dynamics visually through custom icons, actors, state metaphors, and spatial flow rather than verbose captions.',
        ]
      : [];

  const negativeConstraints = [
    ...new Set([...verifiedGrammar.negativeConstraints, ...visualNegativeExtras, ...DEFAULT_NEGATIVE_CONSTRAINTS]),
  ];

  const subjectLines = semanticSpec.subjects.map(s => {
    const flags = [
      s.required ? 'REQUIRED' : 'optional',
      s.focal ? 'FOCAL' : null,
      s.parent ? `inside "${s.parent}"` : null,
    ]
      .filter(Boolean)
      .join(', ');
    return `- "${s.label}" (id: ${s.id}; ${flags})`;
  });

  const relationLines = semanticSpec.relations.map(r => {
    const labelPart = r.label.trim() ? ` labeled "${r.label}"` : '';
    return `- "${r.srcLabel}" -> "${r.dstLabel}"${labelPart} (${r.required ? 'REQUIRED' : 'optional'})`;
  });

  const evidenceLines =
    semanticSpec.evidence.length > 0
      ? semanticSpec.evidence.map(
          e =>
            `- [${e.state.toUpperCase()}] sourceRef="${e.sourceRef}" excerpt="${e.excerpt}" (subjects: ${e.subjectRefs.join(', ') || 'none'}; relations: ${e.relationRefs.join(', ') || 'none'})`,
        )
      : ['- None declared (do not invent approval badges or verification checkmarks).'];

  const promptSections = [
    `Create a publication-grade technical diagram (${aspectRatio} aspect ratio, text language: ${targetLanguage}) inspired by the layout grammar and visual polish of top-tier ML/systems conference Figure 1 illustrations.`,
    '',
    `## 1. Visual Style & Layout Grammar ("${verifiedGrammar.name}")`,
    `- Inspiration profile: ${verifiedGrammar.sourceProfile.venues.map(v => v.toUpperCase()).join('/')} (${verifiedGrammar.sourceProfile.pattern})`,
    `- Organization: ${verifiedGrammar.layoutStructure.organization} (${verifiedGrammar.layoutStructure.panelCount} panel(s), flow: ${verifiedGrammar.layoutStructure.flowDirection})`,
    `- Whitespace & balance: ${verifiedGrammar.layoutStructure.whitespaceStrategy}`,
    `- Visual metaphor: ${verifiedGrammar.visualMetaphor}`,
    `- Typography: hierarchy=${verifiedGrammar.typography.hierarchy}; labels=${verifiedGrammar.typography.labelStyle}; callouts=${verifiedGrammar.typography.calloutStyle}`,
    `- Color palette: background=${verifiedGrammar.colorPalette.background}; primary=${verifiedGrammar.colorPalette.primaryAccent}; secondary=${verifiedGrammar.colorPalette.secondaryAccent}; neutral=${verifiedGrammar.colorPalette.neutralSurface}; warning/gap=${verifiedGrammar.colorPalette.warningOrGapAccent}. Restraint rule: ${verifiedGrammar.colorPalette.restraintRule}`,
    `- Graphic elements: containers=${verifiedGrammar.elements.containerStyle}; connectors=${verifiedGrammar.elements.connectorStyle}; icons=${verifiedGrammar.elements.iconStyle}; focal emphasis=${verifiedGrammar.elements.focalHighlight}`,
    '',
    '## 2. Core Narrative & Audience',
    `- Title: "${semanticSpec.title}"`,
    `- Audience / Medium: ${semanticSpec.audience} (${semanticSpec.medium})`,
    `- Takeaway message: "${semanticSpec.message}"`,
    ...semanticSpec.questions.map(q => `- Motivating question (${q.ref}): "${q.text}"`),
    '',
    '## 3. Exact Entities & Containment (Preserve Every Required Label)',
    ...subjectLines,
    '',
    '## 4. Exact Directed Relationships (Preserve Arrow Directions & Labels)',
    ...relationLines,
    '',
    '## 5. Source Observations & Evidence Honesty',
    ...evidenceLines,
    '',
    '## 6. Exact Text Spelling Checklist',
    ...exactTextChecklist.map(t => `- "${t}"`),
    ...(visual ? ['', '## 7. Vivid Visual & Text-Relief Options', ...renderVisualDirectiveLines(visual)] : []),
    ...(options.extraDirectives?.length ? ['', `## ${visual ? 8 : 7}. Additional Directives`, ...options.extraDirectives.map(d => `- ${d}`)] : []),
    '',
    '## Strict Negative Constraints',
    ...negativeConstraints.map(c => `- ${c}`),
  ];

  const prompt = promptSections.join('\n');

  const briefCore = {
    inputBindingSHA256,
    packSHA256: pack.packSHA256,
    grammarSHA256: verifiedGrammar.grammarSHA256,
    aspectRatio,
    targetLanguage,
    ...(visual ? {visual} : {}),
    referenceImages,
    exactTextChecklist,
    negativeConstraints,
    prompt,
  };
  const briefSHA256 = digest(JSON.stringify(briefCore));

  return deepFreeze({...briefCore, briefSHA256});
}

export interface FinalizeGenerativeBitmapParams {
  readonly input: FigureInput;
  readonly pack: ReferencePack;
  readonly materializedRefs: readonly MaterializedReference[];
  readonly grammar: StyleGrammar;
  readonly brief: BitmapRenderBrief;
  readonly imageBytes: Uint8Array;
  readonly generator: GeneratorIdentity;
  readonly pngCompression?: PNGCompression | false;
  readonly webp?: WebPCompression | false;
}

/**
 * Stage 3 (Finalizer): Validate raw bitmap bytes produced by the host Agent's native
 * image generator (or any callback), encode PNG/WebP via Sharp, and emit a bound
 * GenerativeReceipt explicitly marked non-deterministic and candidate-only.
 */
export async function finalizeGenerativeBitmap(
  params: FinalizeGenerativeBitmapParams,
): Promise<GenerativeBitmapResult> {
  const generator = deepFreeze(structuredClone(v.parse(GeneratorIdentitySchema, params.generator)));
  const semanticSpec = extractSemanticSpec(params.input);
  const inputBindingSHA256 = assertPackMatchesInput(params.input, params.pack);
  assertMaterializedMatchPack(params.pack, params.materializedRefs);

  if (params.brief.inputBindingSHA256 !== inputBindingSHA256) {
    throw new Error('BitmapRenderBrief inputBindingSHA256 does not match current FigureInput');
  }
  if (params.brief.packSHA256 !== params.pack.packSHA256) {
    throw new Error('BitmapRenderBrief packSHA256 does not match ReferencePack');
  }
  if (params.brief.grammarSHA256 !== params.grammar.grammarSHA256) {
    throw new Error('BitmapRenderBrief grammarSHA256 does not match StyleGrammar');
  }
  if (!(params.imageBytes instanceof Uint8Array) || params.imageBytes.byteLength === 0) {
    throw new Error('Generated bitmap imageBytes must be a nonempty Uint8Array');
  }

  let metadata: Metadata;
  try {
    metadata = await sharp(params.imageBytes).metadata();
  } catch (error: unknown) {
    throw new Error(
      `Invalid generated raster image bytes: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (!metadata.width || !metadata.height || !metadata.format) {
    throw new Error('Generated raster image is missing valid dimensions or format');
  }

  const normalizedPng =
    metadata.format === 'png'
      ? params.imageBytes
      : await sharp(params.imageBytes).png().toBuffer();

  const pngEncoded = await compressPNG(normalizedPng, params.pngCompression ?? {});
  const pngSHA256 = digest(pngEncoded.bytes);

  const webpEncoded =
    params.webp === false ? undefined : await encodeWebP(pngEncoded.bytes, params.webp ?? {});
  const webpSHA256 = webpEncoded ? digest(webpEncoded.bytes) : undefined;

  const preferWebP = Boolean(webpEncoded && webpEncoded.bytes.byteLength < pngEncoded.bytes.byteLength);
  const preferredRaster = preferWebP
    ? {
        format: 'webp' as const,
        mimeType: 'image/webp' as const,
        bytes: webpEncoded!.bytes,
        sha256: webpSHA256!,
      }
    : {
        format: 'png' as const,
        mimeType: 'image/png' as const,
        bytes: pngEncoded.bytes,
        sha256: pngSHA256,
      };

  const sourceHashes = Object.fromEntries(
    Object.entries(params.input.sources)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([file, text]) => [file, digest(text)]),
  );

  const receipt: GenerativeReceipt = deepFreeze({
    kind: 'generative-bitmap',
    deterministic: false,
    authority: 'candidate-only',
    inputBindingSHA256: semanticSpec.inputBindingSHA256,
    sourceHashes,
    design: params.input.design!,
    gallery: {
      provenance: params.pack.provenance,
      packSHA256: params.pack.packSHA256,
      referenceImages: params.materializedRefs.map(ref => ({
        id: ref.id,
        imagePath: ref.imagePath,
        sha256: ref.sha256,
        attribution: ref.attribution,
      })),
    },
    grammarSHA256: params.grammar.grammarSHA256,
    grammarName: params.grammar.name,
    briefSHA256: params.brief.briefSHA256,
    generator,
    output: {
      width: metadata.width,
      height: metadata.height,
      sourceFormat: metadata.format,
      pngSHA256,
      pngBytes: pngEncoded.bytes.byteLength,
      ...(webpEncoded ? {webpSHA256, webpBytes: webpEncoded.bytes.byteLength} : {}),
      preferredFormat: preferredRaster.format,
      preferredSHA256: preferredRaster.sha256,
      pngCompression: pngEncoded.receipt,
      ...(webpEncoded ? {webpCompression: webpEncoded.receipt} : {}),
    },
  });

  return {
    width: metadata.width,
    height: metadata.height,
    png: pngEncoded.bytes,
    ...(webpEncoded ? {webp: webpEncoded.bytes} : {}),
    preferredRaster,
    receipt,
  };
}

export type BitmapGeneratorCallback = (
  brief: BitmapRenderBrief,
) => Promise<{readonly bytes: Uint8Array; readonly generator: GeneratorIdentity}>;

export interface RenderGenerativeBitmapParams {
  readonly input: FigureInput;
  readonly pack: ReferencePack;
  readonly materializedRefs: readonly MaterializedReference[];
  readonly grammar: StyleGrammar;
  readonly promptOptions?: CompileBitmapPromptOptions;
  readonly pngCompression?: PNGCompression | false;
  readonly webp?: WebPCompression | false;
}

/**
 * Ergonomic callback wrapper for hosts that plug a local CLI, subagent wrapper,
 * or custom generator function into the pure P1 pipeline.
 */
export async function renderGenerativeBitmap(
  params: RenderGenerativeBitmapParams,
  generate: BitmapGeneratorCallback,
): Promise<{readonly brief: BitmapRenderBrief; readonly result: GenerativeBitmapResult}> {
  const brief = compileBitmapPrompt(
    params.input,
    params.pack,
    params.materializedRefs,
    params.grammar,
    params.promptOptions,
  );
  const generated = await generate(brief);
  const result = await finalizeGenerativeBitmap({
    input: params.input,
    pack: params.pack,
    materializedRefs: params.materializedRefs,
    grammar: params.grammar,
    brief,
    imageBytes: generated.bytes,
    generator: generated.generator,
    pngCompression: params.pngCompression,
    webp: params.webp,
  });
  return {brief, result};
}
