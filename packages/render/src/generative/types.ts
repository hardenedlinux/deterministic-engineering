// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import * as v from 'valibot';
import type {Design} from '../design';
import {
  GalleryPatternSchema,
  GalleryVenueSchema,
  type GalleryProvenance,
  type ReferenceAttribution,
} from '../gallery/types';
import type {PNGCompressionReceipt} from '../png';
import type {WebPCompressionReceipt} from '../webp';

export const FLOW_DIRECTIONS = ['left-to-right', 'top-to-bottom', 'radial', 'grid', 'split-comparison'] as const;
export const ASPECT_RATIOS = ['16:9', '3:2', '2:1', '4:3', '1:1', '3:4'] as const;
export const GENERATOR_MODES = ['agent-native', 'callback', 'cli', 'ts-ecosystem', 'hybrid'] as const;
export const VISUAL_STYLES = [
  'schematic',
  'editorial-illustrated',
  'isometric-3d',
  'hand-drawn-academic',
  'story-storyboard',
] as const;
export const TEXT_DENSITIES = ['minimal', 'concise', 'detailed'] as const;
export const METAPHOR_MODES = ['literal', 'symbolic-icons', 'narrative-scene'] as const;
export const COLOR_MOODS = [
  'academic-pastel',
  'vibrant-editorial',
  'blueprint-technical',
  'high-contrast-vivid',
] as const;
export const LAYOUT_ARCHETYPES = [
  'phase-plane-and-circuit',
  'payoff-threshold-curve',
  'protocol-swimlane',
  'isometric-taint-stack',
  'state-transition-lattice',
  'contrast-matrix',
  'multi-panel-paper',
] as const;
export const EXPLANATION_DEPTHS = ['overview', 'mechanism-principle', 'formal-proof'] as const;
export const RENDER_SCOPE_KINDS = ['project', 'module', 'directory', 'subdomain', 'case'] as const;
export type RenderScopeKind = (typeof RENDER_SCOPE_KINDS)[number];

const nonempty = v.pipe(
  v.string(),
  v.check(value => value.trim().length > 0, 'Expected nonempty text'),
);

const uniqueNonemptyList = v.pipe(
  v.array(nonempty),
  v.minLength(1),
  v.check(items => new Set(items).size === items.length, 'Expected unique list entries'),
  v.readonly(),
);

/**
 * Configurable visual expressiveness & mechanism-principle controls.
 * Prevents template collapse by binding explicit layoutArchetype and domain mechanismPrimitives.
 */
export const VisualOptionsSchema = v.pipe(
  v.strictObject({
    style: v.optional(v.picklist(VISUAL_STYLES)),
    textDensity: v.optional(v.picklist(TEXT_DENSITIES)),
    metaphorMode: v.optional(v.picklist(METAPHOR_MODES)),
    colorMood: v.optional(v.picklist(COLOR_MOODS)),
    layoutArchetype: v.optional(v.picklist(LAYOUT_ARCHETYPES)),
    explanationDepth: v.optional(v.picklist(EXPLANATION_DEPTHS)),
    maxWordsPerLabel: v.optional(v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(16))),
    mechanismPrimitives: v.optional(uniqueNonemptyList),
    vividMotifs: v.optional(uniqueNonemptyList),
  }),
  v.readonly(),
);

export const StyleGrammarInputSchema = v.pipe(
  v.strictObject({
    name: nonempty,
    sourceProfile: v.pipe(
      v.strictObject({
        venues: v.pipe(v.array(GalleryVenueSchema), v.minLength(1), v.readonly()),
        pattern: GalleryPatternSchema,
        representativeRefIds: uniqueNonemptyList,
      }),
      v.readonly(),
    ),
    layoutStructure: v.pipe(
      v.strictObject({
        organization: nonempty,
        panelCount: v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(8)),
        flowDirection: v.picklist(FLOW_DIRECTIONS),
        aspectRatio: v.picklist(ASPECT_RATIOS),
        whitespaceStrategy: nonempty,
      }),
      v.readonly(),
    ),
    visualMetaphor: nonempty,
    typography: v.pipe(
      v.strictObject({
        hierarchy: nonempty,
        labelStyle: nonempty,
        calloutStyle: nonempty,
      }),
      v.readonly(),
    ),
    colorPalette: v.pipe(
      v.strictObject({
        background: nonempty,
        primaryAccent: nonempty,
        secondaryAccent: nonempty,
        neutralSurface: nonempty,
        warningOrGapAccent: nonempty,
        restraintRule: nonempty,
      }),
      v.readonly(),
    ),
    elements: v.pipe(
      v.strictObject({
        containerStyle: nonempty,
        connectorStyle: nonempty,
        iconStyle: nonempty,
        focalHighlight: nonempty,
      }),
      v.readonly(),
    ),
    negativeConstraints: uniqueNonemptyList,
    rationale: nonempty,
  }),
  v.readonly(),
);

export const GeneratorIdentitySchema = v.pipe(
  v.strictObject({
    mode: v.picklist(GENERATOR_MODES),
    runtime: nonempty,
    model: nonempty,
    notes: v.optional(nonempty),
  }),
  v.readonly(),
);

export type FlowDirection = (typeof FLOW_DIRECTIONS)[number];
export type AspectRatio = (typeof ASPECT_RATIOS)[number];
export type GeneratorMode = (typeof GENERATOR_MODES)[number];
export type VisualStyle = (typeof VISUAL_STYLES)[number];
export type TextDensity = (typeof TEXT_DENSITIES)[number];
export type MetaphorMode = (typeof METAPHOR_MODES)[number];
export type ColorMood = (typeof COLOR_MOODS)[number];
export type LayoutArchetype = (typeof LAYOUT_ARCHETYPES)[number];
export type ExplanationDepth = (typeof EXPLANATION_DEPTHS)[number];
export type VisualOptions = v.InferOutput<typeof VisualOptionsSchema>;
export type StyleGrammarInput = v.InferOutput<typeof StyleGrammarInputSchema>;
export type GeneratorIdentity = v.InferOutput<typeof GeneratorIdentitySchema>;

export interface StyleGrammar extends StyleGrammarInput {
  readonly grammarSHA256: string;
}

export interface SemanticSubject {
  readonly id: string;
  readonly label: string;
  readonly required: boolean;
  readonly focal: boolean;
  readonly parent?: string;
}

export interface SemanticRelation {
  readonly id: string;
  readonly src: string;
  readonly srcLabel: string;
  readonly dst: string;
  readonly dstLabel: string;
  readonly label: string;
  readonly required: boolean;
}

export interface SemanticEvidenceItem {
  readonly sourceRef: string;
  readonly state: 'supported' | 'counter' | 'conflict' | 'missing' | 'stale' | 'unknown';
  readonly excerpt: string;
  readonly subjectRefs: readonly string[];
  readonly relationRefs: readonly string[];
}

export interface SemanticSpec {
  readonly title: string;
  readonly purpose: 'architecture' | 'workflow';
  readonly kind: string;
  readonly language: string;
  readonly audience: string;
  readonly medium: string;
  readonly message: string;
  readonly questions: readonly {readonly ref: string; readonly text: string}[];
  readonly subjects: readonly SemanticSubject[];
  readonly relations: readonly SemanticRelation[];
  readonly evidence: readonly SemanticEvidenceItem[];
  readonly inputBindingSHA256: string;
}

export interface InductionReferenceEntry {
  readonly id: string;
  readonly rank: number;
  readonly venue: string;
  readonly year: number;
  readonly tier?: string;
  readonly award?: string;
  readonly pattern: string;
  readonly title: string;
  readonly absolutePath: string;
  readonly sha256: string;
  readonly mimeType: string;
  readonly dimensions: {readonly w: number; readonly h: number};
}

export interface InductionPacket {
  readonly semanticSpec: SemanticSpec;
  readonly packSHA256: string;
  readonly references: readonly InductionReferenceEntry[];
  readonly visual?: VisualOptions;
  readonly instructions: string;
  readonly packetSHA256: string;
}

export interface BitmapRenderBrief {
  readonly briefSHA256: string;
  readonly inputBindingSHA256: string;
  readonly packSHA256: string;
  readonly grammarSHA256: string;
  readonly aspectRatio: AspectRatio;
  readonly targetLanguage: string;
  readonly visual?: VisualOptions;
  readonly referenceImages: readonly {
    readonly id: string;
    readonly absolutePath: string;
    readonly sha256: string;
  }[];
  readonly exactTextChecklist: readonly string[];
  readonly negativeConstraints: readonly string[];
  readonly prompt: string;
}

export interface GenerativeReceipt {
  readonly kind: 'generative-bitmap';
  readonly deterministic: false;
  readonly authority: 'candidate-only';
  readonly inputBindingSHA256: string;
  readonly sourceHashes: Readonly<Record<string, string>>;
  readonly design: Design;
  readonly gallery: {
    readonly provenance: GalleryProvenance;
    readonly packSHA256: string;
    readonly referenceImages: readonly {
      readonly id: string;
      readonly imagePath: string;
      readonly sha256: string;
      readonly attribution: ReferenceAttribution;
    }[];
  };
  readonly grammarSHA256: string;
  readonly grammarName: string;
  readonly briefSHA256: string;
  readonly generator: GeneratorIdentity;
  readonly output: {
    readonly width: number;
    readonly height: number;
    readonly sourceFormat: string;
    readonly pngSHA256: string;
    readonly pngBytes: number;
    readonly webpSHA256?: string;
    readonly webpBytes?: number;
    readonly preferredFormat: 'png' | 'webp';
    readonly preferredSHA256: string;
    readonly pngCompression: PNGCompressionReceipt;
    readonly webpCompression?: WebPCompressionReceipt;
  };
}

export interface GenerativeBitmapResult {
  readonly width: number;
  readonly height: number;
  readonly png: Uint8Array;
  readonly webp?: Uint8Array;
  readonly preferredRaster: {
    readonly format: 'png' | 'webp';
    readonly mimeType: 'image/png' | 'image/webp';
    readonly bytes: Uint8Array;
    readonly sha256: string;
  };
  readonly receipt: GenerativeReceipt;
}
