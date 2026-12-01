// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import * as v from 'valibot';
import {relativeSource} from '../source/catalog';

export const GALLERY_VENUES = ['aaai', 'acl', 'cvpr', 'iclr', 'icml', 'neurips'] as const;
export const GALLERY_PATTERNS = [
  'architecture',
  'comparison',
  'conceptual',
  'framework',
  'pipeline',
  'results',
  'taxonomy',
  'teaser',
] as const;
export const GALLERY_TIERS = ['oral', 'spotlight'] as const;
export const GALLERY_AWARDS = ['best', 'honorable'] as const;
export const LICENSE_FILTERS = ['all', 'cc-by-only'] as const;
export const LICENSE_CLASSIFICATIONS = ['cc-by-4.0', 'arxiv-check-required', 'fair-use-only'] as const;

const nonemptyString = v.pipe(
  v.string(),
  v.check(value => value.trim().length > 0, 'Expected nonempty string'),
);

const relativeImagePath = v.pipe(
  nonemptyString,
  v.check(value => {
    try {
      relativeSource(value);
      return true;
    } catch {
      return false;
    }
  }, 'Expected normalized gallery-relative image path'),
);

const positiveInt = v.pipe(v.number(), v.integer(), v.minValue(1));

export const GalleryVenueSchema = v.picklist(GALLERY_VENUES);
export const GalleryPatternSchema = v.picklist(GALLERY_PATTERNS);
export const GalleryTierSchema = v.picklist(GALLERY_TIERS);
export const GalleryAwardSchema = v.picklist(GALLERY_AWARDS);
export const LicenseFilterSchema = v.picklist(LICENSE_FILTERS);
export const LicenseClassificationSchema = v.picklist(LICENSE_CLASSIFICATIONS);

export const GalleryFigureSchema = v.pipe(
  v.object({
    id: nonemptyString,
    venue: GalleryVenueSchema,
    year: v.pipe(v.number(), v.integer(), v.minValue(2000), v.maxValue(2100)),
    title: nonemptyString,
    authors: v.pipe(v.array(nonemptyString), v.minLength(1), v.readonly()),
    pattern: GalleryPatternSchema,
    image: relativeImagePath,
    paper: nonemptyString,
    pdf_source: nonemptyString,
    w: positiveInt,
    h: positiveInt,
    score: v.nullish(v.number()),
    tier: v.optional(GalleryTierSchema),
    award: v.optional(GalleryAwardSchema),
  }),
  v.readonly(),
);

export const GalleryBm25Schema = v.pipe(
  v.object({
    idf: v.record(v.string(), v.number()),
    avgdl: v.pipe(v.number(), v.minValue(0)),
    k1: v.optional(v.number()),
    b: v.optional(v.number()),
    docs: v.pipe(v.array(v.pipe(v.array(v.string()), v.readonly())), v.readonly()),
  }),
  v.readonly(),
);

export const GalleryQuerySchema = v.pipe(
  v.strictObject({
    text: v.string(),
    venues: v.optional(v.pipe(v.array(GalleryVenueSchema), v.readonly())),
    patterns: v.optional(v.pipe(v.array(GalleryPatternSchema), v.readonly())),
    tiers: v.optional(v.pipe(v.array(GalleryTierSchema), v.readonly())),
    awardsOnly: v.optional(v.boolean()),
    years: v.optional(v.pipe(v.array(v.pipe(v.number(), v.integer())), v.readonly())),
    licenseFilter: v.optional(LicenseFilterSchema),
    aspectRatio: v.optional(v.picklist(['any', 'landscape', 'portrait', 'square'])),
    limit: v.optional(v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(64))),
    imageScores: v.optional(v.pipe(v.array(v.number()), v.readonly())),
    textScores: v.optional(v.pipe(v.array(v.number()), v.readonly())),
  }),
  v.readonly(),
);

export type GalleryVenue = v.InferOutput<typeof GalleryVenueSchema>;
export type GalleryPattern = v.InferOutput<typeof GalleryPatternSchema>;
export type GalleryTier = v.InferOutput<typeof GalleryTierSchema>;
export type GalleryAward = v.InferOutput<typeof GalleryAwardSchema>;
export type LicenseFilter = v.InferOutput<typeof LicenseFilterSchema>;
export type LicenseClassification = v.InferOutput<typeof LicenseClassificationSchema>;
export type GalleryFigure = v.InferOutput<typeof GalleryFigureSchema>;
export type GalleryBm25 = v.InferOutput<typeof GalleryBm25Schema>;
export type GalleryQuery = v.InferOutput<typeof GalleryQuerySchema>;

export interface GalleryProvenance {
  readonly repoUrl?: string;
  readonly commit?: string;
  readonly galleryRoot?: string;
  readonly figureCount: number;
  readonly indexSHA256: string;
}

export interface GalleryIndexRow {
  readonly tf: ReadonlyMap<string, number>;
  readonly title: ReadonlySet<string>;
  readonly length: number;
  readonly structuralTags: readonly string[];
}

export interface GalleryIndex {
  readonly provenance: GalleryProvenance;
  readonly figures: readonly GalleryFigure[];
  readonly ids: readonly string[];
  readonly rows: readonly GalleryIndexRow[];
  readonly idf: Readonly<Record<string, number>>;
  readonly avgdl: number;
  readonly imageEmbeddings?: Float32Array;
  readonly textEmbeddings?: Float32Array;
}

export interface ReferenceAttribution {
  readonly id: string;
  readonly venue: GalleryVenue;
  readonly year: number;
  readonly title: string;
  readonly authors: readonly string[];
  readonly paperUrl: string;
  readonly pdfSourceUrl: string;
  readonly licenseClassification: LicenseClassification;
  readonly attributionNote: string;
}

export interface ReferenceItem {
  readonly rank: number;
  readonly figure: GalleryFigure;
  readonly score: number;
  readonly rawScore: number;
  readonly hits: readonly string[];
  readonly structuralClues: readonly string[];
  readonly attribution: ReferenceAttribution;
}

export interface ReferencePack {
  readonly provenance: GalleryProvenance;
  readonly query: {
    readonly text: string;
    readonly venues?: readonly GalleryVenue[];
    readonly patterns?: readonly GalleryPattern[];
    readonly tiers?: readonly GalleryTier[];
    readonly awardsOnly: boolean;
    readonly years?: readonly number[];
    readonly licenseFilter: LicenseFilter;
    readonly aspectRatio: 'any' | 'landscape' | 'portrait' | 'square';
    readonly limit: number;
    readonly clipText: string;
    readonly terms: readonly string[];
  };
  readonly candidateCount: number;
  readonly items: readonly ReferenceItem[];
  readonly packSHA256: string;
  readonly inputBindingSHA256?: string;
}
