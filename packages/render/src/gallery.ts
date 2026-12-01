// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

export {
  GALLERY_VENUES,
  GALLERY_PATTERNS,
  GALLERY_TIERS,
  GALLERY_AWARDS,
  LICENSE_FILTERS,
  LICENSE_CLASSIFICATIONS,
  GalleryVenueSchema,
  GalleryPatternSchema,
  GalleryTierSchema,
  GalleryAwardSchema,
  LicenseFilterSchema,
  LicenseClassificationSchema,
  GalleryFigureSchema,
  GalleryBm25Schema,
  GalleryQuerySchema,
  type GalleryVenue,
  type GalleryPattern,
  type GalleryTier,
  type GalleryAward,
  type LicenseFilter,
  type LicenseClassification,
  type GalleryFigure,
  type GalleryBm25,
  type GalleryQuery,
  type GalleryProvenance,
  type GalleryIndexRow,
  type GalleryIndex,
  type ReferenceAttribution,
  type ReferenceItem,
  type ReferencePack,
} from './gallery/types';

export {
  classifyFigureLicense,
  prepareGalleryQuery,
  buildGalleryIndex,
  queryGallery,
  computeFigureInputBinding,
  queryGalleryFromFigure,
  type PreparedQuery,
  type BuildGalleryIndexInput,
  type FigureGalleryQueryOptions,
} from './gallery/retrieval';

export {
  DEFAULT_GALLERY_SOURCE,
  syncGalleryIndex,
  loadGalleryFromDir,
  materializeReferenceImages,
  type SyncGalleryOptions,
  type SyncGalleryResult,
  type LoadGalleryOptions,
  type MaterializedReference,
} from './gallery/sync';
