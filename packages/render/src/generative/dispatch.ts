// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import * as v from 'valibot';
import type {FigureGalleryQueryOptions} from '../gallery/retrieval';
import {assertSafeGalleryRepoUrl, DEFAULT_GALLERY_SOURCE} from '../gallery/sync';
import {
  GalleryPatternSchema,
  GalleryTierSchema,
  GalleryVenueSchema,
  LicenseFilterSchema,
} from '../gallery/types';
import {deepFreeze} from '../immutable';
import {digest} from '../source/catalog';
import type {AuditPacket} from './audit';
import {VisualOptionsSchema, type BitmapRenderBrief, type InductionPacket, type VisualOptions} from './types';

export const RUNTIME_MODES = ['ar-native', 'marlin-agent-core', 'ts-ecosystem', 'hybrid'] as const;
export const DISPATCH_STAGES = ['induce-style', 'generate-bitmap', 'audit-fidelity'] as const;
export const DISPATCH_PROTOCOL = 'de.render.dispatch.v1' as const;

const nonempty = v.pipe(
  v.string(),
  v.check(value => value.trim().length > 0, 'Expected nonempty text'),
);

const slugId = v.pipe(
  nonempty,
  v.check(value => /^[a-z0-9][a-z0-9._-]{0,63}$/.test(value), 'Expected lowercase slug identifier'),
);

export const RenderGalleryPresetSchema = v.pipe(
  v.strictObject({
    id: slugId,
    label: nonempty,
    venues: v.optional(v.pipe(v.array(GalleryVenueSchema), v.minLength(1), v.readonly())),
    patterns: v.optional(v.pipe(v.array(GalleryPatternSchema), v.minLength(1), v.readonly())),
    tiers: v.optional(v.pipe(v.array(GalleryTierSchema), v.minLength(1), v.readonly())),
    awardsOnly: v.optional(v.boolean()),
    years: v.optional(v.pipe(v.array(v.pipe(v.number(), v.integer())), v.minLength(1), v.readonly())),
    licenseFilter: v.optional(LicenseFilterSchema),
    aspectRatio: v.optional(v.picklist(['any', 'landscape', 'portrait', 'square'])),
    limit: v.optional(v.pipe(v.number(), v.integer(), v.minValue(1), v.maxValue(16))),
    extraKeywords: v.optional(v.pipe(v.array(nonempty), v.readonly())),
    visual: v.optional(VisualOptionsSchema),
  }),
  v.readonly(),
);

/**
 * Marlin Agent Core routing aliases only — NEVER API keys, URLs with tokens, or credentials.
 * Marlin owns its TOML [models.*] and secret resolution in marlin-agent-core.
 */
export const MarlinRouteConfigSchema = v.pipe(
  v.strictObject({
    activeModel: v.optional(nonempty),
    visionModelAlias: v.optional(nonempty),
    imageModelAlias: v.optional(nonempty),
    profile: v.optional(nonempty),
  }),
  v.readonly(),
);

export const RenderGalleryProfileSchema = v.pipe(
  v.strictObject({
    moduleId: slugId,
    runtimeMode: v.optional(v.picklist(RUNTIME_MODES)),
    gallerySource: v.optional(
      v.pipe(
        v.strictObject({
          repoUrl: v.optional(
            v.pipe(
              nonempty,
              v.check(value => {
                try {
                  assertSafeGalleryRepoUrl(value);
                  return true;
                } catch {
                  return false;
                }
              }, 'Unsafe or credential-bearing gallery repoUrl'),
            ),
          ),
          commit: v.optional(
            v.pipe(
              nonempty,
              v.check(value => /^[0-9a-f]{40}$/i.test(value), 'Expected 40-char Git commit SHA'),
            ),
          ),
        }),
        v.readonly(),
      ),
    ),
    marlin: v.optional(MarlinRouteConfigSchema),
    visual: v.optional(VisualOptionsSchema),
    requireAudit: v.optional(v.boolean()),
    presets: v.pipe(
      v.array(RenderGalleryPresetSchema),
      v.minLength(1),
      v.check(
        items => new Set(items.map(i => i.id)).size === items.length,
        'Duplicate preset id in RenderGalleryProfile',
      ),
      v.readonly(),
    ),
  }),
  v.readonly(),
);

export type RuntimeMode = (typeof RUNTIME_MODES)[number];
export type DispatchStage = (typeof DISPATCH_STAGES)[number];
export type RenderGalleryPreset = v.InferOutput<typeof RenderGalleryPresetSchema>;
export type MarlinRouteConfig = v.InferOutput<typeof MarlinRouteConfigSchema>;
export type RenderGalleryProfileInput = v.InferOutput<typeof RenderGalleryProfileSchema>;

export interface RenderGalleryProfile {
  readonly moduleId: string;
  readonly runtimeMode: RuntimeMode;
  readonly gallerySource: {readonly repoUrl: string; readonly commit: string};
  readonly marlin?: MarlinRouteConfig;
  readonly visual?: VisualOptions;
  readonly requireAudit: boolean;
  readonly presets: readonly RenderGalleryPreset[];
  readonly profileSHA256: string;
}

/**
 * Validate and freeze a mechanism/module RenderGalleryProfile (typically projected
 * from a DE Scheme interface.ss declaration). Defaults to runtimeMode: 'ar-native'.
 */
export function defineRenderGalleryProfile(raw: unknown): RenderGalleryProfile {
  const parsed = v.parse(RenderGalleryProfileSchema, raw);
  const normalized = {
    moduleId: parsed.moduleId,
    runtimeMode: parsed.runtimeMode ?? ('ar-native' as const),
    gallerySource: {
      repoUrl: parsed.gallerySource?.repoUrl ?? DEFAULT_GALLERY_SOURCE.repoUrl,
      commit: (parsed.gallerySource?.commit ?? DEFAULT_GALLERY_SOURCE.commit).toLowerCase(),
    },
    ...(parsed.marlin ? {marlin: parsed.marlin} : {}),
    ...(parsed.visual ? {visual: parsed.visual} : {}),
    requireAudit: parsed.requireAudit ?? true,
    presets: parsed.presets,
  };
  return deepFreeze(
    structuredClone({
      ...normalized,
      profileSHA256: digest(JSON.stringify(normalized)),
    }),
  );
}

/** Convert a declared RenderGalleryPreset into Gallery query options. */
export function presetToGalleryQueryOptions(preset: RenderGalleryPreset): FigureGalleryQueryOptions {
  return deepFreeze({
    ...(preset.venues ? {venues: [...preset.venues]} : {}),
    ...(preset.patterns ? {patterns: [...preset.patterns]} : {}),
    ...(preset.tiers ? {tiers: [...preset.tiers]} : {}),
    ...(preset.awardsOnly !== undefined ? {awardsOnly: preset.awardsOnly} : {}),
    ...(preset.years ? {years: [...preset.years]} : {}),
    ...(preset.licenseFilter ? {licenseFilter: preset.licenseFilter} : {}),
    ...(preset.aspectRatio ? {aspectRatio: preset.aspectRatio} : {}),
    ...(preset.limit !== undefined ? {limit: preset.limit} : {}),
    ...(preset.extraKeywords ? {extraKeywords: [...preset.extraKeywords]} : {}),
  });
}

export type DispatchPayload =
  | {readonly stage: 'induce-style'; readonly packet: InductionPacket}
  | {readonly stage: 'generate-bitmap'; readonly brief: BitmapRenderBrief}
  | {readonly stage: 'audit-fidelity'; readonly packet: AuditPacket};

export interface RenderDispatchEnvelope {
  readonly protocol: typeof DISPATCH_PROTOCOL;
  readonly runtimeMode: RuntimeMode;
  readonly moduleId: string;
  readonly presetId: string;
  readonly profileSHA256: string;
  readonly stage: DispatchStage;
  readonly routeHint: {
    readonly target: 'host-agent-native' | 'marlin-agent-core';
    readonly modelAlias?: string;
    readonly marlinProfile?: string;
  };
  readonly payload: DispatchPayload;
  readonly envelopeSHA256: string;
}

/**
 * Construct a versioned, credential-free dispatch envelope for either:
 * - Layer 1 (ar-native): fulfilled directly by the active host LLM/Agent environment;
 * - Layer 2 (marlin-agent-core): handed to Marlin Agent Core to route via its TOML [models.*].
 */
export function createDispatchEnvelope(
  profile: RenderGalleryProfile,
  presetId: string,
  payload: DispatchPayload,
  runtimeModeOverride?: RuntimeMode,
): RenderDispatchEnvelope {
  const preset = profile.presets.find(p => p.id === presetId);
  if (!preset) {
    throw new Error(`Unknown preset "${presetId}" in RenderGalleryProfile "${profile.moduleId}"`);
  }
  const runtimeMode = runtimeModeOverride ?? profile.runtimeMode;
  const modelAlias =
    runtimeMode === 'marlin-agent-core'
      ? payload.stage === 'generate-bitmap'
        ? (profile.marlin?.imageModelAlias ?? profile.marlin?.activeModel)
        : (profile.marlin?.visionModelAlias ?? profile.marlin?.activeModel)
      : undefined;

  const core = {
    protocol: DISPATCH_PROTOCOL,
    runtimeMode,
    moduleId: profile.moduleId,
    presetId: preset.id,
    profileSHA256: profile.profileSHA256,
    stage: payload.stage,
    routeHint: {
      target: runtimeMode === 'marlin-agent-core' ? ('marlin-agent-core' as const) : ('host-agent-native' as const),
      ...(modelAlias ? {modelAlias} : {}),
      ...(runtimeMode === 'marlin-agent-core' && profile.marlin?.profile
        ? {marlinProfile: profile.marlin.profile}
        : {}),
    },
    payload,
  };

  return deepFreeze({
    ...core,
    envelopeSHA256: digest(JSON.stringify(core)),
  });
}
