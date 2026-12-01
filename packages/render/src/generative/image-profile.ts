// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import * as v from 'valibot';
import type {GalleryProvenance, ReferenceAttribution, ReferencePack} from '../gallery/types';
import {deepFreeze} from '../immutable';
import {digest} from '../source/catalog';
import type {FidelityAuditReport} from './audit';
import {
  EXPLANATION_DEPTHS,
  LAYOUT_ARCHETYPES,
  RENDER_SCOPE_KINDS,
  StyleGrammarInputSchema,
  VisualOptionsSchema,
  type ExplanationDepth,
  type LayoutArchetype,
  type RenderScopeKind,
  type StyleGrammar,
  type VisualOptions,
} from './types';

const nonempty = v.pipe(
  v.string(),
  v.check(value => value.trim().length > 0, 'Expected nonempty text'),
);

const uniqueNonemptyList = v.pipe(
  v.array(nonempty),
  v.minLength(1),
  v.check(items => new Set(items).size === items.length, 'Expected unique entries'),
  v.readonly(),
);

export const ScopeImageReferenceSchema = v.pipe(
  v.strictObject({
    id: nonempty,
    venue: nonempty,
    year: v.pipe(v.number(), v.integer()),
    pattern: nonempty,
    title: nonempty,
    paperUrl: nonempty,
    imagePath: nonempty,
    sha256: nonempty,
    licenseClassification: nonempty,
  }),
  v.readonly(),
);

/**
 * First-class Scope-bound Image Profile artifact (`figure.profile.json`),
 * paired 1-to-1 with a module/directory/project/case Scope (`interface.ss`)
 * and its co-located rendered image (`figure.png`).
 */
export const ScopeImageProfileSchema = v.pipe(
  v.strictObject({
    kind: v.literal('scope-image-profile'),
    version: v.literal('v1'),
    scopeIdentity: nonempty,
    scopeKind: v.picklist(RENDER_SCOPE_KINDS),
    subjectPath: nonempty,
    targetImage: nonempty,
    imageSHA256: nonempty,
    layoutArchetype: v.picklist(LAYOUT_ARCHETYPES),
    explanationDepth: v.picklist(EXPLANATION_DEPTHS),
    mechanismPrimitives: uniqueNonemptyList,
    gallery: v.pipe(
      v.strictObject({
        repoUrl: v.optional(nonempty),
        commit: v.optional(nonempty),
        indexSHA256: nonempty,
        packSHA256: nonempty,
        references: v.pipe(v.array(ScopeImageReferenceSchema), v.minLength(1), v.readonly()),
      }),
      v.readonly(),
    ),
    visual: v.optional(VisualOptionsSchema),
    styleGrammar: v.pipe(
      v.strictObject({
        ...StyleGrammarInputSchema.entries,
        grammarSHA256: nonempty,
      }),
      v.readonly(),
    ),
    briefSHA256: nonempty,
    generator: v.pipe(
      v.strictObject({
        mode: nonempty,
        runtime: nonempty,
        model: nonempty,
      }),
      v.readonly(),
    ),
    auditVerdict: v.optional(v.picklist(['acceptable-candidate', 'needs-revision', 'rejected'])),
    auditSHA256: v.optional(nonempty),
    profileSHA256: nonempty,
  }),
  v.readonly(),
);

export type ScopeImageReference = v.InferOutput<typeof ScopeImageReferenceSchema>;
export type ScopeImageProfile = v.InferOutput<typeof ScopeImageProfileSchema>;

export interface BuildScopeImageProfileParams {
  readonly scopeIdentity: string;
  readonly scopeKind: RenderScopeKind;
  readonly subjectPath: string;
  readonly targetImage: string;
  readonly imageBytes: Uint8Array;
  readonly layoutArchetype: LayoutArchetype;
  readonly explanationDepth: ExplanationDepth;
  readonly mechanismPrimitives: readonly string[];
  readonly pack: ReferencePack;
  readonly referenceImageHashes: Readonly<Record<string, string>>;
  readonly visual?: VisualOptions;
  readonly styleGrammar: StyleGrammar;
  readonly briefSHA256: string;
  readonly generator: {readonly mode: string; readonly runtime: string; readonly model: string};
  readonly audit?: FidelityAuditReport;
}

/**
 * Construct a strictly validated, SHA-256 bound ScopeImageProfile linking a module's
 * Scope (`interface.ss`) to its real Gallery references, induced StyleGrammar,
 * mechanism primitives, and rendered image bytes.
 */
export function buildScopeImageProfile(params: BuildScopeImageProfileParams): ScopeImageProfile {
  if (params.imageBytes.byteLength === 0) {
    throw new Error('Cannot build ScopeImageProfile for empty imageBytes');
  }
  const imageSHA256 = digest(params.imageBytes);
  const references: ScopeImageReference[] = params.pack.items.map(item => {
    const sha256 = params.referenceImageHashes[item.figure.id];
    if (!sha256) {
      throw new Error(`Missing materialized SHA-256 for Gallery reference: ${item.figure.id}`);
    }
    const attr: ReferenceAttribution = item.attribution;
    return {
      id: item.figure.id,
      venue: item.figure.venue,
      year: item.figure.year,
      pattern: item.figure.pattern,
      title: item.figure.title,
      paperUrl: attr.paperUrl,
      imagePath: item.figure.image,
      sha256,
      licenseClassification: attr.licenseClassification,
    };
  });

  const prov: GalleryProvenance = params.pack.provenance;
  const core = {
    kind: 'scope-image-profile' as const,
    version: 'v1' as const,
    scopeIdentity: params.scopeIdentity,
    scopeKind: params.scopeKind,
    subjectPath: params.subjectPath,
    targetImage: params.targetImage,
    imageSHA256,
    layoutArchetype: params.layoutArchetype,
    explanationDepth: params.explanationDepth,
    mechanismPrimitives: [...params.mechanismPrimitives],
    gallery: {
      ...(prov.repoUrl ? {repoUrl: prov.repoUrl} : {}),
      ...(prov.commit ? {commit: prov.commit} : {}),
      indexSHA256: prov.indexSHA256,
      packSHA256: params.pack.packSHA256,
      references,
    },
    ...(params.visual ? {visual: params.visual} : {}),
    styleGrammar: params.styleGrammar,
    briefSHA256: params.briefSHA256,
    generator: params.generator,
    ...(params.audit ? {auditVerdict: params.audit.verdict, auditSHA256: params.audit.auditSHA256} : {}),
  };

  const profileSHA256 = digest(JSON.stringify(core));
  return deepFreeze(v.parse(ScopeImageProfileSchema, {...core, profileSHA256}));
}

/**
 * Derive the co-located ScopeImageProfile filename for a target image path
 * (e.g. "figure.png" -> "figure.profile.json", "docs/arch.webp" -> "docs/arch.profile.json").
 */
export function deriveImageProfilePath(targetImage: string): string {
  const ext = path.posix.extname(targetImage);
  if (!ext) return `${targetImage}.profile.json`;
  return `${targetImage.slice(0, -ext.length)}.profile.json`;
}

/** Write a validated ScopeImageProfile (`figure.profile.json`) alongside its image. */
export function writeScopeImageProfile(profilePath: string, profile: ScopeImageProfile): string {
  const verified = v.parse(ScopeImageProfileSchema, profile);
  const {profileSHA256, ...core} = verified;
  if (digest(JSON.stringify(core)) !== profileSHA256) {
    throw new Error('ScopeImageProfile profileSHA256 integrity mismatch');
  }
  const abs = path.resolve(profilePath);
  mkdirSync(path.dirname(abs), {recursive: true});
  writeFileSync(abs, JSON.stringify(verified, null, 2) + '\n', 'utf8');
  return abs;
}

/** Load and verify a co-located ScopeImageProfile, optionally verifying image bytes on disk. */
export function loadScopeImageProfile(
  profilePath: string,
  verifyImageBytesPath?: string,
): ScopeImageProfile {
  const abs = path.resolve(profilePath);
  if (!existsSync(abs)) {
    throw new Error(`Missing ScopeImageProfile: ${abs}`);
  }
  const parsed = v.parse(ScopeImageProfileSchema, JSON.parse(readFileSync(abs, 'utf8')));
  const {profileSHA256, ...core} = parsed;
  if (digest(JSON.stringify(core)) !== profileSHA256) {
    throw new Error(`Tampered ScopeImageProfile hash mismatch: ${abs}`);
  }
  if (verifyImageBytesPath) {
    const imgAbs = path.resolve(verifyImageBytesPath);
    if (!existsSync(imgAbs)) {
      throw new Error(`Bound target image missing: ${imgAbs}`);
    }
    const actualSHA = digest(new Uint8Array(readFileSync(imgAbs)));
    if (actualSHA !== parsed.imageSHA256) {
      throw new Error(`Image bytes hash mismatch against ScopeImageProfile: ${imgAbs}`);
    }
  }
  return deepFreeze(parsed);
}
