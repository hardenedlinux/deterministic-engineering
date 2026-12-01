// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import {existsSync, readdirSync, readFileSync, statSync} from 'node:fs';
import path from 'node:path';
import * as v from 'valibot';
import {deepFreeze} from '../immutable';
import {digest} from '../source/catalog';
import {
  RenderGalleryPresetSchema,
  RUNTIME_MODES,
  type RenderGalleryPreset,
  type RuntimeMode,
} from './dispatch';
import {deriveImageProfilePath, loadScopeImageProfile} from './image-profile';
import {RENDER_SCOPE_KINDS, VisualOptionsSchema, type RenderScopeKind} from './types';

export {RENDER_SCOPE_KINDS, type RenderScopeKind};

const nonempty = v.pipe(
  v.string(),
  v.check(value => value.trim().length > 0, 'Expected nonempty text'),
);

/**
 * Open-extensible explanatory figure/illustration artifact for any project, module,
 * directory, subdomain, or case. renderKind is open text (never a closed taxonomy).
 */
export const RenderArtifactSpecSchema = v.pipe(
  v.strictObject({
    id: nonempty,
    renderKind: nonempty,
    title: v.optional(nonempty),
    purpose: v.optional(nonempty),
    targetImage: nonempty,
    preset: v.optional(RenderGalleryPresetSchema),
    visual: v.optional(VisualOptionsSchema),
    promptHint: v.optional(nonempty),
  }),
  v.readonly(),
);

export const RenderSubjectSpecSchema = v.pipe(
  v.strictObject({
    identity: nonempty,
    scopeKind: v.optional(v.picklist(RENDER_SCOPE_KINDS)),
    subjectPath: v.optional(nonempty),
    domain: v.optional(nonempty),
    subdomain: v.optional(nonempty),
    caseDir: v.optional(nonempty),
    title: v.optional(nonempty),
    galleryProfile: v.optional(RenderGalleryPresetSchema),
    visual: v.optional(VisualOptionsSchema),
    targetImage: v.optional(nonempty),
    artifacts: v.optional(v.pipe(v.array(RenderArtifactSpecSchema), v.minLength(1), v.readonly())),
    runtimeMode: v.optional(v.picklist(RUNTIME_MODES)),
    promptHint: v.optional(nonempty),
    scopeImageProfileBound: v.optional(v.boolean()),
  }),
  v.readonly(),
);

/** Alias retained for backward compatibility with case-oriented callers. */
export const CaseGallerySpecSchema = RenderSubjectSpecSchema;

export type RenderArtifactSpec = v.InferOutput<typeof RenderArtifactSpecSchema>;
export type RenderSubjectSpec = v.InferOutput<typeof RenderSubjectSpecSchema>;
export type CaseGallerySpec = RenderSubjectSpec;
export type GalleryCoverageStatus =
  | 'present'
  | 'unprofiled-image'
  | 'missing-image'
  | 'undeclared-gallery-profile';

export interface GalleryArtifactStatus {
  readonly id: string;
  readonly renderKind: string;
  readonly targetImage: string;
  readonly profileFile: string;
  readonly present: boolean;
  readonly profileValid?: boolean;
}

export interface GalleryCoverageObligation {
  readonly identity: string;
  readonly scopeKind: RenderScopeKind;
  readonly subjectPath: string;
  readonly domain?: string;
  readonly subdomain?: string;
  readonly caseDir: string;
  readonly title?: string;
  readonly status: GalleryCoverageStatus;
  readonly targetImage: string;
  readonly artifacts: readonly GalleryArtifactStatus[];
  readonly scopeImageProfileBound?: boolean;
  readonly declaredPresetId?: string;
  readonly suggestedPreset: RenderGalleryPreset;
  readonly runtimeMode: RuntimeMode;
  readonly schemeDeclarationSnippet: string;
  readonly progressivePrompt: string;
}

export interface GalleryCoverageReport {
  readonly kind: 'gallery-coverage-report';
  readonly total: number;
  readonly present: number;
  readonly unprofiledImage: number;
  readonly missingImage: number;
  readonly undeclaredProfile: number;
  readonly coverageRatio: number;
  readonly obligations: readonly GalleryCoverageObligation[];
  readonly reportSHA256: string;
}

export function suggestGalleryPresetForScope(
  scopeKind: RenderScopeKind,
  domain = '',
  subdomain = '',
): RenderGalleryPreset {
  const d = domain.toLowerCase();
  const s = subdomain.toLowerCase();
  if (scopeKind === 'project' || scopeKind === 'directory' || scopeKind === 'module') {
    return deepFreeze({
      id: 'iclr-framework',
      label: 'ICLR / NeurIPS Modular Architecture & Directory Overview',
      venues: ['iclr', 'neurips'] as const,
      patterns: ['architecture', 'framework'] as const,
      tiers: ['oral', 'spotlight'] as const,
      licenseFilter: 'cc-by-only' as const,
      aspectRatio: 'landscape' as const,
      limit: 4,
    });
  }
  if (d === 'engineering' && ['concurrency', 'parallel', 'gc'].includes(s)) {
    return deepFreeze({
      id: 'cvpr-pipeline',
      label: 'CVPR / ICML Multi-Stage Pipeline',
      venues: ['cvpr', 'icml'] as const,
      patterns: ['pipeline', 'architecture'] as const,
      licenseFilter: 'all' as const,
      aspectRatio: 'landscape' as const,
      limit: 4,
    });
  }
  if (d === 'threat') {
    return deepFreeze({
      id: 'neurips-conceptual',
      label: 'NeurIPS / ACL Conceptual Narrative',
      venues: ['neurips', 'acl', 'iclr'] as const,
      patterns: ['conceptual', 'teaser'] as const,
      licenseFilter: 'all' as const,
      aspectRatio: 'landscape' as const,
      limit: 4,
    });
  }
  return deepFreeze({
    id: 'iclr-framework',
    label: 'ICLR / NeurIPS Architectural Framework',
    venues: ['iclr', 'neurips'] as const,
    patterns: ['architecture', 'framework'] as const,
    tiers: ['oral', 'spotlight'] as const,
    licenseFilter: 'cc-by-only' as const,
    aspectRatio: 'landscape' as const,
    limit: 4,
  });
}

export function suggestGalleryPresetForDomain(domain: string, subdomain: string): RenderGalleryPreset {
  return suggestGalleryPresetForScope('case', domain, subdomain);
}

function buildSchemeDeclarationSnippet(
  spec: RenderSubjectSpec,
  scopeKind: RenderScopeKind,
  subjectPath: string,
  preset: RenderGalleryPreset,
  targetImage: string,
  runtimeMode: RuntimeMode,
): string {
  const venues = (preset.venues ?? ['iclr', 'neurips']).join(' ');
  const patterns = (preset.patterns ?? ['architecture', 'framework']).join(' ');
  const tiersLine = preset.tiers?.length ? `\n      tiers: '(${preset.tiers.join(' ')})` : '';
  const defaultRenderKind =
    scopeKind === 'project'
      ? 'project-architecture-overview'
      : scopeKind === 'directory'
        ? 'directory-structure-map'
        : scopeKind === 'module'
          ? 'module-responsibility-diagram'
          : 'case-mechanism-explainer';
  const hint =
    spec.promptHint ??
    `Explain ${spec.title ?? spec.identity} (${scopeKind} at ${subjectPath}): responsibilities, components, interactions, and honest evidence boundaries.`;
  return [
    '  gallery-profile:',
    `  (.o scope-kind: '${scopeKind}`,
    `      subject-path: "${subjectPath}"`,
    `      preset-id: "${preset.id}"`,
    `      venues: '(${venues})`,
    `      patterns: '(${patterns})${tiersLine}`,
    `      license-filter: '${preset.licenseFilter ?? 'cc-by-only'}`,
    `      runtime-mode: '${runtimeMode}`,
    `      target-image: "${targetImage}"`,
    '      artifacts:',
    '      (list',
    `        (.o id: "overview"`,
    `            render-kind: "${defaultRenderKind}"`,
    `            target-image: "${targetImage}"))`,
    '      visual:',
    "      (.o style: 'editorial-illustrated",
    "          text-density: 'minimal",
    "          metaphor-mode: 'narrative-scene",
    "          color-mood: 'vibrant-editorial",
    '          max-words-per-label: 4)',
    `      prompt-hint: "${hint.replace(/"/g, '\\"')}")`,
  ].join('\n');
}

export interface EvaluateGalleryCoverageOptions {
  readonly rootDir?: string;
  readonly imageExists?: (subjectPath: string, targetImage: string) => boolean;
  /**
   * When true, any materialized image MUST also have a valid co-located
   * ScopeImageProfile (`<stem>.profile.json`) whose `imageSHA256` matches the
   * image bytes on disk; otherwise status becomes `'unprofiled-image'`.
   */
  readonly requireImageProfile?: boolean;
  readonly profileExists?: (subjectPath: string, profileFile: string, targetImage: string) => boolean;
}

/**
 * Evaluate explanatory render / gallery coverage across ANY set of projects, modules,
 * directories, subdomains, or cases, emitting progressive natural-language LLM entrypoints
 * so no unit's explanatory diagrams are omitted.
 */
export function evaluateRenderCoverage(
  rawSubjects: readonly unknown[],
  options: EvaluateGalleryCoverageOptions = {},
): GalleryCoverageReport {
  const subjects = rawSubjects.map(entry => v.parse(RenderSubjectSpecSchema, entry));
  const rootDir = options.rootDir ? path.resolve(options.rootDir) : undefined;
  const requireImageProfile = options.requireImageProfile ?? false;
  const checkImage =
    options.imageExists ??
    ((subjectPath: string, targetImage: string) => {
      if (!rootDir) return false;
      return existsSync(path.join(rootDir, subjectPath, targetImage));
    });
  const checkProfile =
    options.profileExists ??
    ((subjectPath: string, profileFile: string, targetImage: string) => {
      if (!rootDir) return false;
      const profileAbs = path.join(rootDir, subjectPath, profileFile);
      const imageAbs = path.join(rootDir, subjectPath, targetImage);
      try {
        loadScopeImageProfile(profileAbs, imageAbs);
        return true;
      } catch {
        return false;
      }
    });

  let present = 0;
  let unprofiledImage = 0;
  let missingImage = 0;
  let undeclaredProfile = 0;

  const obligations: GalleryCoverageObligation[] = subjects.map(spec => {
    const scopeKind: RenderScopeKind = spec.scopeKind ?? (spec.caseDir ? 'case' : 'module');
    const subjectPath = spec.subjectPath ?? spec.caseDir ?? spec.identity;
    const defaultTargetImage = spec.targetImage ?? 'figure.png';
    const runtimeMode: RuntimeMode = spec.runtimeMode ?? 'ar-native';
    const suggestedPreset =
      spec.galleryProfile ?? suggestGalleryPresetForScope(scopeKind, spec.domain, spec.subdomain);

    const declaredArtifacts: readonly RenderArtifactSpec[] = spec.artifacts?.length
      ? spec.artifacts
      : [
          {
            id: 'overview',
            renderKind:
              scopeKind === 'project'
                ? 'project-architecture-overview'
                : scopeKind === 'directory'
                  ? 'directory-structure-map'
                  : scopeKind === 'module'
                    ? 'module-responsibility-diagram'
                    : 'case-mechanism-explainer',
            targetImage: defaultTargetImage,
          },
        ];

    const artifactStatuses: GalleryArtifactStatus[] = declaredArtifacts.map(art => {
      const imagePresent = checkImage(subjectPath, art.targetImage);
      const profileFile = deriveImageProfilePath(art.targetImage);
      const profileValid =
        requireImageProfile && imagePresent
          ? checkProfile(subjectPath, profileFile, art.targetImage)
          : undefined;
      return {
        id: art.id,
        renderKind: art.renderKind,
        targetImage: art.targetImage,
        profileFile,
        present: imagePresent,
        ...(profileValid !== undefined ? {profileValid} : {}),
      };
    });

    const missingArtifacts = artifactStatuses.filter(a => !a.present);
    const unprofiledArtifacts = requireImageProfile
      ? artifactStatuses.filter(a => a.present && !a.profileValid)
      : [];
    const hasProfile = Boolean(spec.galleryProfile || spec.artifacts?.length);
    const status: GalleryCoverageStatus = !hasProfile
      ? 'undeclared-gallery-profile'
      : missingArtifacts.length > 0
        ? 'missing-image'
        : unprofiledArtifacts.length > 0
          ? 'unprofiled-image'
          : 'present';

    if (status === 'present') present++;
    else if (status === 'unprofiled-image') unprofiledImage++;
    else if (status === 'missing-image') missingImage++;
    else undeclaredProfile++;

    const schemeDeclarationSnippet = buildSchemeDeclarationSnippet(
      spec,
      scopeKind,
      subjectPath,
      suggestedPreset,
      defaultTargetImage,
      runtimeMode,
    );

    const missingList = missingArtifacts.map(a => `${a.targetImage} (${a.renderKind})`).join(', ');
    const unprofiledList = unprofiledArtifacts.map(a => `${a.targetImage} -> ${a.profileFile}`).join(', ');
    const progressivePrompt =
      status === 'present'
        ? `${scopeKind} "${spec.identity}" (${subjectPath}) has declared gallery-profile "${suggestedPreset.id}" and all ${artifactStatuses.length} explanatory figure(s) materialized${requireImageProfile ? ' with verified ScopeImageProfile(s)' : ''}.`
        : status === 'unprofiled-image'
          ? `${scopeKind} "${spec.identity}" (${subjectPath}) has rendered image(s) on disk without valid SHA-256 bound ScopeImageProfile(s): ${unprofiledList}. Run real @deterministic-engineering/render (/gallery + /generative) reference retrieval and StyleGrammar induction, choose a mechanism-first layoutArchetype, write ${unprofiledArtifacts[0]?.profileFile ?? 'figure.profile.json'} via buildScopeImageProfile/writeScopeImageProfile, and export \`image-profile:\` on the module's interface.ss Scope.`
          : status === 'missing-image'
            ? `${scopeKind} "${spec.identity}" (${subjectPath}) declares gallery-profile "${suggestedPreset.id}" (${suggestedPreset.label}), but is missing explanatory figure(s): ${missingList}. Run @deterministic-engineering/render (/gallery + /generative) in "${runtimeMode}" mode to retrieve top-conference references, induce StyleGrammar, generate the missing diagram(s), write ScopeImageProfile(s), and record FidelityAuditReport(s).`
            : `${scopeKind} "${spec.identity}" (${subjectPath}) has no declared gallery-profile yet. Step 1: declare a sealed \`gallery-profile:\` value (suggested preset "${suggestedPreset.id}", open \`render-kind\` artifacts) in its Scheme interface/objects declaration. Step 2: run @deterministic-engineering/render (/gallery + /generative) in "${runtimeMode}" mode to generate and audit "${subjectPath}/${defaultTargetImage}" + "${subjectPath}/${deriveImageProfilePath(defaultTargetImage)}" so this ${scopeKind} is visually explained without omission.`;

    return {
      identity: spec.identity,
      scopeKind,
      subjectPath,
      ...(spec.domain ? {domain: spec.domain} : {}),
      ...(spec.subdomain ? {subdomain: spec.subdomain} : {}),
      caseDir: subjectPath,
      ...(spec.title ? {title: spec.title} : {}),
      status,
      targetImage: defaultTargetImage,
      artifacts: artifactStatuses,
      ...(spec.scopeImageProfileBound !== undefined
        ? {scopeImageProfileBound: spec.scopeImageProfileBound}
        : {}),
      ...(spec.galleryProfile ? {declaredPresetId: spec.galleryProfile.id} : {}),
      suggestedPreset,
      runtimeMode,
      schemeDeclarationSnippet,
      progressivePrompt,
    };
  });

  const total = obligations.length;
  const coverageRatio = total === 0 ? 1 : Number((present / total).toFixed(4));
  const core = {
    kind: 'gallery-coverage-report' as const,
    total,
    present,
    unprofiledImage,
    missingImage,
    undeclaredProfile,
    coverageRatio,
    obligations,
  };

  return deepFreeze({
    ...core,
    reportSHA256: digest(JSON.stringify(core)),
  });
}

export const evaluateGalleryCoverage = evaluateRenderCoverage;

function extractFirstMatch(source: string, re: RegExp): string | undefined {
  const m = source.match(re);
  return m?.[1]?.trim() || undefined;
}

function parseSymbolList(raw?: string): string[] | undefined {
  if (!raw) return undefined;
  const items = raw.trim().split(/\s+/).filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function parseGalleryProfileFromScheme(
  text: string,
  fallbackLabel: string,
): {
  galleryProfile?: RenderGalleryPreset;
  targetImage?: string;
  runtimeMode?: RuntimeMode;
  promptHint?: string;
} {
  const gpIdx = text.indexOf('gallery-profile:');
  if (gpIdx === -1) return {};
  const slice = text.slice(gpIdx);
  const presetId = extractFirstMatch(slice, /\bpreset-id:\s+"([^"]+)"/) ?? 'iclr-framework';
  const venues = parseSymbolList(extractFirstMatch(slice, /\bvenues:\s+'\(([^)]+)\)/));
  const patterns = parseSymbolList(extractFirstMatch(slice, /\bpatterns:\s+'\(([^)]+)\)/));
  const tiers = parseSymbolList(extractFirstMatch(slice, /\btiers:\s+'\(([^)]+)\)/));
  const licenseFilter = extractFirstMatch(slice, /\blicense-filter:\s+'([a-z0-9-]+)/);
  const rm = extractFirstMatch(slice, /\bruntime-mode:\s+'([a-z0-9-]+)/);
  const targetImage = extractFirstMatch(slice, /\btarget-image:\s+"([^"]+)"/);
  const promptHint = extractFirstMatch(slice, /\bprompt-hint:\s+"([^"]+)"/);
  const runtimeMode: RuntimeMode | undefined =
    rm === 'ar-native' || rm === 'marlin-agent-core' ? rm : undefined;

  const galleryProfile = v.parse(RenderGalleryPresetSchema, {
    id: presetId,
    label: `${presetId} (${fallbackLabel})`,
    ...(venues ? {venues} : {}),
    ...(patterns ? {patterns} : {}),
    ...(tiers ? {tiers} : {}),
    ...(licenseFilter === 'all' || licenseFilter === 'cc-by-only' ? {licenseFilter} : {}),
  });

  return {galleryProfile, targetImage, runtimeMode, promptHint};
}

/**
 * Scan a Quint subdomain models root (<root>/<domain>/<subdomain>/<case>/objects.ss)
 * and evaluate declarative gallery-profile, Scope image-profile binding, and figure coverage.
 */
export function scanQuintModelsGalleryCoverage(
  modelsRoot: string,
  options: {readonly requireImageProfile?: boolean} = {},
): GalleryCoverageReport {
  const root = path.resolve(modelsRoot);
  const specs: RenderSubjectSpec[] = [];

  for (const domain of readdirSync(root).sort()) {
    const domainPath = path.join(root, domain);
    if (!statSync(domainPath).isDirectory()) continue;
    for (const subdomain of readdirSync(domainPath).sort()) {
      const subdomainPath = path.join(domainPath, subdomain);
      if (!statSync(subdomainPath).isDirectory()) continue;
      for (const caseName of readdirSync(subdomainPath).sort()) {
        const casePath = path.join(subdomainPath, caseName);
        if (!statSync(casePath).isDirectory()) continue;
        const objectsFile = path.join(casePath, 'objects.ss');
        if (!existsSync(objectsFile)) continue;

        const text = readFileSync(objectsFile, 'utf8');
        const interfaceFile = path.join(casePath, 'interface.ss');
        const interfaceText = existsSync(interfaceFile) ? readFileSync(interfaceFile, 'utf8') : '';
        const identity = extractFirstMatch(text, /\bidentity:\s+'([A-Za-z0-9._-]+)/) ?? `${domain}.${subdomain}.${caseName}`;
        const title = extractFirstMatch(text, /\btitle:\s+"([^"]+)"/);
        const caseDir = path.posix.join(domain, subdomain, caseName);
        const parsed = parseGalleryProfileFromScheme(text, `${domain}/${subdomain}`);
        const scopeImageProfileBound = /\bimage-profile:\s/.test(interfaceText);

        specs.push({
          identity,
          scopeKind: 'case',
          subjectPath: caseDir,
          domain,
          subdomain,
          caseDir,
          ...(title ? {title} : {}),
          ...(parsed.galleryProfile ? {galleryProfile: parsed.galleryProfile} : {}),
          ...(parsed.targetImage ? {targetImage: parsed.targetImage} : {}),
          ...(parsed.runtimeMode ? {runtimeMode: parsed.runtimeMode} : {}),
          ...(parsed.promptHint ? {promptHint: parsed.promptHint} : {}),
          scopeImageProfileBound,
        });
      }
    }
  }

  return evaluateRenderCoverage(specs, {
    rootDir: root,
    ...(options.requireImageProfile !== undefined
      ? {requireImageProfile: options.requireImageProfile}
      : {}),
  });
}

/**
 * Scan a directory of Scheme modules (e.g. ./library/<module>/) and evaluate
 * explanatory module/directory render coverage across every module.
 */
export function scanDirectoryModulesRenderCoverage(
  modulesRoot: string,
  options: {readonly requireImageProfile?: boolean} = {},
): GalleryCoverageReport {
  const root = path.resolve(modulesRoot);
  const specs: RenderSubjectSpec[] = [];
  for (const name of readdirSync(root).sort()) {
    const dir = path.join(root, name);
    if (!statSync(dir).isDirectory()) continue;
    const files = ['interface.ss', 'objects.ss']
      .map(f => path.join(dir, f))
      .filter(f => existsSync(f));
    if (files.length === 0) continue;
    const combined = files.map(f => readFileSync(f, 'utf8')).join('\n');
    const identity = extractFirstMatch(combined, /\bidentity:\s+'([A-Za-z0-9._-]+)/) ?? name;
    const parsed = parseGalleryProfileFromScheme(combined, name);
    const scopeImageProfileBound = /\bimage-profile:\s/.test(combined);
    specs.push({
      identity,
      scopeKind: 'module',
      subjectPath: name,
      ...(parsed.galleryProfile ? {galleryProfile: parsed.galleryProfile} : {}),
      ...(parsed.targetImage ? {targetImage: parsed.targetImage} : {}),
      ...(parsed.runtimeMode ? {runtimeMode: parsed.runtimeMode} : {}),
      ...(parsed.promptHint ? {promptHint: parsed.promptHint} : {}),
      scopeImageProfileBound,
    });
  }
  return evaluateRenderCoverage(specs, {
    rootDir: root,
    ...(options.requireImageProfile !== undefined
      ? {requireImageProfile: options.requireImageProfile}
      : {}),
  });
}
