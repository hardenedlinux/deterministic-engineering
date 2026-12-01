// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import sharp, {type OverlayOptions} from 'sharp';
import {deepFreeze} from '../immutable';
import {compressPNG, type PNGCompression, type PNGCompressionReceipt} from '../png';
import {digest} from '../source/catalog';
import {encodeWebP, type WebPCompression, type WebPCompressionReceipt} from '../webp';
import type {FidelityAuditReport} from './audit';
import type {GenerativeReceipt} from './types';

export interface ComparisonCandidate {
  readonly presetName: string;
  readonly label: string;
  readonly png: Uint8Array;
  readonly receipt: GenerativeReceipt;
  readonly audit?: FidelityAuditReport;
}

export interface ComparisonSheetOptions {
  readonly title?: string;
  readonly subtitle?: string;
  readonly columns?: 2 | 3;
  readonly tileWidth?: number;
  readonly allowMixedInputs?: boolean;
  readonly pngCompression?: PNGCompression | false;
  readonly webp?: WebPCompression | false;
}

export interface ComparisonSheetEntryReceipt {
  readonly presetName: string;
  readonly label: string;
  readonly grammarName: string;
  readonly grammarSHA256: string;
  readonly briefSHA256: string;
  readonly packSHA256: string;
  readonly pngSHA256: string;
  readonly generator: GenerativeReceipt['generator'];
  readonly auditVerdict?: FidelityAuditReport['verdict'];
  readonly auditSHA256?: string;
}

export interface ComparisonReceipt {
  readonly kind: 'generative-comparison-sheet';
  readonly deterministic: false;
  readonly authority: 'candidate-comparison-only';
  readonly inputBindingSHA256: string | 'mixed';
  readonly title: string;
  readonly candidates: readonly ComparisonSheetEntryReceipt[];
  readonly output: {
    readonly width: number;
    readonly height: number;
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

export interface ComparisonSheetResult {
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
  readonly receipt: ComparisonReceipt;
}

function escapeXml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function truncate(text: string, maxLen: number): string {
  return text.length <= maxLen ? text : text.slice(0, maxLen - 1) + '…';
}

function verdictColors(verdict?: FidelityAuditReport['verdict']): {bg: string; fg: string; border: string; text: string} {
  if (verdict === 'acceptable-candidate') {
    return {bg: '#ECFDF5', fg: '#047857', border: '#10B981', text: 'AUDIT: ACCEPTABLE CANDIDATE'};
  }
  if (verdict === 'needs-revision') {
    return {bg: '#FFFBEB', fg: '#B45309', border: '#F59E0B', text: 'AUDIT: NEEDS REVISION'};
  }
  if (verdict === 'rejected') {
    return {bg: '#FEF2F2', fg: '#B91C1C', border: '#EF4444', text: 'AUDIT: REJECTED'};
  }
  return {bg: '#F1F5F9', fg: '#475569', border: '#94A3B8', text: 'AUDIT: UNREVIEWED'};
}

function makeSheetHeaderSvg(width: number, height: number, title: string, subtitle: string): Buffer {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}">
    <rect x="0" y="0" width="${width}" height="${height}" fill="#F8FAFC"/>
    <line x1="0" y1="${height - 1}" x2="${width}" y2="${height - 1}" stroke="#CBD5E1" stroke-width="1"/>
    <text x="32" y="38" font-family="DejaVu Sans, Arial, Helvetica, sans-serif" font-size="24" font-weight="700" fill="#0F172A">${escapeXml(truncate(title, 90))}</text>
    <text x="32" y="64" font-family="DejaVu Sans, Arial, Helvetica, sans-serif" font-size="14" fill="#475569">${escapeXml(truncate(subtitle, 130))}</text>
  </svg>`;
  return Buffer.from(svg, 'utf8');
}

function makeTileHeaderSvg(width: number, height: number, candidate: ComparisonCandidate): Buffer {
  const badge = verdictColors(candidate.audit?.verdict);
  const venues = [
    ...new Set(candidate.receipt.gallery.referenceImages.map(ref => ref.attribution.venue.toUpperCase())),
  ].join('/');
  const coverageText = candidate.audit
    ? `${candidate.audit.metrics.requiredSubjectPassed}/${candidate.audit.metrics.requiredSubjectTotal} subj · ${candidate.audit.metrics.requiredRelationPassed}/${candidate.audit.metrics.requiredRelationTotal} rel`
    : `${candidate.receipt.gallery.referenceImages.length} refs (${venues || 'gallery'})`;
  const subline = `${truncate(candidate.receipt.grammarName, 48)} · ${candidate.receipt.generator.model} · ${coverageText}`;
  const badgeWidth = 220;
  const badgeX = Math.max(16, width - badgeWidth - 16);

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}">
    <rect x="0" y="0" width="${width}" height="${height}" fill="#FFFFFF"/>
    <line x1="0" y1="${height - 1}" x2="${width}" y2="${height - 1}" stroke="#E2E8F0" stroke-width="1"/>
    <text x="16" y="27" font-family="DejaVu Sans, Arial, Helvetica, sans-serif" font-size="16" font-weight="700" fill="#0F172A">${escapeXml(truncate(candidate.label, 52))}</text>
    <text x="16" y="49" font-family="DejaVu Sans, Arial, Helvetica, sans-serif" font-size="11.5" fill="#475569">${escapeXml(truncate(subline, 110))}</text>
    <rect x="${badgeX}" y="12" width="${badgeWidth}" height="24" rx="12" fill="${badge.bg}" stroke="${badge.border}" stroke-width="1.2"/>
    <text x="${badgeX + badgeWidth / 2}" y="28" text-anchor="middle" font-family="DejaVu Sans, Arial, Helvetica, sans-serif" font-size="10.5" font-weight="700" fill="${badge.fg}">${escapeXml(badge.text)}</text>
  </svg>`;
  return Buffer.from(svg, 'utf8');
}

/**
 * Stitch 2..6 multi-preset generative candidates into a clean, labeled Sharp Comparison Sheet
 * (PNG + optional lossless WebP + ComparisonReceipt) for human/agent side-by-side review.
 */
export async function composeComparisonSheet(
  candidates: readonly ComparisonCandidate[],
  options: ComparisonSheetOptions = {},
): Promise<ComparisonSheetResult> {
  if (candidates.length < 2 || candidates.length > 6) {
    throw new Error(`Comparison sheet requires between 2 and 6 candidates, got ${candidates.length}`);
  }
  const uniquePresets = new Set<string>();
  const bindingHashes = new Set<string>();
  for (const candidate of candidates) {
    if (!candidate.presetName.trim()) throw new Error('Expected nonempty presetName');
    if (uniquePresets.has(candidate.presetName)) {
      throw new Error(`Duplicate comparison presetName: ${candidate.presetName}`);
    }
    uniquePresets.add(candidate.presetName);
    bindingHashes.add(candidate.receipt.inputBindingSHA256);
    if (candidate.audit && candidate.audit.candidateSHA256 !== candidate.receipt.output.pngSHA256 && candidate.audit.candidateSHA256 !== candidate.receipt.output.webpSHA256) {
      throw new Error(`Audit report for "${candidate.presetName}" does not match candidate receipt hash`);
    }
  }
  if (!options.allowMixedInputs && bindingHashes.size > 1) {
    throw new Error('Comparison sheet candidates belong to different FigureInput bindings (set allowMixedInputs: true to override)');
  }

  const columns = options.columns ?? (candidates.length === 3 ? 3 : 2);
  const tileWidth = options.tileWidth ?? 760;
  const tileImageHeight = Math.round((tileWidth * 9) / 16);
  const tileHeaderHeight = 64;
  const tileHeight = tileHeaderHeight + tileImageHeight;
  const padding = 28;
  const gap = 24;
  const sheetHeaderHeight = 84;
  const rows = Math.ceil(candidates.length / columns);

  const width = padding * 2 + columns * tileWidth + (columns - 1) * gap;
  const height = sheetHeaderHeight + padding * 2 + rows * tileHeight + (rows - 1) * gap;

  const title = options.title ?? `Gallery Style Comparison (${candidates.length} candidates)`;
  const subtitle =
    options.subtitle ??
    `Candidate-only comparison · input=${bindingHashes.size === 1 ? [...bindingHashes][0]!.slice(0, 12) : 'mixed'} · Same semantic contract across top-conference visual grammars`;

  const composites: OverlayOptions[] = [
    {input: makeSheetHeaderSvg(width, sheetHeaderHeight, title, subtitle), left: 0, top: 0},
  ];

  for (let i = 0; i < candidates.length; i++) {
    const candidate = candidates[i]!;
    const col = i % columns;
    const row = Math.floor(i / columns);
    const left = padding + col * (tileWidth + gap);
    const top = sheetHeaderHeight + padding + row * (tileHeight + gap);

    const resizedImage = await sharp(candidate.png)
      .resize({
        width: tileWidth,
        height: tileImageHeight,
        fit: 'contain',
        background: {r: 255, g: 255, b: 255, alpha: 1},
      })
      .png()
      .toBuffer();

    const frameSvg = Buffer.from(
      `<svg xmlns="http://www.w3.org/2000/svg" width="${tileWidth + 2}" height="${tileHeight + 2}">
        <rect x="0.5" y="0.5" width="${tileWidth + 1}" height="${tileHeight + 1}" rx="6" fill="none" stroke="#CBD5E1" stroke-width="1.5"/>
      </svg>`,
      'utf8',
    );

    composites.push(
      {input: makeTileHeaderSvg(tileWidth, tileHeaderHeight, candidate), left, top},
      {input: resizedImage, left, top: top + tileHeaderHeight},
      {input: frameSvg, left: Math.max(0, left - 1), top: Math.max(0, top - 1)},
    );
  }

  const rawSheetPng = await sharp({
    create: {width, height, channels: 4, background: {r: 241, g: 245, b: 249, alpha: 1}},
  })
    .composite(composites)
    .png()
    .toBuffer();

  const pngEncoded = await compressPNG(rawSheetPng, options.pngCompression ?? {});
  const pngSHA256 = digest(pngEncoded.bytes);
  const webpEncoded =
    options.webp === false ? undefined : await encodeWebP(pngEncoded.bytes, options.webp ?? {});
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

  const receipt: ComparisonReceipt = deepFreeze({
    kind: 'generative-comparison-sheet',
    deterministic: false,
    authority: 'candidate-comparison-only',
    inputBindingSHA256: bindingHashes.size === 1 ? [...bindingHashes][0]! : 'mixed',
    title,
    candidates: candidates.map(c => ({
      presetName: c.presetName,
      label: c.label,
      grammarName: c.receipt.grammarName,
      grammarSHA256: c.receipt.grammarSHA256,
      briefSHA256: c.receipt.briefSHA256,
      packSHA256: c.receipt.gallery.packSHA256,
      pngSHA256: c.receipt.output.pngSHA256,
      generator: c.receipt.generator,
      ...(c.audit ? {auditVerdict: c.audit.verdict, auditSHA256: c.audit.auditSHA256} : {}),
    })),
    output: {
      width,
      height,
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
    width,
    height,
    png: pngEncoded.bytes,
    ...(webpEncoded ? {webp: webpEncoded.bytes} : {}),
    preferredRaster,
    receipt,
  };
}
