// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Internal palette & style resolver mapping Scheme SSOT `VisualOptions`
 * (`colorMood`, `style`, `metaphorMode`) 1-to-1 onto TS render ecosystem tokens.
 * Zero separate theme enums — `types.ss` (`LibraryVisualOptionsContract`) is the sole SSOT.
 */

import type {ColorMood, VisualOptions} from '../types';

export type AccentTone = 'cobalt' | 'emerald' | 'crimson' | 'amber' | 'violet' | 'teal' | 'slate';

export interface AccentPair {
  readonly main: string;
  readonly light: string;
  readonly border: string;
  readonly softTint: string;
  readonly text: string;
}

export interface ResolvedSurfaceStyle {
  readonly colorMood: ColorMood;
  readonly canvasBg: string;
  readonly dotGridColor: string;
  readonly cardBg: string;
  readonly cardBorder: string;
  readonly headerBg: string;
  readonly headerBorder: string;
  readonly inkPrimary: string;
  readonly inkSecondary: string;
  readonly inkMuted: string;
  readonly shadowOpacity: number;
  readonly fontSans: string;
  readonly fontMono: string;
  readonly sketchDefault: boolean;
  readonly showIcons: boolean;
  readonly accents: Readonly<Record<AccentTone, AccentPair>>;
}

const STANDARD_ACCENTS: Readonly<Record<AccentTone, AccentPair>> = Object.freeze({
  cobalt: {main: '#2563EB', light: '#60A5FA', border: '#93C5FD', softTint: '#EFF6FF', text: '#1D4ED8'},
  emerald: {main: '#059669', light: '#34D399', border: '#6EE7B7', softTint: '#ECFDF5', text: '#047857'},
  crimson: {main: '#DC2626', light: '#F87171', border: '#FCA5A5', softTint: '#FEF2F2', text: '#B91C1C'},
  amber: {main: '#D97706', light: '#FBBF24', border: '#FCD34D', softTint: '#FFFBEB', text: '#B45309'},
  violet: {main: '#7C3AED', light: '#A78BFA', border: '#C4B5FD', softTint: '#F5F3FF', text: '#6D28D9'},
  teal: {main: '#0D9488', light: '#2DD4BF', border: '#5EEAD4', softTint: '#F0FDFA', text: '#0F766E'},
  slate: {main: '#475569', light: '#94A3B8', border: '#CBD5E1', softTint: '#F8FAFC', text: '#334155'},
});

const HIGH_CONTRAST_ACCENTS: Readonly<Record<AccentTone, AccentPair>> = Object.freeze({
  cobalt: {main: '#1D4ED8', light: '#3B82F6', border: '#60A5FA', softTint: '#DBEAFE', text: '#1E3A8A'},
  emerald: {main: '#047857', light: '#10B981', border: '#34D399', softTint: '#D1FAE5', text: '#064E3B'},
  crimson: {main: '#B91C1C', light: '#EF4444', border: '#F87171', softTint: '#FEE2E2', text: '#7F1D1D'},
  amber: {main: '#B45309', light: '#F59E0B', border: '#FBBF24', softTint: '#FEF3C7', text: '#78350F'},
  violet: {main: '#6D28D9', light: '#8B5CF6', border: '#A78BFA', softTint: '#EDE9FE', text: '#4C1D95'},
  teal: {main: '#0F766E', light: '#14B8A6', border: '#2DD4BF', softTint: '#CCFBF1', text: '#134E4A'},
  slate: {main: '#334155', light: '#64748B', border: '#94A3B8', softTint: '#F1F5F9', text: '#0F172A'},
});

/**
 * Derive all visual surface tokens directly from the unified Scheme `VisualOptions`.
 */
export function resolveSurfaceStyleFromVisual(visual?: VisualOptions): ResolvedSurfaceStyle {
  const colorMood: ColorMood = visual?.colorMood ?? 'academic-pastel';
  const sketchDefault = visual?.style === 'hand-drawn-academic';
  const showIcons = visual?.metaphorMode !== 'literal';

  if (colorMood === 'blueprint-technical') {
    return Object.freeze({
      colorMood,
      canvasBg: '#F8FAFC',
      dotGridColor: '#CBD5E1',
      cardBg: '#FFFFFF',
      cardBorder: '#94A3B8',
      headerBg: '#EFF6FF',
      headerBorder: '#BFDBFE',
      inkPrimary: '#0C1F33',
      inkSecondary: '#264663',
      inkMuted: '#5A738C',
      shadowOpacity: 0.1,
      fontSans: 'Helvetica Neue, Inter, Arial, sans-serif',
      fontMono: 'Menlo, SF Mono, Monaco, monospace',
      sketchDefault,
      showIcons,
      accents: STANDARD_ACCENTS,
    });
  }

  if (colorMood === 'vibrant-editorial') {
    return Object.freeze({
      colorMood,
      canvasBg: '#FFFFFF',
      dotGridColor: '#E5E7EB',
      cardBg: '#FFFFFF',
      cardBorder: '#CBD5E1',
      headerBg: sketchDefault ? '#FFFBEB' : '#F8FAFC',
      headerBorder: sketchDefault ? '#FDE68A' : '#E2E8F0',
      inkPrimary: '#0F172A',
      inkSecondary: '#334155',
      inkMuted: '#64748B',
      shadowOpacity: 0.09,
      fontSans: 'Helvetica Neue, Inter, Arial, sans-serif',
      fontMono: 'Menlo, SF Mono, Monaco, monospace',
      sketchDefault,
      showIcons,
      accents: HIGH_CONTRAST_ACCENTS,
    });
  }

  return Object.freeze({
    colorMood,
    canvasBg: '#FFFFFF',
    dotGridColor: '#E2E8F0',
    cardBg: '#FFFFFF',
    cardBorder: '#CBD5E1',
    headerBg: '#F8FAFC',
    headerBorder: '#E2E8F0',
    inkPrimary: '#0F172A',
    inkSecondary: '#334155',
    inkMuted: '#64748B',
    shadowOpacity: 0.08,
    fontSans: 'Helvetica Neue, Inter, Arial, sans-serif',
    fontMono: 'Menlo, SF Mono, Monaco, monospace',
    sketchDefault,
    showIcons,
    accents: colorMood === 'high-contrast-vivid' ? HIGH_CONTRAST_ACCENTS : STANDARD_ACCENTS,
  });
}

export interface PanelBox {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface PanelHeader {
  readonly tag: string;
  readonly title: string;
  readonly subtitle?: string;
  readonly icon?: string;
  readonly tone?: AccentTone;
}

export interface MathCurveSeries {
  readonly id: string;
  readonly label: string;
  readonly tone: AccentTone;
  readonly dashed?: boolean;
  readonly points: readonly (readonly [number, number])[];
  readonly thresholdMarker?: {
    readonly x: number;
    readonly y: number;
    readonly label: string;
  };
}

export interface MathPlotPanel extends PanelBox {
  readonly kind: 'd3-math';
  readonly header: PanelHeader;
  readonly xDomain: readonly [number, number];
  readonly yDomain: readonly [number, number];
  readonly xLabel: string;
  readonly yLabel: string;
  readonly zeroLineY?: number;
  readonly positiveZoneLabel?: string;
  readonly negativeZoneLabel?: string;
  readonly formulaCaption?: string;
  readonly series: readonly MathCurveSeries[];
}

export interface EChartsPanel extends PanelBox {
  readonly kind: 'echarts';
  readonly header: PanelHeader;
  readonly option: Record<string, unknown>;
  readonly caption?: string;
}

export interface GraphNodeSpec {
  readonly id: string;
  readonly title: string;
  readonly subtitle?: string;
  readonly icon?: string;
  readonly tone: AccentTone;
  readonly badge?: string;
  readonly width?: number;
  readonly height?: number;
  readonly sketch?: boolean;
}

export interface GraphEdgeSpec {
  readonly id: string;
  readonly source: string;
  readonly target: string;
  readonly label?: string;
  readonly tone?: AccentTone;
  readonly dashed?: boolean;
  readonly sketch?: boolean;
}

export interface ElkGraphPanel extends PanelBox {
  readonly kind: 'elk-graph';
  readonly header: PanelHeader;
  readonly direction?: 'RIGHT' | 'DOWN';
  readonly nodeSpacing?: number;
  readonly layerSpacing?: number;
  readonly nodes: readonly GraphNodeSpec[];
  readonly edges: readonly GraphEdgeSpec[];
  readonly caption?: string;
}

export interface MatrixCellSpec {
  readonly text: string;
  readonly tone: AccentTone;
  readonly icon?: string;
}

export interface MatrixPanel extends PanelBox {
  readonly kind: 'matrix';
  readonly header: PanelHeader;
  readonly columns: readonly string[];
  readonly rows: readonly {
    readonly label: string;
    readonly sublabel?: string;
    readonly cells: readonly MatrixCellSpec[];
  }[];
  readonly summaryBanner?: {
    readonly text: string;
    readonly tone: AccentTone;
    readonly icon?: string;
  };
}

export interface HybridRasterPanel extends PanelBox {
  readonly kind: 'hybrid-raster';
  readonly header: PanelHeader;
  readonly imageBase64Png: string;
  readonly caption?: string;
  readonly overlays?: readonly {
    readonly xPct: number;
    readonly yPct: number;
    readonly label: string;
    readonly tone: AccentTone;
    readonly icon?: string;
  }[];
}

export type TsEcosystemPanel =
  | MathPlotPanel
  | EChartsPanel
  | ElkGraphPanel
  | MatrixPanel
  | HybridRasterPanel;

export type TsEcosystemEngineName =
  | 'echarts'
  | 'd3'
  | 'elkjs'
  | 'roughjs'
  | 'lucide'
  | 'resvg'
  | 'sharp';

/**
 * Unified TS Ecosystem rendering payload driven directly by Scheme `VisualOptions`
 * (`colorMood`, `style`, `metaphorMode`, `layoutArchetype`).
 */
export interface TsEcosystemRenderRequest {
  readonly scopeIdentity: string;
  readonly title: string;
  readonly subtitle: string;
  readonly visual?: VisualOptions;
  readonly width?: number;
  readonly height?: number;
  readonly scale?: number;
  readonly headerIcon?: string;
  readonly headerBadge?: {
    readonly text: string;
    readonly tone: AccentTone;
    readonly icon?: string;
  };
  readonly panels: readonly TsEcosystemPanel[];
  readonly footerLeft?: string;
  readonly footerRight?: string;
}

export interface TsEcosystemRenderResult {
  readonly svg: string;
  readonly png: Uint8Array;
  readonly width: number;
  readonly height: number;
  readonly scale: number;
  readonly enginesUsed: readonly TsEcosystemEngineName[];
  readonly svgSHA256: string;
  readonly pngSHA256: string;
  readonly durationMs: number;
}
