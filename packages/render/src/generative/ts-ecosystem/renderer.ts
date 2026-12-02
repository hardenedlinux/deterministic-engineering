// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Unified TS Render Ecosystem backend embedded inside `@deterministic-engineering/render/generative`.
 *
 * Driven strictly by the Scheme-First `VisualOptions` contract (`types.ss` → `colorMood`,
 * `style`, `metaphorMode`, `layoutArchetype`) when `runtimeMode` is `'ts-ecosystem'` or `'hybrid'`.
 * Zero extra theme/interface duplication; plugs directly into `renderGenerativeBitmap` via
 * `createTsEcosystemGenerator`.
 */

import {createHash} from 'node:crypto';
import {existsSync} from 'node:fs';
import {Resvg} from '@resvg/resvg-js';
import type {BitmapGeneratorCallback} from '../pipeline';
import {renderD3MathPlot} from './d3-math';
import {renderEChartsEmbeddedSvg} from './echarts-ssr';
import {renderElkGraph} from './elk-graph';
import {escapeXml, renderIconMedallion, renderLucideIcon} from './icons';
import {
  resolveSurfaceStyleFromVisual,
  type HybridRasterPanel,
  type MatrixPanel,
  type ResolvedSurfaceStyle,
  type TsEcosystemEngineName,
  type TsEcosystemPanel,
  type TsEcosystemRenderRequest,
  type TsEcosystemRenderResult,
} from './style-bridge';

function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

const CANDIDATE_FONT_FILES = [
  '/System/Library/Fonts/HelveticaNeue.ttc',
  '/System/Library/Fonts/Helvetica.ttc',
  '/System/Library/Fonts/Menlo.ttc',
  '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
  '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
  '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',
  '/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf',
  '/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf',
] as const;

let cachedFastFontFiles: readonly string[] | undefined;
function resolveFastFontFiles(): readonly string[] {
  if (cachedFastFontFiles !== undefined) return cachedFastFontFiles;
  cachedFastFontFiles = CANDIDATE_FONT_FILES.filter(p => existsSync(p));
  return cachedFastFontFiles;
}

function renderMatrixPanel(
  panel: MatrixPanel,
  inner: {readonly x: number; readonly y: number; readonly width: number; readonly height: number},
  style: ResolvedSurfaceStyle,
): string {
  const parts: string[] = [];
  const x = inner.x + 10;
  const w = inner.width - 20;
  const summaryH = panel.summaryBanner ? 34 : 0;
  const headerH = 28;
  const availRowsH = Math.max(40, inner.height - headerH - summaryH - 12);
  const rowH = Math.min(30, availRowsH / Math.max(1, panel.rows.length));
  const labelColW = Math.round(w * 0.42);
  const dataColW = (w - labelColW) / Math.max(1, panel.columns.length);

  parts.push(
    `<rect x="${x.toFixed(1)}" y="${(inner.y + 4).toFixed(1)}" width="${w.toFixed(1)}" height="${headerH}" rx="7" fill="#0F172A"/>`,
    `<text x="${(x + 12).toFixed(1)}" y="${(inner.y + 22).toFixed(1)}" font-family="${style.fontSans}" font-size="11" font-weight="700" fill="#FFFFFF">Vector / Defense Pillar</text>`,
  );
  for (let c = 0; c < panel.columns.length; c++) {
    const cx = x + labelColW + c * dataColW + dataColW / 2;
    parts.push(
      `<text x="${cx.toFixed(1)}" y="${(inner.y + 22).toFixed(1)}" text-anchor="middle" font-family="${style.fontSans}" font-size="11" font-weight="700" fill="#FFFFFF">${escapeXml(panel.columns[c]!)}</text>`,
    );
  }

  for (let r = 0; r < panel.rows.length; r++) {
    const row = panel.rows[r]!;
    const ry = inner.y + 4 + headerH + r * rowH;
    if (r % 2 === 1) {
      parts.push(
        `<rect x="${x.toFixed(1)}" y="${ry.toFixed(1)}" width="${w.toFixed(1)}" height="${rowH.toFixed(1)}" fill="${style.headerBg}" opacity="0.75"/>`,
      );
    }
    parts.push(
      `<line x1="${x.toFixed(1)}" y1="${(ry + rowH).toFixed(1)}" x2="${(x + w).toFixed(1)}" y2="${(ry + rowH).toFixed(1)}" stroke="${style.headerBorder}" stroke-width="0.8"/>`,
    );

    const textY = row.sublabel ? ry + rowH * 0.46 : ry + rowH * 0.65;
    parts.push(
      `<text x="${(x + 10).toFixed(1)}" y="${textY.toFixed(1)}" font-family="${style.fontSans}" font-size="10.5" font-weight="600" fill="${style.inkPrimary}">${escapeXml(row.label)}</text>`,
    );
    if (row.sublabel) {
      parts.push(
        `<text x="${(x + 10).toFixed(1)}" y="${(ry + rowH * 0.84).toFixed(1)}" font-family="${style.fontMono}" font-size="8.8" fill="${style.inkMuted}">${escapeXml(row.sublabel)}</text>`,
      );
    }

    for (let c = 0; c < row.cells.length; c++) {
      const cell = row.cells[c]!;
      const acc = style.accents[cell.tone];
      const cx = x + labelColW + c * dataColW + dataColW / 2;
      const cy = ry + rowH / 2;
      const useIcon = Boolean(cell.icon && style.showIcons);
      const pillW = Math.min(dataColW - 8, Math.max(46, cell.text.length * 6.5 + (useIcon ? 24 : 14)));
      const pillH = Math.min(rowH - 6, 20);
      parts.push(
        `<rect x="${(cx - pillW / 2).toFixed(1)}" y="${(cy - pillH / 2).toFixed(1)}" width="${pillW.toFixed(1)}" height="${pillH.toFixed(1)}" rx="6" fill="${acc.softTint}" stroke="${acc.border}" stroke-width="1"/>`,
      );
      if (useIcon && cell.icon) {
        parts.push(
          renderLucideIcon(cell.icon, {
            x: cx - pillW / 2 + 6,
            y: cy - 6,
            size: 12,
            color: acc.main,
            strokeWidth: 2.2,
          }),
          `<text x="${(cx + 6).toFixed(1)}" y="${(cy + 3.6).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.5" font-weight="700" fill="${acc.text}">${escapeXml(cell.text)}</text>`,
        );
      } else {
        parts.push(
          `<text x="${cx.toFixed(1)}" y="${(cy + 3.6).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.5" font-weight="700" fill="${acc.text}">${escapeXml(cell.text)}</text>`,
        );
      }
    }
  }

  if (panel.summaryBanner) {
    const acc = style.accents[panel.summaryBanner.tone];
    const by = inner.y + inner.height - summaryH + 4;
    const useIcon = Boolean(panel.summaryBanner.icon && style.showIcons);
    parts.push(
      `<rect x="${x.toFixed(1)}" y="${by.toFixed(1)}" width="${w.toFixed(1)}" height="26" rx="7" fill="${acc.softTint}" stroke="${acc.main}" stroke-width="1.3"/>`,
    );
    if (useIcon && panel.summaryBanner.icon) {
      parts.push(
        renderLucideIcon(panel.summaryBanner.icon, {
          x: x + 12,
          y: by + 6,
          size: 14,
          color: acc.main,
          strokeWidth: 2.3,
        }),
      );
    }
    parts.push(
      `<text x="${(x + w / 2 + (useIcon ? 6 : 0)).toFixed(1)}" y="${(by + 16.5).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="10.2" font-weight="700" fill="${acc.text}">${escapeXml(panel.summaryBanner.text)}</text>`,
    );
  }

  return parts.join('\n');
}

function renderHybridRasterPanel(
  panel: HybridRasterPanel,
  inner: {readonly x: number; readonly y: number; readonly width: number; readonly height: number},
  style: ResolvedSurfaceStyle,
  idPrefix: string,
): string {
  const imgX = inner.x + 8;
  const imgY = inner.y + 4;
  const imgW = inner.width - 16;
  const imgH = Math.max(40, inner.height - (panel.caption ? 28 : 8));

  const parts: string[] = [
    `<defs><clipPath id="${idPrefix}-img-clip"><rect x="${imgX}" y="${imgY}" width="${imgW}" height="${imgH}" rx="8"/></clipPath></defs>`,
    `<rect x="${imgX}" y="${imgY}" width="${imgW}" height="${imgH}" rx="8" fill="${style.headerBg}" stroke="${style.headerBorder}" stroke-width="1"/>`,
    `<image x="${imgX}" y="${imgY}" width="${imgW}" height="${imgH}" href="data:image/png;base64,${panel.imageBase64Png}" preserveAspectRatio="xMidYMid meet" clip-path="url(#${idPrefix}-img-clip)"/>`,
  ];

  for (const ov of panel.overlays ?? []) {
    const acc = style.accents[ov.tone];
    const ox = imgX + (ov.xPct / 100) * imgW;
    const oy = imgY + (ov.yPct / 100) * imgH;
    const useIcon = Boolean(ov.icon && style.showIcons);
    const pillW = Math.max(76, ov.label.length * 6.5 + (useIcon ? 28 : 16));
    parts.push(
      `<rect x="${(ox - pillW / 2).toFixed(1)}" y="${(oy - 12).toFixed(1)}" width="${pillW.toFixed(1)}" height="24" rx="12" fill="${style.cardBg}" stroke="${acc.main}" stroke-width="1.6" filter="url(#ts-eco-node-shadow)"/>`,
    );
    if (useIcon && ov.icon) {
      parts.push(
        renderLucideIcon(ov.icon, {
          x: ox - pillW / 2 + 8,
          y: oy - 6.5,
          size: 13,
          color: acc.main,
          strokeWidth: 2.2,
        }),
        `<text x="${(ox + 7).toFixed(1)}" y="${(oy + 3.8).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.5" font-weight="700" fill="${acc.text}">${escapeXml(ov.label)}</text>`,
      );
    } else {
      parts.push(
        `<text x="${ox.toFixed(1)}" y="${(oy + 3.8).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.5" font-weight="700" fill="${acc.text}">${escapeXml(ov.label)}</text>`,
      );
    }
  }

  if (panel.caption) {
    parts.push(
      `<text x="${(inner.x + inner.width / 2).toFixed(1)}" y="${(inner.y + inner.height - 4).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.8" fill="${style.inkMuted}">${escapeXml(panel.caption)}</text>`,
    );
  }
  return parts.join('\n');
}

function renderPanelChrome(
  panel: TsEcosystemPanel,
  style: ResolvedSurfaceStyle,
): {readonly chromeSvg: string; readonly inner: {x: number; y: number; width: number; height: number}} {
  const headerH = 40;
  const acc = style.accents[panel.header.tone ?? 'cobalt'];
  const tagW = Math.max(28, panel.header.tag.length * 7.2 + 12);
  const tagCenterX = panel.x + 12 + tagW / 2;

  const parts: string[] = [
    `<rect x="${panel.x}" y="${panel.y}" width="${panel.width}" height="${panel.height}" rx="12" fill="${style.cardBg}" stroke="${style.cardBorder}" stroke-width="1.2" filter="url(#ts-eco-card-shadow)"/>`,
    `<path d="M ${panel.x} ${panel.y + 12} Q ${panel.x} ${panel.y} ${panel.x + 12} ${panel.y} L ${panel.x + panel.width - 12} ${panel.y} Q ${panel.x + panel.width} ${panel.y} ${panel.x + panel.width} ${panel.y + 12} L ${panel.x + panel.width} ${panel.y + headerH} L ${panel.x} ${panel.y + headerH} Z" fill="${style.headerBg}"/>`,
    `<line x1="${panel.x}" y1="${panel.y + headerH}" x2="${panel.x + panel.width}" y2="${panel.y + headerH}" stroke="${style.headerBorder}" stroke-width="1"/>`,
    `<rect x="${panel.x + 12}" y="${panel.y + 10}" width="${tagW.toFixed(1)}" height="20" rx="6" fill="${acc.softTint}" stroke="${acc.border}" stroke-width="1"/>`,
    `<text x="${tagCenterX.toFixed(1)}" y="${panel.y + 23.5}" text-anchor="middle" font-family="${style.fontMono}" font-size="10.2" font-weight="700" fill="${acc.text}">${escapeXml(panel.header.tag)}</text>`,
  ];

  let titleX = panel.x + 12 + tagW + 10;
  if (panel.header.icon && style.showIcons) {
    parts.push(
      renderLucideIcon(panel.header.icon, {
        x: panel.x + 12 + tagW + 8,
        y: panel.y + 12,
        size: 16,
        color: acc.main,
        strokeWidth: 2.1,
      }),
    );
    titleX = panel.x + 12 + tagW + 30;
  }

  parts.push(
    `<text x="${titleX}" y="${panel.y + 24.5}" font-family="${style.fontSans}" font-size="13.5" font-weight="700" fill="${style.inkPrimary}">${escapeXml(panel.header.title)}</text>`,
  );
  if (panel.header.subtitle) {
    parts.push(
      `<text x="${panel.x + panel.width - 14}" y="${panel.y + 24}" text-anchor="end" font-family="${style.fontMono}" font-size="9.5" fill="${style.inkMuted}">${escapeXml(panel.header.subtitle)}</text>`,
    );
  }

  return {
    chromeSvg: parts.join('\n'),
    inner: {
      x: panel.x + 6,
      y: panel.y + headerH + 6,
      width: panel.width - 12,
      height: panel.height - headerH - 12,
    },
  };
}

/**
 * Render a Scope-aligned figure through the unified TypeScript Render Ecosystem
 * (D3 + Apache ECharts 6 SSR + ELK.js + Rough.js + Lucide + Resvg 2x + Sharp Hybrid),
 * controlled purely by Scheme `VisualOptions`.
 */
export async function renderWithTsEcosystem(
  req: TsEcosystemRenderRequest,
): Promise<TsEcosystemRenderResult> {
  const t0 = Date.now();
  const width = req.width ?? 1440;
  const height = req.height ?? 860;
  const scale = req.scale ?? 2;
  if (!Number.isFinite(scale) || scale < 1 || scale > 4) {
    throw new Error(`Invalid TS ecosystem render scale (expected 1..4): ${scale}`);
  }

  const style = resolveSurfaceStyleFromVisual(req.visual);
  const engines = new Set<TsEcosystemEngineName>(['resvg']);
  if (style.showIcons && (req.headerIcon || req.headerBadge?.icon)) engines.add('lucide');

  const panelFragments: string[] = [];
  for (let i = 0; i < req.panels.length; i++) {
    const panel = req.panels[i]!;
    const idPrefix = `p${i}`;
    if (style.showIcons && panel.header.icon) engines.add('lucide');
    const {chromeSvg, inner} = renderPanelChrome(panel, style);
    panelFragments.push(chromeSvg);

    if (panel.kind === 'd3-math') {
      engines.add('d3');
      panelFragments.push(renderD3MathPlot(panel, inner, style, idPrefix));
    } else if (panel.kind === 'echarts') {
      engines.add('echarts');
      const chartH = panel.caption ? inner.height - 20 : inner.height;
      panelFragments.push(
        renderEChartsEmbeddedSvg(
          panel.option,
          {x: inner.x, y: inner.y, width: inner.width, height: chartH},
          idPrefix,
        ),
      );
      if (panel.caption) {
        panelFragments.push(
          `<text x="${(inner.x + inner.width / 2).toFixed(1)}" y="${(inner.y + inner.height - 4).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.8" fill="${style.inkMuted}">${escapeXml(panel.caption)}</text>`,
        );
      }
    } else if (panel.kind === 'elk-graph') {
      engines.add('elkjs');
      if (style.showIcons && panel.nodes.some(n => Boolean(n.icon))) engines.add('lucide');
      const {svg, usedRough} = await renderElkGraph(panel, inner, style, idPrefix);
      if (usedRough) engines.add('roughjs');
      panelFragments.push(svg);
    } else if (panel.kind === 'matrix') {
      if (
        style.showIcons &&
        (panel.summaryBanner?.icon || panel.rows.some(r => r.cells.some(c => Boolean(c.icon))))
      ) {
        engines.add('lucide');
      }
      panelFragments.push(renderMatrixPanel(panel, inner, style));
    } else if (panel.kind === 'hybrid-raster') {
      engines.add('sharp');
      if (style.showIcons && panel.overlays?.some(o => Boolean(o.icon))) engines.add('lucide');
      panelFragments.push(renderHybridRasterPanel(panel, inner, style, idPrefix));
    }
  }

  const headerParts: string[] = [];
  let titleX = 28;
  if (req.headerIcon && style.showIcons) {
    headerParts.push(
      renderIconMedallion(req.headerIcon, {
        cx: 48,
        cy: 42,
        radius: 20,
        bg: style.accents.cobalt.softTint,
        border: style.accents.cobalt.border,
        color: style.accents.cobalt.main,
        strokeWidth: 2,
      }),
    );
    titleX = 78;
  }
  headerParts.push(
    `<text x="${titleX}" y="38" font-family="${style.fontSans}" font-size="23" font-weight="800" fill="${style.inkPrimary}">${escapeXml(req.title)}</text>`,
    `<text x="${titleX}" y="58" font-family="${style.fontMono}" font-size="11.5" fill="${style.inkMuted}">${escapeXml(req.subtitle)}</text>`,
  );

  if (req.headerBadge) {
    const acc = style.accents[req.headerBadge.tone];
    const useIcon = Boolean(req.headerBadge.icon && style.showIcons);
    const bw = Math.max(120, req.headerBadge.text.length * 7 + (useIcon ? 34 : 22));
    const bx = width - 28 - bw;
    headerParts.push(
      `<rect x="${bx.toFixed(1)}" y="24" width="${bw.toFixed(1)}" height="30" rx="15" fill="${acc.softTint}" stroke="${acc.main}" stroke-width="1.4"/>`,
    );
    if (useIcon && req.headerBadge.icon) {
      headerParts.push(
        renderLucideIcon(req.headerBadge.icon, {
          x: bx + 11,
          y: 31.5,
          size: 15,
          color: acc.main,
          strokeWidth: 2.2,
        }),
        `<text x="${(bx + bw / 2 + 8).toFixed(1)}" y="43" text-anchor="middle" font-family="${style.fontMono}" font-size="11" font-weight="700" fill="${acc.text}">${escapeXml(req.headerBadge.text)}</text>`,
      );
    } else {
      headerParts.push(
        `<text x="${(bx + bw / 2).toFixed(1)}" y="43" text-anchor="middle" font-family="${style.fontMono}" font-size="11" font-weight="700" fill="${acc.text}">${escapeXml(req.headerBadge.text)}</text>`,
      );
    }
  }

  const enginesList = [...engines].sort();
  const footerLeft =
    req.footerLeft ??
    `scope: ${req.scopeIdentity}  |  color-mood: ${style.colorMood}  |  engines: ${enginesList.join(' + ')}`;
  const footerRight = req.footerRight ?? `${width}x${height} @${scale}x HiDPI Vector->PNG`;

  const svg = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">`,
    '<defs>',
    `  <pattern id="ts-eco-dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">`,
    `    <circle cx="2" cy="2" r="1" fill="${style.dotGridColor}" opacity="0.55"/>`,
    '  </pattern>',
    '  <filter id="ts-eco-card-shadow" x="-4%" y="-4%" width="108%" height="112%">',
    `    <feDropShadow dx="0" dy="3" stdDeviation="5" flood-color="#0F172A" flood-opacity="${style.shadowOpacity}"/>`,
    '  </filter>',
    '  <filter id="ts-eco-node-shadow" x="-8%" y="-8%" width="116%" height="122%">',
    `    <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#0F172A" flood-opacity="${(style.shadowOpacity * 1.15).toFixed(3)}"/>`,
    '  </filter>',
    '</defs>',
    `<rect x="0" y="0" width="${width}" height="${height}" fill="${style.canvasBg}"/>`,
    `<rect x="0" y="0" width="${width}" height="${height}" fill="url(#ts-eco-dot-grid)"/>`,
    ...headerParts,
    `<line x1="28" y1="74" x2="${width - 28}" y2="74" stroke="${style.headerBorder}" stroke-width="1.2"/>`,
    ...panelFragments,
    `<line x1="28" y1="${height - 30}" x2="${width - 28}" y2="${height - 30}" stroke="${style.headerBorder}" stroke-width="1"/>`,
    `<text x="28" y="${height - 12}" font-family="${style.fontMono}" font-size="10" fill="${style.inkMuted}">${escapeXml(footerLeft)}</text>`,
    `<text x="${width - 28}" y="${height - 12}" text-anchor="end" font-family="${style.fontMono}" font-size="10" fill="${style.inkMuted}">${escapeXml(footerRight)}</text>`,
    '</svg>',
  ].join('\n');

  const fontFiles = resolveFastFontFiles();
  const resvg = new Resvg(svg, {
    fitTo: {mode: 'zoom', value: scale},
    font: {
      fontFiles: [...fontFiles],
      loadSystemFonts: fontFiles.length === 0,
      defaultFontFamily: 'Helvetica Neue',
    },
  });
  const png = new Uint8Array(resvg.render().asPng());

  return {
    svg,
    png,
    width,
    height,
    scale,
    enginesUsed: enginesList,
    svgSHA256: sha256Hex(svg),
    pngSHA256: sha256Hex(png),
    durationMs: Date.now() - t0,
  };
}

/**
 * Adapter plugging the unified TS Render Ecosystem directly into `renderGenerativeBitmap`
 * (`runtimeMode: 'ts-ecosystem' | 'hybrid'`) with zero separate pipeline.
 */
export function createTsEcosystemGenerator(
  buildRequest: (brief: Parameters<BitmapGeneratorCallback>[0]) => TsEcosystemRenderRequest,
): BitmapGeneratorCallback {
  return async brief => {
    const req = buildRequest(brief);
    const result = await renderWithTsEcosystem({
      ...req,
      visual: req.visual ?? brief.visual,
    });
    return {
      bytes: result.png,
      generator: {
        mode: result.enginesUsed.includes('sharp') ? 'hybrid' : 'ts-ecosystem',
        runtime: 'deterministic-engineering-render',
        model: result.enginesUsed.join('+'),
      },
    };
  };
}
