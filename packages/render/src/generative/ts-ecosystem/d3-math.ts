// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Internal D3 (`d3-scale` + `d3-shape`) exact mathematical phase-plane & threshold curve renderer.
 */

import {scaleLinear} from 'd3-scale';
import {area, curveMonotoneX, line} from 'd3-shape';
import {escapeXml} from './icons';
import type {MathPlotPanel, ResolvedSurfaceStyle} from './style-bridge';

export function renderD3MathPlot(
  panel: MathPlotPanel,
  inner: {readonly x: number; readonly y: number; readonly width: number; readonly height: number},
  style: ResolvedSurfaceStyle,
  idPrefix: string,
): string {
  const padLeft = 52;
  const padRight = 22;
  const padTop = 26;
  const padBottom = panel.formulaCaption ? 46 : 34;

  const plotW = Math.max(100, inner.width - padLeft - padRight);
  const plotH = Math.max(80, inner.height - padTop - padBottom);
  const ox = inner.x + padLeft;
  const oy = inner.y + padTop;

  const sx = scaleLinear().domain([panel.xDomain[0], panel.xDomain[1]]).range([ox, ox + plotW]);
  const sy = scaleLinear().domain([panel.yDomain[0], panel.yDomain[1]]).range([oy + plotH, oy]);

  const parts: string[] = [];

  if (panel.zeroLineY !== undefined) {
    const zy = sy(panel.zeroLineY);
    const posH = Math.max(0, zy - oy);
    const negH = Math.max(0, oy + plotH - zy);
    parts.push(
      `<defs>` +
        `<linearGradient id="${idPrefix}-pos-zone" x1="0" y1="0" x2="0" y2="1">` +
        `<stop offset="0%" stop-color="${style.accents.emerald.main}" stop-opacity="0.16"/>` +
        `<stop offset="100%" stop-color="${style.accents.emerald.main}" stop-opacity="0.02"/>` +
        `</linearGradient>` +
        `<linearGradient id="${idPrefix}-neg-zone" x1="0" y1="0" x2="0" y2="1">` +
        `<stop offset="0%" stop-color="${style.accents.crimson.main}" stop-opacity="0.03"/>` +
        `<stop offset="100%" stop-color="${style.accents.crimson.main}" stop-opacity="0.14"/>` +
        `</linearGradient>` +
        `<clipPath id="${idPrefix}-plot-clip"><rect x="${ox}" y="${oy}" width="${plotW}" height="${plotH}"/></clipPath>` +
        `</defs>`,
    );
    parts.push(`<rect x="${ox}" y="${oy}" width="${plotW}" height="${posH.toFixed(1)}" fill="url(#${idPrefix}-pos-zone)"/>`);
    parts.push(`<rect x="${ox}" y="${zy.toFixed(1)}" width="${plotW}" height="${negH.toFixed(1)}" fill="url(#${idPrefix}-neg-zone)"/>`);
  } else {
    parts.push(
      `<defs><clipPath id="${idPrefix}-plot-clip"><rect x="${ox}" y="${oy}" width="${plotW}" height="${plotH}"/></clipPath></defs>`,
    );
  }

  for (const xt of sx.ticks(5)) {
    const gx = sx(xt);
    parts.push(
      `<line x1="${gx.toFixed(1)}" y1="${oy}" x2="${gx.toFixed(1)}" y2="${(oy + plotH).toFixed(1)}" stroke="${style.dotGridColor}" stroke-width="1" stroke-dasharray="3 3"/>`,
      `<text x="${gx.toFixed(1)}" y="${(oy + plotH + 14).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="10" fill="${style.inkMuted}">${escapeXml(String(Number(xt.toFixed(2))))}</text>`,
    );
  }
  for (const yt of sy.ticks(5)) {
    const gy = sy(yt);
    parts.push(
      `<line x1="${ox}" y1="${gy.toFixed(1)}" x2="${(ox + plotW).toFixed(1)}" y2="${gy.toFixed(1)}" stroke="${style.dotGridColor}" stroke-width="1" stroke-dasharray="3 3"/>`,
      `<text x="${(ox - 8).toFixed(1)}" y="${(gy + 3.5).toFixed(1)}" text-anchor="end" font-family="${style.fontMono}" font-size="10" fill="${style.inkMuted}">${escapeXml(String(Number(yt.toFixed(1))))}</text>`,
    );
  }

  parts.push(`<rect x="${ox}" y="${oy}" width="${plotW}" height="${plotH}" fill="none" stroke="${style.cardBorder}" stroke-width="1.2" rx="4"/>`);
  if (panel.zeroLineY !== undefined) {
    const zy = sy(panel.zeroLineY);
    parts.push(
      `<line x1="${ox}" y1="${zy.toFixed(1)}" x2="${(ox + plotW).toFixed(1)}" y2="${zy.toFixed(1)}" stroke="${style.inkSecondary}" stroke-width="1.5" stroke-dasharray="6 4"/>`,
    );
  }

  const lineGen = line<readonly [number, number]>()
    .x(d => sx(d[0]))
    .y(d => sy(d[1]))
    .curve(curveMonotoneX);
  const areaGen = area<readonly [number, number]>()
    .x(d => sx(d[0]))
    .y0(() => (panel.zeroLineY !== undefined ? sy(panel.zeroLineY) : oy + plotH))
    .y1(d => sy(d[1]))
    .curve(curveMonotoneX);

  parts.push(`<g clip-path="url(#${idPrefix}-plot-clip)">`);
  for (let i = 0; i < panel.series.length; i++) {
    const s = panel.series[i]!;
    const acc = style.accents[s.tone];
    if (i === 0) {
      const ad = areaGen(s.points);
      if (ad) parts.push(`<path d="${ad}" fill="${acc.main}" fill-opacity="0.07"/>`);
    }
    const ld = lineGen(s.points);
    if (ld) {
      parts.push(
        `<path d="${ld}" fill="none" stroke="${acc.main}" stroke-width="2.6" stroke-linecap="round"${s.dashed ? ' stroke-dasharray="6 4"' : ''}/>`,
      );
    }
  }
  parts.push('</g>');

  if (panel.zeroLineY !== undefined) {
    if (panel.positiveZoneLabel) {
      const pw = Math.min(plotW - 20, panel.positiveZoneLabel.length * 6.1 + 16);
      parts.push(
        `<rect x="${(ox + 8).toFixed(1)}" y="${(oy + 6).toFixed(1)}" width="${pw.toFixed(1)}" height="18" rx="5" fill="${style.cardBg}" fill-opacity="0.9" stroke="${style.accents.emerald.border}" stroke-width="0.8"/>`,
        `<text x="${(ox + 16).toFixed(1)}" y="${(oy + 18.2).toFixed(1)}" font-family="${style.fontSans}" font-size="10" font-weight="700" fill="${style.accents.emerald.text}">${escapeXml(panel.positiveZoneLabel)}</text>`,
      );
    }
    if (panel.negativeZoneLabel) {
      const nw = Math.min(plotW - 20, panel.negativeZoneLabel.length * 6.1 + 16);
      parts.push(
        `<rect x="${(ox + 8).toFixed(1)}" y="${(oy + plotH - 24).toFixed(1)}" width="${nw.toFixed(1)}" height="18" rx="5" fill="${style.cardBg}" fill-opacity="0.92" stroke="${style.accents.crimson.border}" stroke-width="0.8"/>`,
        `<text x="${(ox + 16).toFixed(1)}" y="${(oy + plotH - 11.8).toFixed(1)}" font-family="${style.fontSans}" font-size="10" font-weight="700" fill="${style.accents.crimson.text}">${escapeXml(panel.negativeZoneLabel)}</text>`,
      );
    }
  }

  for (const s of panel.series) {
    if (!s.thresholdMarker) continue;
    const acc = style.accents[s.tone];
    const mx = sx(s.thresholdMarker.x);
    const my = sy(s.thresholdMarker.y);
    const labelY = my - 11;
    const pillW = Math.max(46, s.thresholdMarker.label.length * 6.2 + 10);
    const clampedX = Math.min(ox + plotW - pillW / 2 - 2, Math.max(ox + pillW / 2 + 2, mx));
    parts.push(
      `<line x1="${mx.toFixed(1)}" y1="${my.toFixed(1)}" x2="${mx.toFixed(1)}" y2="${(oy + plotH).toFixed(1)}" stroke="${acc.main}" stroke-width="1.3" stroke-dasharray="3 3" opacity="0.8"/>`,
      `<circle cx="${mx.toFixed(1)}" cy="${my.toFixed(1)}" r="6" fill="${acc.main}" opacity="0.2"/>`,
      `<circle cx="${mx.toFixed(1)}" cy="${my.toFixed(1)}" r="3.8" fill="${style.cardBg}" stroke="${acc.main}" stroke-width="2.2"/>`,
      `<rect x="${(clampedX - pillW / 2).toFixed(1)}" y="${(labelY - 10).toFixed(1)}" width="${pillW.toFixed(1)}" height="16" rx="8" fill="${acc.softTint}" stroke="${acc.border}" stroke-width="1"/>`,
      `<text x="${clampedX.toFixed(1)}" y="${(labelY + 1).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.5" font-weight="700" fill="${acc.text}">${escapeXml(s.thresholdMarker.label)}</text>`,
    );
  }

  let lx = ox + plotW;
  for (let i = panel.series.length - 1; i >= 0; i--) {
    const s = panel.series[i]!;
    const acc = style.accents[s.tone];
    const itemW = s.label.length * 6.2 + 26;
    lx -= itemW;
    parts.push(
      `<rect x="${lx.toFixed(1)}" y="${(inner.y + 4).toFixed(1)}" width="${(itemW - 6).toFixed(1)}" height="18" rx="9" fill="${acc.softTint}" stroke="${acc.border}" stroke-width="1"/>`,
      `<line x1="${(lx + 7).toFixed(1)}" y1="${(inner.y + 13).toFixed(1)}" x2="${(lx + 17).toFixed(1)}" y2="${(inner.y + 13).toFixed(1)}" stroke="${acc.main}" stroke-width="2.4"${s.dashed ? ' stroke-dasharray="3 2"' : ''}/>`,
      `<text x="${(lx + 21).toFixed(1)}" y="${(inner.y + 16.5).toFixed(1)}" font-family="${style.fontMono}" font-size="9.5" font-weight="600" fill="${acc.text}">${escapeXml(s.label)}</text>`,
    );
  }

  parts.push(
    `<text x="${(ox + plotW / 2).toFixed(1)}" y="${(oy + plotH + 28).toFixed(1)}" text-anchor="middle" font-family="${style.fontSans}" font-size="10.5" font-weight="600" fill="${style.inkSecondary}">${escapeXml(panel.xLabel)}</text>`,
    `<text x="${(inner.x + 14).toFixed(1)}" y="${(oy + plotH / 2).toFixed(1)}" text-anchor="middle" transform="rotate(-90 ${(inner.x + 14).toFixed(1)} ${(oy + plotH / 2).toFixed(1)})" font-family="${style.fontSans}" font-size="10.5" font-weight="600" fill="${style.inkSecondary}">${escapeXml(panel.yLabel)}</text>`,
  );
  if (panel.formulaCaption) {
    parts.push(
      `<text x="${(ox + plotW / 2).toFixed(1)}" y="${(inner.y + inner.height - 4).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="10" fill="${style.inkMuted}">${escapeXml(panel.formulaCaption)}</text>`,
    );
  }

  return parts.join('\n');
}
