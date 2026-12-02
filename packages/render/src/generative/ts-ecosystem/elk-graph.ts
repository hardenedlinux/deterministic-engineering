// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Internal `elkjs` layered graph auto-layout + `roughjs` organic hand-drawn stroke overlay
 * driven by Scheme `VisualOptions` (`style: 'hand-drawn-academic'` enables sketch defaults).
 */

import ELK, {type ElkNode} from 'elkjs/lib/elk.bundled.js';
import rough from 'roughjs';
import {escapeXml, renderIconMedallion} from './icons';
import type {ElkGraphPanel, GraphEdgeSpec, GraphNodeSpec, ResolvedSurfaceStyle} from './style-bridge';

function roughDrawableToSvgPaths(drawable: ReturnType<ReturnType<typeof rough.generator>['rectangle']>): string {
  const gen = rough.generator();
  return gen
    .toPaths(drawable)
    .map(
      p =>
        `<path d="${p.d}" stroke="${p.stroke}" stroke-width="${p.strokeWidth}" fill="${p.fill}" stroke-linecap="round" stroke-linejoin="round"/>`,
    )
    .join('');
}

function buildRoundedPolylinePath(points: readonly {readonly x: number; readonly y: number}[], radius = 8): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0]!.x.toFixed(1)} ${points[0]!.y.toFixed(1)}`;
  if (points.length === 2) {
    return `M ${points[0]!.x.toFixed(1)} ${points[0]!.y.toFixed(1)} L ${points[1]!.x.toFixed(1)} ${points[1]!.y.toFixed(1)}`;
  }

  let d = `M ${points[0]!.x.toFixed(1)} ${points[0]!.y.toFixed(1)}`;
  for (let i = 1; i < points.length - 1; i++) {
    const prev = points[i - 1]!;
    const curr = points[i]!;
    const next = points[i + 1]!;
    const v1x = prev.x - curr.x;
    const v1y = prev.y - curr.y;
    const v2x = next.x - curr.x;
    const v2y = next.y - curr.y;
    const len1 = Math.hypot(v1x, v1y);
    const len2 = Math.hypot(v2x, v2y);
    const r = Math.min(radius, len1 / 2, len2 / 2);
    if (r <= 0.5) {
      d += ` L ${curr.x.toFixed(1)} ${curr.y.toFixed(1)}`;
      continue;
    }
    d += ` L ${(curr.x + (v1x / len1) * r).toFixed(1)} ${(curr.y + (v1y / len1) * r).toFixed(1)} Q ${curr.x.toFixed(1)} ${curr.y.toFixed(1)} ${(curr.x + (v2x / len2) * r).toFixed(1)} ${(curr.y + (v2y / len2) * r).toFixed(1)}`;
  }
  const last = points[points.length - 1]!;
  return `${d} L ${last.x.toFixed(1)} ${last.y.toFixed(1)}`;
}

export async function renderElkGraph(
  panel: ElkGraphPanel,
  inner: {readonly x: number; readonly y: number; readonly width: number; readonly height: number},
  style: ResolvedSurfaceStyle,
  idPrefix: string,
): Promise<{readonly svg: string; readonly usedRough: boolean}> {
  const elk = new ELK();
  const nodeMap = new Map<string, GraphNodeSpec>(panel.nodes.map(n => [n.id, n]));
  const edgeMap = new Map<string, GraphEdgeSpec>(panel.edges.map(e => [e.id, e]));

  const elkGraph: ElkNode = {
    id: `${idPrefix}-elk`,
    layoutOptions: {
      'elk.algorithm': 'layered',
      'elk.direction': panel.direction ?? 'RIGHT',
      'elk.edgeRouting': 'ORTHOGONAL',
      'elk.spacing.nodeNode': String(panel.nodeSpacing ?? 24),
      'elk.layered.spacing.nodeNodeBetweenLayers': String(panel.layerSpacing ?? 54),
      'elk.padding': '[top=12,left=12,bottom=12,right=12]',
    },
    children: panel.nodes.map(n => ({
      id: n.id,
      width: n.width ?? 180,
      height: n.height ?? (n.subtitle ? 58 : 44),
    })),
    edges: panel.edges.map(e => ({
      id: e.id,
      sources: [e.source],
      targets: [e.target],
    })),
  };

  const laid = await elk.layout(elkGraph);
  const rawW = Math.max(1, laid.width ?? inner.width);
  const rawH = Math.max(1, laid.height ?? inner.height);
  const captionSpace = panel.caption ? 22 : 6;
  const availW = Math.max(80, inner.width - 12);
  const availH = Math.max(60, inner.height - captionSpace - 8);
  const fitScale = Math.min(1, availW / rawW, availH / rawH);
  const offsetX = inner.x + (inner.width - rawW * fitScale) / 2;
  const offsetY = inner.y + (availH - rawH * fitScale) / 2 + 4;

  const gen = rough.generator();
  let usedRough = false;
  const parts: string[] = ['<defs>'];
  for (const tone of new Set(panel.edges.map(e => e.tone ?? 'slate'))) {
    parts.push(
      `<marker id="${idPrefix}-arrow-${tone}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">` +
        `<path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="${style.accents[tone].main}"/>` +
        `</marker>`,
    );
  }
  parts.push('</defs>');
  parts.push(
    `<g transform="translate(${offsetX.toFixed(1)}, ${offsetY.toFixed(1)}) scale(${fitScale.toFixed(4)})">`,
  );

  for (const e of laid.edges ?? []) {
    const meta = edgeMap.get(e.id);
    const section = e.sections?.[0];
    if (!meta || !section) continue;
    const tone = meta.tone ?? 'slate';
    const acc = style.accents[tone];
    const pts = [section.startPoint, ...(section.bendPoints ?? []), section.endPoint];
    const useSketch = meta.sketch ?? style.sketchDefault;

    if (useSketch) {
      usedRough = true;
      const drawable = gen.linearPath(
        pts.map(p => [p.x, p.y] as [number, number]),
        {
          stroke: acc.main,
          strokeWidth: 2,
          roughness: 1.3,
          seed: e.id.length * 37 + 11,
          strokeLineDash: meta.dashed ? [6, 4] : undefined,
        },
      );
      parts.push(`<g marker-end="url(#${idPrefix}-arrow-${tone})">${roughDrawableToSvgPaths(drawable)}</g>`);
    } else {
      parts.push(
        `<path d="${buildRoundedPolylinePath(pts, 10)}" fill="none" stroke="${acc.main}" stroke-width="2" stroke-linecap="round"${meta.dashed ? ' stroke-dasharray="6 4"' : ''} marker-end="url(#${idPrefix}-arrow-${tone})"/>`,
      );
    }

    if (meta.label && pts.length >= 2) {
      const mid = Math.floor(pts.length / 2);
      const mx = (pts[mid - 1]!.x + pts[mid]!.x) / 2;
      const my = (pts[mid - 1]!.y + pts[mid]!.y) / 2;
      const lw = Math.max(44, meta.label.length * 6.2 + 12);
      parts.push(
        `<rect x="${(mx - lw / 2).toFixed(1)}" y="${(my - 9).toFixed(1)}" width="${lw.toFixed(1)}" height="17" rx="8.5" fill="${style.cardBg}" stroke="${acc.border}" stroke-width="1"/>`,
        `<text x="${mx.toFixed(1)}" y="${(my + 3).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="9.5" font-weight="600" fill="${acc.text}">${escapeXml(meta.label)}</text>`,
      );
    }
  }

  for (const child of laid.children ?? []) {
    const meta = nodeMap.get(child.id);
    if (!meta) continue;
    const acc = style.accents[meta.tone];
    const x = child.x ?? 0;
    const y = child.y ?? 0;
    const w = child.width ?? 180;
    const h = child.height ?? 58;
    const useSketch = meta.sketch ?? style.sketchDefault;

    if (useSketch) {
      usedRough = true;
      parts.push(
        roughDrawableToSvgPaths(
          gen.rectangle(x, y, w, h, {
            fill: acc.softTint,
            fillStyle: 'solid',
            stroke: acc.main,
            strokeWidth: 1.8,
            roughness: 1.2,
            seed: child.id.length * 53 + 7,
          }),
        ),
      );
    } else {
      parts.push(
        `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${h.toFixed(1)}" rx="10" fill="${style.cardBg}" stroke="${acc.border}" stroke-width="1.4" filter="url(#ts-eco-node-shadow)"/>`,
        `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="5.5" height="${h.toFixed(1)}" rx="2.75" fill="${acc.main}"/>`,
      );
    }

    let textStartX = x + 15;
    if (meta.icon && style.showIcons) {
      parts.push(
        renderIconMedallion(meta.icon, {
          cx: x + 26,
          cy: y + h / 2,
          radius: 13,
          bg: acc.softTint,
          border: acc.border,
          color: acc.main,
          strokeWidth: 2,
        }),
      );
      textStartX = x + 46;
    }

    const titleY = meta.subtitle ? y + h / 2 - 4 : y + h / 2 + 4;
    parts.push(
      `<text x="${textStartX.toFixed(1)}" y="${titleY.toFixed(1)}" font-family="${style.fontSans}" font-size="11.5" font-weight="700" fill="${style.inkPrimary}">${escapeXml(meta.title)}</text>`,
    );
    if (meta.subtitle) {
      parts.push(
        `<text x="${textStartX.toFixed(1)}" y="${(y + h / 2 + 12).toFixed(1)}" font-family="${style.fontMono}" font-size="9.5" fill="${style.inkMuted}">${escapeXml(meta.subtitle)}</text>`,
      );
    }
    if (meta.badge) {
      const bw = Math.max(40, meta.badge.length * 5.8 + 12);
      const bx = x + w - bw - 8;
      const by = y - 8;
      parts.push(
        `<rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${bw.toFixed(1)}" height="16" rx="8" fill="${acc.main}"/>`,
        `<text x="${(bx + bw / 2).toFixed(1)}" y="${(by + 11.2).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="8.8" font-weight="700" fill="#FFFFFF">${escapeXml(meta.badge)}</text>`,
      );
    }
  }

  parts.push('</g>');
  if (panel.caption) {
    parts.push(
      `<text x="${(inner.x + inner.width / 2).toFixed(1)}" y="${(inner.y + inner.height - 4).toFixed(1)}" text-anchor="middle" font-family="${style.fontMono}" font-size="10" fill="${style.inkMuted}">${escapeXml(panel.caption)}</text>`,
    );
  }
  return {svg: parts.join('\n'), usedRough};
}
