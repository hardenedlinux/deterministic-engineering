// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Internal Apache ECharts 6 SSR pure-SVG chart adapter with deterministic class/ID normalization.
 */

import * as echarts from 'echarts';

export function renderEChartsEmbeddedSvg(
  option: Record<string, unknown>,
  box: {readonly x: number; readonly y: number; readonly width: number; readonly height: number},
  idPrefix: string,
): string {
  const w = Math.max(120, Math.round(box.width));
  const h = Math.max(80, Math.round(box.height));
  const chart = echarts.init(null, null, {
    renderer: 'svg',
    ssr: true,
    width: w,
    height: h,
  });
  try {
    chart.setOption({
      animation: false,
      backgroundColor: 'transparent',
      ...option,
    });
    const rawSvg = chart.renderToSVGString();
    const match = rawSvg.match(/<svg\b[^>]*>([\s\S]*?)<\/svg>/i);
    if (!match || !match[1]) {
      throw new Error('ECharts SSR produced malformed SVG');
    }
    const clsMap = new Map<string, string>();
    const inner = match[1]
      .replace(/\bzr\d+-cls-(\d+)\b/g, full => {
        let mapped = clsMap.get(full);
        if (!mapped) {
          mapped = `${idPrefix}-cls-${clsMap.size}`;
          clsMap.set(full, mapped);
        }
        return mapped;
      })
      .replace(/\bzr\d+-/g, 'zr-')
      .replace(/\bid="([^"]+)"/g, `id="${idPrefix}-$1"`)
      .replace(/url\(#([^)]+)\)/g, `url(#${idPrefix}-$1)`);
    return `<svg x="${box.x.toFixed(1)}" y="${box.y.toFixed(1)}" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">${inner}</svg>`;
  } finally {
    chart.dispose();
  }
}
