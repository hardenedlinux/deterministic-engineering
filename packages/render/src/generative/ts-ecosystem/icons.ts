// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Internal Lucide vector icon loader for `@deterministic-engineering/render/generative` TS backend.
 */

import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';

const SAFE_ICON_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const req = createRequire(import.meta.url);
const iconInnerCache = new Map<string, string>();

export function escapeXml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function loadLucideInnerSvg(iconName: string): string {
  if (!SAFE_ICON_NAME_RE.test(iconName)) {
    throw new Error(`Invalid Lucide icon name (must match kebab-case): ${iconName}`);
  }
  const cached = iconInnerCache.get(iconName);
  if (cached !== undefined) return cached;

  const resolvedPath = req.resolve(`lucide-static/icons/${iconName}.svg`);
  const raw = readFileSync(resolvedPath, 'utf8');
  const match = raw.match(/<svg\b[^>]*>([\s\S]*?)<\/svg>/i);
  if (!match || !match[1]) {
    throw new Error(`Malformed Lucide SVG asset: ${iconName}`);
  }
  const inner = match[1].replace(/<!--[\s\S]*?-->/g, '').trim();
  iconInnerCache.set(iconName, inner);
  return inner;
}

export function renderLucideIcon(
  iconName: string,
  opts: {
    readonly x: number;
    readonly y: number;
    readonly size: number;
    readonly color: string;
    readonly strokeWidth?: number;
  },
): string {
  const inner = loadLucideInnerSvg(iconName);
  const sw = opts.strokeWidth ?? 2;
  return `<svg x="${opts.x.toFixed(1)}" y="${opts.y.toFixed(1)}" width="${opts.size}" height="${opts.size}" viewBox="0 0 24 24" fill="none" stroke="${opts.color}" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round">${inner}</svg>`;
}

export function renderIconMedallion(
  iconName: string,
  opts: {
    readonly cx: number;
    readonly cy: number;
    readonly radius: number;
    readonly bg: string;
    readonly border: string;
    readonly color: string;
    readonly strokeWidth?: number;
  },
): string {
  const iconSize = Math.round(opts.radius * 1.15);
  return [
    `<circle cx="${opts.cx.toFixed(1)}" cy="${opts.cy.toFixed(1)}" r="${opts.radius.toFixed(1)}" fill="${opts.bg}" stroke="${opts.border}" stroke-width="1.5"/>`,
    renderLucideIcon(iconName, {
      x: opts.cx - iconSize / 2,
      y: opts.cy - iconSize / 2,
      size: iconSize,
      color: opts.color,
      strokeWidth: opts.strokeWidth ?? 2,
    }),
  ].join('');
}
