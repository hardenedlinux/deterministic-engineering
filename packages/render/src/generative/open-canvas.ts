// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Open Multimodal Canvas & Narrow-Waist Deterministic Verifier.
 *
 * Replaces rigid dashboard/panel templates with an open creative runtime designed to
 * amplify — not constrain — frontier multimodal LLMs:
 *   1. Open Authoring Modes:
 *      - `svg-scene`: Free-form bespoke SVG authored directly by an LLM/agent with
 *        composable helpers (ECharts 6 SSR, ELK.js coordinate solver, D3 scales/shapes,
 *        Rough.js organic paths, Lucide icons) — zero fixed grid or card templates.
 *      - `multimodal-hybrid`: Native multimodal AI artwork/illustration composited at
 *        exact 2x Retina pixel alignment with an arbitrary precision vector/data/math
 *        SVG overlay via Sharp + Rust Resvg.
 *      - `native-multimodal`: Pure multimodal raster deliverable verified purely by
 *        narrow-waist invariants and VLM visual inspection.
 *   2. Narrow-Waist Deterministic Verifier (`verifyCanvasDeliverable`):
 *      Does NOT police visual metaphor, layout, or aesthetics. Enforces only objective
 *      invariants: decodable Retina resolution, non-blank visual entropy, well-formed
 *      vector XML, grounded live-fact presence (zero hallucinated numbers), and SHA-256
 *      cryptographic provenance.
 *   3. Iterative Multimodal Vision Critic Loop (`runMultimodalRefinementLoop`):
 *      First-class `Synthesize -> Render -> Narrow-Waist Verify -> VLM Visually Inspect -> Refine`
 *      closed loop driven by unified Scheme `VisualOptions` (`types.ss`).
 */

import {createHash} from 'node:crypto';
import {existsSync, readFileSync} from 'node:fs';
import {Resvg} from '@resvg/resvg-js';
import * as d3Scale from 'd3-scale';
import * as d3Shape from 'd3-shape';
import ELK from 'elkjs/lib/elk.bundled.js';
import rough from 'roughjs';
import sharp from 'sharp';
import type {BitmapGeneratorCallback} from './pipeline';
import {renderEChartsEmbeddedSvg} from './ts-ecosystem/echarts-ssr';
import {escapeXml, renderIconMedallion, renderLucideIcon} from './ts-ecosystem/icons';
import {
  resolveSurfaceStyleFromVisual,
  type ResolvedSurfaceStyle,
} from './ts-ecosystem/style-bridge';
import type {GeneratorMode, VisualOptions} from './types';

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

let cachedFonts: readonly string[] | undefined;
function resolveFontFiles(): readonly string[] {
  if (cachedFonts !== undefined) return cachedFonts;
  cachedFonts = CANDIDATE_FONT_FILES.filter(p => existsSync(p));
  return cachedFonts;
}

export interface GroundedFactAssertion {
  readonly id: string;
  readonly label: string;
  /** Exact live value / count / SHA-256 prefix that must appear faithfully. */
  readonly exactToken: string;
}

export interface RoughDrawableOptions {
  readonly stroke?: string;
  readonly strokeWidth?: number;
  readonly fill?: string;
  readonly fillStyle?: string;
  readonly roughness?: number;
  readonly bowing?: number;
  readonly seed?: number;
}

export interface OpenCanvasRoughHelper {
  readonly path: (d: string, opts?: RoughDrawableOptions) => string;
  readonly rect: (x: number, y: number, w: number, h: number, opts?: RoughDrawableOptions) => string;
  readonly circle: (cx: number, cy: number, diameter: number, opts?: RoughDrawableOptions) => string;
  readonly line: (x1: number, y1: number, x2: number, y2: number, opts?: RoughDrawableOptions) => string;
}

export interface OpenCanvasElkNodeInput {
  readonly id: string;
  readonly width: number;
  readonly height: number;
}

export interface OpenCanvasElkEdgeInput {
  readonly id: string;
  readonly sources: readonly string[];
  readonly targets: readonly string[];
}

export interface OpenCanvasElkLayoutResult {
  readonly width: number;
  readonly height: number;
  readonly nodes: readonly {
    readonly id: string;
    readonly x: number;
    readonly y: number;
    readonly width: number;
    readonly height: number;
  }[];
  readonly edges: readonly {
    readonly id: string;
    readonly points: readonly {readonly x: number; readonly y: number}[];
  }[];
}

/**
 * Open composable toolkit handed to any LLM-authored free-form scene composer.
 * Provides precision math/chart/layout/icon primitives without imposing any fixed
 * dashboard grid, card chrome, or visual metaphor.
 */
export interface OpenCanvasToolkit {
  readonly width: number;
  readonly height: number;
  readonly scale: number;
  /** Advisory palette & typography tokens mapped from unified Scheme `VisualOptions`. */
  readonly palette: ResolvedSurfaceStyle;
  readonly escapeXml: (text: string) => string;
  readonly echarts: (
    option: Record<string, unknown>,
    box: {readonly x: number; readonly y: number; readonly width: number; readonly height: number},
    idPrefix?: string,
  ) => string;
  readonly elkLayout: (graph: {
    readonly direction?: 'RIGHT' | 'DOWN' | 'LEFT' | 'UP';
    readonly nodeSpacing?: number;
    readonly layerSpacing?: number;
    readonly nodes: readonly OpenCanvasElkNodeInput[];
    readonly edges: readonly OpenCanvasElkEdgeInput[];
  }) => Promise<OpenCanvasElkLayoutResult>;
  readonly icon: (
    name: string,
    opts: {
      readonly x: number;
      readonly y: number;
      readonly size: number;
      readonly color: string;
      readonly strokeWidth?: number;
    },
  ) => string;
  readonly iconMedallion: (
    name: string,
    opts: {
      readonly cx: number;
      readonly cy: number;
      readonly radius: number;
      readonly bg: string;
      readonly border: string;
      readonly color: string;
      readonly strokeWidth?: number;
    },
  ) => string;
  readonly rough: OpenCanvasRoughHelper;
  readonly d3: {
    readonly scaleLinear: typeof d3Scale.scaleLinear;
    readonly scaleLog: typeof d3Scale.scaleLog;
    readonly scaleBand: typeof d3Scale.scaleBand;
    readonly line: typeof d3Shape.line;
    readonly area: typeof d3Shape.area;
    readonly arc: typeof d3Shape.arc;
    readonly curveCatmullRom: typeof d3Shape.curveCatmullRom;
    readonly curveMonotoneX: typeof d3Shape.curveMonotoneX;
    readonly curveBasis: typeof d3Shape.curveBasis;
  };
}

function renderRoughDrawableToSvg(drawable: ReturnType<ReturnType<typeof rough.generator>['rectangle']>): string {
  const gen = rough.generator();
  const paths = gen.toPaths(drawable);
  return paths
    .map(p => {
      const attrs = [
        `d="${p.d}"`,
        `fill="${p.fill && p.fill !== 'none' ? p.fill : 'none'}"`,
        `stroke="${p.stroke && p.stroke !== 'none' ? p.stroke : 'none'}"`,
        `stroke-width="${p.strokeWidth}"`,
        'stroke-linecap="round"',
        'stroke-linejoin="round"',
      ];
      return `<path ${attrs.join(' ')}/>`;
    })
    .join('');
}

export function createOpenCanvasToolkit(params: {
  readonly width: number;
  readonly height: number;
  readonly scale?: number;
  readonly visual?: VisualOptions;
}): OpenCanvasToolkit {
  const scale = params.scale ?? 2;
  const palette = resolveSurfaceStyleFromVisual(params.visual);
  const roughGen = rough.generator();
  let echartsCounter = 0;

  return {
    width: params.width,
    height: params.height,
    scale,
    palette,
    escapeXml,
    echarts: (option, box, idPrefix) =>
      renderEChartsEmbeddedSvg(option, box, idPrefix ?? `oc-ec-${++echartsCounter}`),
    elkLayout: async graph => {
      const elk = new ELK();
      const layout = (await elk.layout({
        id: 'open-canvas-elk-root',
        layoutOptions: {
          'elk.algorithm': 'layered',
          'elk.direction': graph.direction ?? 'RIGHT',
          'elk.edgeRouting': 'ORTHOGONAL',
          'elk.spacing.nodeNode': String(graph.nodeSpacing ?? 28),
          'elk.layered.spacing.nodeNodeBetweenLayers': String(graph.layerSpacing ?? 64),
        },
        children: graph.nodes.map(n => ({id: n.id, width: n.width, height: n.height})),
        edges: graph.edges.map(e => ({
          id: e.id,
          sources: [...e.sources],
          targets: [...e.targets],
        })),
      })) as {
        width?: number;
        height?: number;
        children?: Array<{id: string; x?: number; y?: number; width?: number; height?: number}>;
        edges?: Array<{
          id: string;
          sections?: Array<{
            startPoint: {x: number; y: number};
            bendPoints?: Array<{x: number; y: number}>;
            endPoint: {x: number; y: number};
          }>;
        }>;
      };
      const nodes = (layout.children ?? []).map(n => ({
        id: n.id,
        x: n.x ?? 0,
        y: n.y ?? 0,
        width: n.width ?? 0,
        height: n.height ?? 0,
      }));
      const edges = (layout.edges ?? []).map(e => {
        const pts: {x: number; y: number}[] = [];
        for (const sec of e.sections ?? []) {
          pts.push({x: sec.startPoint.x, y: sec.startPoint.y});
          for (const bp of sec.bendPoints ?? []) {
            pts.push({x: bp.x, y: bp.y});
          }
          pts.push({x: sec.endPoint.x, y: sec.endPoint.y});
        }
        return {id: e.id, points: pts};
      });
      return {
        width: layout.width ?? 0,
        height: layout.height ?? 0,
        nodes,
        edges,
      };
    },
    icon: renderLucideIcon,
    iconMedallion: renderIconMedallion,
    rough: {
      path: (d, opts) =>
        renderRoughDrawableToSvg(roughGen.path(d, {seed: 42, roughness: 1.1, ...opts})),
      rect: (x, y, w, h, opts) =>
        renderRoughDrawableToSvg(roughGen.rectangle(x, y, w, h, {seed: 42, roughness: 1.1, ...opts})),
      circle: (cx, cy, diameter, opts) =>
        renderRoughDrawableToSvg(roughGen.circle(cx, cy, diameter, {seed: 42, roughness: 1.1, ...opts})),
      line: (x1, y1, x2, y2, opts) =>
        renderRoughDrawableToSvg(roughGen.line(x1, y1, x2, y2, {seed: 42, roughness: 1.1, ...opts})),
    },
    d3: {
      scaleLinear: d3Scale.scaleLinear,
      scaleLog: d3Scale.scaleLog,
      scaleBand: d3Scale.scaleBand,
      line: d3Shape.line,
      area: d3Shape.area,
      arc: d3Shape.arc,
      curveCatmullRom: d3Shape.curveCatmullRom,
      curveMonotoneX: d3Shape.curveMonotoneX,
      curveBasis: d3Shape.curveBasis,
    },
  };
}

export type OpenCanvasSource =
  | {
      readonly kind: 'svg-scene';
      readonly svg: string | ((tk: OpenCanvasToolkit) => string | Promise<string>);
    }
  | {
      readonly kind: 'multimodal-hybrid';
      /** Path or raw bytes of a native multimodal AI illustration / artwork / photograph. */
      readonly baseImage: Uint8Array | string;
      readonly baseFit?: 'cover' | 'contain' | 'fill';
      /** Optional free-form vector/data/math SVG overlay composited at Retina pixel alignment. */
      readonly overlaySvg?: string | ((tk: OpenCanvasToolkit) => string | Promise<string>);
    }
  | {
      readonly kind: 'native-multimodal';
      readonly image: Uint8Array | string;
    };

export interface OpenCanvasRequest {
  readonly source: OpenCanvasSource;
  readonly width?: number;
  readonly height?: number;
  readonly scale?: number;
  /** Unified Scheme `VisualOptions` (advisory tokens & provenance binding). */
  readonly visual?: VisualOptions;
  /** Optional live grounded facts to verify against the rendered deliverable. */
  readonly groundedFacts?: readonly GroundedFactAssertion[];
  /**
   * When true, `verifyCanvasDeliverable` rejects `COGNITIVE_OVERLOAD` vector scenes
   * (excessive raw code jargon, internal pipeline leaks, or dense prose walls) as `NEEDS_REVISION`.
   */
  readonly enforceHumanComprehension?: boolean;
}

export interface CanvasVerificationIssue {
  readonly code:
    | 'INVALID_RASTER'
    | 'RESOLUTION_TOO_SMALL'
    | 'BLANK_CANVAS'
    | 'MALFORMED_SVG'
    | 'MISSING_GROUNDED_FACT'
    | 'HUMAN_COGNITIVE_OVERLOAD';
  readonly detail: string;
}

export type HumanComprehensionVerdict =
  | 'HUMAN_CLEAR'
  | 'TEXT_PRESSURE_WARNING'
  | 'COGNITIVE_OVERLOAD';

/**
 * Deterministic cognitive-ergonomics telemetry extracted from a rendered vector scene.
 * Designed around perspective-taking (empathy for a first-time human reader) rather than
 * blind word-count caps: distinguishes helpful intuition from code-jargon dumps, redundant
 * multi-box repetition, prose walls, and internal dev-pipeline leakage.
 */
export interface HumanVisualComprehensionReport {
  readonly verdict: HumanComprehensionVerdict;
  readonly textNodeCount: number;
  readonly totalWords: number;
  readonly codeDenseTextNodeCount: number;
  readonly rawCodeIdentifiers: readonly string[];
  readonly redundantConcepts: readonly string[];
  readonly longProseNodes: readonly string[];
  readonly internalDevLeaks: readonly string[];
  readonly adversarialCritiques: readonly string[];
}

export interface CanvasVerificationReport {
  readonly verdict: 'ADMIT_ARTIFACT' | 'NEEDS_REVISION';
  readonly width: number;
  readonly height: number;
  readonly visualEntropyStdev: number;
  readonly verifiedFacts: readonly string[];
  readonly missingFacts: readonly string[];
  /** Facts present on a pure-raster deliverable that require VLM visual attestation. */
  readonly pendingVisionFacts: readonly string[];
  readonly issues: readonly CanvasVerificationIssue[];
  readonly pngSHA256: string;
  /** Always populated for SVG / hybrid scenes to surface human cognitive-load diagnostics. */
  readonly humanComprehension?: HumanVisualComprehensionReport;
}

export interface OpenCanvasResult {
  readonly kind: OpenCanvasSource['kind'];
  readonly width: number;
  readonly height: number;
  readonly png: Uint8Array;
  readonly pngSHA256: string;
  readonly svg?: string;
  readonly svgSHA256?: string;
  readonly baseImageSHA256?: string;
  readonly verification: CanvasVerificationReport;
  readonly renderMs: number;
}

function rasterizeSvgToPng(svg: string, targetPixelWidth: number): Uint8Array {
  const fontFiles = resolveFontFiles();
  const resvg = new Resvg(svg, {
    fitTo: {mode: 'width', value: targetPixelWidth},
    font:
      fontFiles.length > 0
        ? {
            fontFiles: [...fontFiles],
            loadSystemFonts: false,
            defaultFontFamily: 'Helvetica Neue',
          }
        : {
            loadSystemFonts: true,
            defaultFontFamily: 'Helvetica Neue',
          },
  });
  return new Uint8Array(resvg.render().asPng());
}

function loadImageBytes(src: Uint8Array | string): Uint8Array {
  if (typeof src === 'string') {
    return new Uint8Array(readFileSync(src));
  }
  return src;
}

const INTERNAL_DEV_LEAK_PATTERNS: readonly {readonly label: string; readonly re: RegExp}[] = [
  {label: 'distinct visual world', re: /\b\d+(?:st|nd|rd|th)\s+distinct\s+visual\s+world\b/i},
  {label: 'Divergent Brief', re: /\bDivergent\s+Brief\b/i},
  {label: 'Brief SHA-256', re: /\bBrief\s+(?:SHA-256)?[:\s]+[0-9a-f]{8,}\b/i},
  {label: 'Scheme SSOT runtime-mode', re: /\bScheme\s+SSOT\s+runtime-mode\b/i},
  {label: 'Open Multimodal Canvas', re: /\bOpen\s+Multimodal\s+Canvas\b/i},
  {label: 'SVG-SCENE / hybrid mode', re: /\b(?:SVG-SCENE|multimodal-hybrid|ts-ecosystem)\b/i},
  {label: 'Retina pixel spec', re: /\b3200\s*x\s*1800\b/i},
  {label: 'SHA-256 Profile Verified', re: /\bSHA-256\s+Profile\s+Verified\b/i},
];

const RAW_CODE_OPERATOR_RE = /(?:==|!=|:=|&&|\|\||=>)/;
const CAMEL_CASE_IDENT_RE = /\b[a-z]{2,}[A-Z][a-zA-Z0-9]{4,}\b/g;

function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'");
}

/**
 * Extract visible text nodes from an SVG document and evaluate them through an
 * adversarial human-comprehension lens (perspective-taking for a first-time reader):
 *   - Flags raw code identifiers (`camelCase`, `:=`, `&&`, `==`) leaking into human prose
 *   - Flags redundant multi-box restatements of the same concept
 *   - Flags long prose walls that belong in a visual metaphor/icon instead of sentences
 *   - Flags internal render-pipeline metadata leaked onto human-facing artwork
 */
export function auditHumanVisualComprehension(
  svg: string,
  opts?: {readonly groundedFacts?: readonly GroundedFactAssertion[]},
): HumanVisualComprehensionReport {
  const stripped = svg
    .replace(/<defs\b[\s\S]*?<\/defs>/gi, '')
    .replace(/<style\b[\s\S]*?<\/style>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '');

  const textNodes: string[] = [];
  const textTagRe = /<text\b[^>]*>([\s\S]*?)<\/text>/gi;
  let match: RegExpExecArray | null;
  while ((match = textTagRe.exec(stripped)) !== null) {
    const inner = decodeXmlEntities(match[1]!.replace(/<[^>]+>/g, ' '))
      .replace(/\s+/g, ' ')
      .trim();
    if (inner.length > 0) {
      textNodes.push(inner);
    }
  }

  const groundedTokens = new Set((opts?.groundedFacts ?? []).map(f => f.exactToken));
  const rawCodeIdSet = new Set<string>();
  let codeDenseTextNodeCount = 0;
  let totalWords = 0;
  const longProseNodes: string[] = [];
  const internalDevLeaksSet = new Set<string>();
  const phraseCounts = new Map<string, number>();

  for (const node of textNodes) {
    const words = node.split(/\s+/).filter(Boolean);
    totalWords += words.length;

    if (words.length > 16) {
      longProseNodes.push(node.length > 90 ? `${node.slice(0, 87)}...` : node);
    }

    for (const pat of INTERNAL_DEV_LEAK_PATTERNS) {
      if (pat.re.test(node)) {
        internalDevLeaksSet.add(pat.label);
      }
    }

    const camelMatches = node.match(CAMEL_CASE_IDENT_RE) ?? [];
    const nonGroundedCamel = camelMatches.filter(id => !groundedTokens.has(id));
    for (const id of nonGroundedCamel) {
      rawCodeIdSet.add(id);
    }
    const hasCodeOp = RAW_CODE_OPERATOR_RE.test(node);
    if (nonGroundedCamel.length > 0 || hasCodeOp) {
      codeDenseTextNodeCount += 1;
    }

    // Track repeated 3-word normalized phrases across distinct text nodes (redundancy detector)
    const cleanWords = node
      .toLowerCase()
      .replace(/[^a-z0-9\s-]/g, ' ')
      .split(/\s+/)
      .filter(w => w.length >= 3);
    const seenInNode = new Set<string>();
    for (let i = 0; i + 2 < cleanWords.length; i++) {
      const trigram = `${cleanWords[i]} ${cleanWords[i + 1]} ${cleanWords[i + 2]}`;
      if (!seenInNode.has(trigram)) {
        seenInNode.add(trigram);
        phraseCounts.set(trigram, (phraseCounts.get(trigram) ?? 0) + 1);
      }
    }
  }

  const redundantConcepts = [...phraseCounts.entries()]
    .filter(([, count]) => count >= 3)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([phrase, count]) => `"${phrase}" (x${count})`);

  const rawCodeIdentifiers = [...rawCodeIdSet].slice(0, 12);
  const internalDevLeaks = [...internalDevLeaksSet];
  const adversarialCritiques: string[] = [];

  if (codeDenseTextNodeCount >= 3) {
    adversarialCritiques.push(
      `Code-jargon pressure: ${codeDenseTextNodeCount} text nodes contain raw camelCase identifiers or boolean operators (${rawCodeIdentifiers.slice(0, 5).join(', ') || ':= / && / =='}). A first-time human reader is not a Quint parser — translate mechanisms into plain human cause-and-effect paired with visual cues.`,
    );
  }
  if (redundantConcepts.length > 0) {
    adversarialCritiques.push(
      `Redundant restatement detected across multiple boxes: ${redundantConcepts.join(', ')}. Show each security mechanism visually once and state its takeaway once — cut repetition, not intuition.`,
    );
  }
  if (longProseNodes.length > 0) {
    adversarialCritiques.push(
      `Prose-wall pressure: ${longProseNodes.length} text lines exceed 16 words. Break dense sentences into a visual state contrast + crisp headline + short human takeaway.`,
    );
  }
  if (internalDevLeaks.length > 0) {
    adversarialCritiques.push(
      `Internal pipeline leakage on human-facing figure: ${internalDevLeaks.join(', ')}. Move build/provenance metadata into figure.profile.json so the artwork speaks purely to human learners.`,
    );
  }
  if (totalWords > 200) {
    adversarialCritiques.push(
      `High total reading load (${totalWords} words across ${textNodes.length} text nodes). Ask: which text boxes are doing work that an icon, physical contrast, or directional visual metaphor could communicate in 3 seconds?`,
    );
  }

  let verdict: HumanComprehensionVerdict = 'HUMAN_CLEAR';
  if (
    codeDenseTextNodeCount >= 6 ||
    internalDevLeaks.length >= 2 ||
    longProseNodes.length >= 4 ||
    (totalWords > 240 && codeDenseTextNodeCount >= 4)
  ) {
    verdict = 'COGNITIVE_OVERLOAD';
  } else if (
    codeDenseTextNodeCount >= 3 ||
    internalDevLeaks.length >= 1 ||
    longProseNodes.length >= 2 ||
    redundantConcepts.length >= 2 ||
    totalWords > 175
  ) {
    verdict = 'TEXT_PRESSURE_WARNING';
  }

  return Object.freeze({
    verdict,
    textNodeCount: textNodes.length,
    totalWords,
    codeDenseTextNodeCount,
    rawCodeIdentifiers,
    redundantConcepts,
    longProseNodes,
    internalDevLeaks,
    adversarialCritiques,
  });
}

/**
 * Narrow-waist deterministic verifier for ANY open multimodal canvas deliverable.
 * Never restricts visual creativity or layout; verifies objective integrity, grounded facts,
 * and surfaces human cognitive-ergonomics diagnostics (optionally gating overload).
 */
export async function verifyCanvasDeliverable(params: {
  readonly png: Uint8Array;
  readonly svg?: string;
  readonly groundedFacts?: readonly GroundedFactAssertion[];
  readonly minWidth?: number;
  readonly minHeight?: number;
  readonly enforceHumanComprehension?: boolean;
}): Promise<CanvasVerificationReport> {
  const minWidth = params.minWidth ?? 640;
  const minHeight = params.minHeight ?? 360;
  const issues: CanvasVerificationIssue[] = [];
  const pngSHA256 = sha256Hex(params.png);

  let width = 0;
  let height = 0;
  let visualEntropyStdev = 0;

  try {
    const img = sharp(params.png);
    const meta = await img.metadata();
    const stats = await img.stats();
    width = meta.width ?? 0;
    height = meta.height ?? 0;
    const rgbChannels = stats.channels.slice(0, 3);
    visualEntropyStdev =
      rgbChannels.length > 0
        ? rgbChannels.reduce((acc, c) => acc + c.stdev, 0) / rgbChannels.length
        : 0;
  } catch (err) {
    issues.push({
      code: 'INVALID_RASTER',
      detail: `Failed to decode raster output: ${err instanceof Error ? err.message : String(err)}`,
    });
  }

  if (width < minWidth || height < minHeight) {
    issues.push({
      code: 'RESOLUTION_TOO_SMALL',
      detail: `Rendered image ${width}x${height} is smaller than minimum ${minWidth}x${minHeight}.`,
    });
  }
  if (visualEntropyStdev < 1.5) {
    issues.push({
      code: 'BLANK_CANVAS',
      detail: `Visual RGB stdev (${visualEntropyStdev.toFixed(2)}) indicates a blank or flat-color canvas.`,
    });
  }

  if (params.svg !== undefined) {
    const trimmed = params.svg.trim();
    if (!trimmed.startsWith('<svg') || !trimmed.endsWith('</svg>')) {
      issues.push({
        code: 'MALFORMED_SVG',
        detail: 'Vector SVG scene must be a complete well-formed <svg>...</svg> document.',
      });
    }
  }

  const verifiedFacts: string[] = [];
  const missingFacts: string[] = [];
  const pendingVisionFacts: string[] = [];

  for (const fact of params.groundedFacts ?? []) {
    if (params.svg !== undefined) {
      if (params.svg.includes(fact.exactToken)) {
        verifiedFacts.push(fact.id);
      } else {
        missingFacts.push(fact.id);
        issues.push({
          code: 'MISSING_GROUNDED_FACT',
          detail: `Grounded fact "${fact.id}" (${fact.label}) token "${fact.exactToken}" not found in vector scene.`,
        });
      }
    } else {
      pendingVisionFacts.push(fact.id);
    }
  }

  const humanComprehension =
    params.svg !== undefined
      ? auditHumanVisualComprehension(params.svg, {groundedFacts: params.groundedFacts})
      : undefined;

  if (
    params.enforceHumanComprehension === true &&
    humanComprehension !== undefined &&
    humanComprehension.verdict === 'COGNITIVE_OVERLOAD'
  ) {
    issues.push({
      code: 'HUMAN_COGNITIVE_OVERLOAD',
      detail: `Adversarial human-comprehension audit flagged COGNITIVE_OVERLOAD (words=${humanComprehension.totalWords}, codeNodes=${humanComprehension.codeDenseTextNodeCount}, devLeaks=${humanComprehension.internalDevLeaks.length}): ${humanComprehension.adversarialCritiques.join(' | ')}`,
    });
  }

  return Object.freeze({
    verdict: issues.length === 0 ? 'ADMIT_ARTIFACT' : 'NEEDS_REVISION',
    width,
    height,
    visualEntropyStdev: Number(visualEntropyStdev.toFixed(3)),
    verifiedFacts,
    missingFacts,
    pendingVisionFacts,
    issues,
    pngSHA256,
    ...(humanComprehension !== undefined ? {humanComprehension} : {}),
  });
}

/**
 * Render an open multimodal canvas deliverable (free-form SVG, multimodal hybrid
 * illustration + vector overlay, or pure multimodal raster) and run the narrow-waist
 * deterministic verifier.
 */
export async function renderOpenMultimodalCanvas(
  req: OpenCanvasRequest,
): Promise<OpenCanvasResult> {
  const t0 = Date.now();
  const width = req.width ?? 1480;
  const height = req.height ?? 860;
  const scale = req.scale ?? 2;
  const targetW = Math.round(width * scale);
  const targetH = Math.round(height * scale);
  const toolkit = createOpenCanvasToolkit({width, height, scale, visual: req.visual});

  let png: Uint8Array;
  let svg: string | undefined;
  let baseImageSHA256: string | undefined;

  if (req.source.kind === 'svg-scene') {
    svg =
      typeof req.source.svg === 'function' ? await req.source.svg(toolkit) : req.source.svg;
    png = rasterizeSvgToPng(svg, targetW);
  } else if (req.source.kind === 'multimodal-hybrid') {
    const baseBytes = loadImageBytes(req.source.baseImage);
    baseImageSHA256 = sha256Hex(baseBytes);
    let pipeline = sharp(baseBytes).resize(targetW, targetH, {
      fit: req.source.baseFit ?? 'cover',
      position: 'centre',
    });

    if (req.source.overlaySvg !== undefined) {
      svg =
        typeof req.source.overlaySvg === 'function'
          ? await req.source.overlaySvg(toolkit)
          : req.source.overlaySvg;
      const overlayPng = rasterizeSvgToPng(svg, targetW);
      pipeline = pipeline.composite([{input: Buffer.from(overlayPng), top: 0, left: 0}]);
    }

    png = new Uint8Array(await pipeline.png({compressionLevel: 9}).toBuffer());
  } else {
    const rawBytes = loadImageBytes(req.source.image);
    baseImageSHA256 = sha256Hex(rawBytes);
    png = new Uint8Array(await sharp(rawBytes).png({compressionLevel: 9}).toBuffer());
  }

  const verification = await verifyCanvasDeliverable({
    png,
    svg,
    groundedFacts: req.groundedFacts,
    enforceHumanComprehension: req.enforceHumanComprehension,
  });

  return Object.freeze({
    kind: req.source.kind,
    width: verification.width,
    height: verification.height,
    png,
    pngSHA256: verification.pngSHA256,
    ...(svg !== undefined ? {svg, svgSHA256: sha256Hex(svg)} : {}),
    ...(baseImageSHA256 !== undefined ? {baseImageSHA256} : {}),
    verification,
    renderMs: Date.now() - t0,
  });
}

/**
 * Plug ANY open multimodal canvas request directly into `renderGenerativeBitmap`
 * under the unified Scheme `VisualOptions` + `runtimeMode` contract.
 */
export function createOpenCanvasGenerator(
  requestOrFactory:
    | OpenCanvasRequest
    | ((brief: Parameters<BitmapGeneratorCallback>[0]) => OpenCanvasRequest | Promise<OpenCanvasRequest>),
  opts?: {readonly mode?: GeneratorMode; readonly modelLabel?: string},
): BitmapGeneratorCallback {
  return async brief => {
    const baseReq =
      typeof requestOrFactory === 'function' ? await requestOrFactory(brief) : requestOrFactory;
    const mergedReq: OpenCanvasRequest = {
      ...baseReq,
      visual: baseReq.visual ?? brief.visual,
    };
    const rendered = await renderOpenMultimodalCanvas(mergedReq);
    if (rendered.verification.verdict !== 'ADMIT_ARTIFACT') {
      const reasons = rendered.verification.issues.map(i => `${i.code}: ${i.detail}`).join('; ');
      throw new Error(`Open multimodal canvas failed narrow-waist verification: ${reasons}`);
    }
    const mode: GeneratorMode =
      opts?.mode ??
      (rendered.kind === 'native-multimodal'
        ? 'agent-native'
        : rendered.kind === 'multimodal-hybrid'
          ? 'hybrid'
          : 'ts-ecosystem');
    return {
      bytes: rendered.png,
      generator: {
        mode,
        runtime: 'deterministic-engineering-render/open-canvas',
        model:
          opts?.modelLabel ??
          (rendered.kind === 'multimodal-hybrid'
            ? 'multimodal-illustration+open-svg-overlay'
            : rendered.kind === 'svg-scene'
              ? 'open-svg-scene+resvg'
              : 'native-multimodal'),
        notes: `open-canvas:${rendered.kind} ${rendered.width}x${rendered.height} entropy=${rendered.verification.visualEntropyStdev} facts=${rendered.verification.verifiedFacts.length}/${(mergedReq.groundedFacts ?? []).length} (${rendered.renderMs}ms)`,
      },
    };
  };
}

export interface DomainVisualKnowledgeContext {
  readonly scopeIdentity: string;
  readonly subdomain: string;
  readonly title: string;
  readonly invariant: string;
  readonly mechanismPrimitives: readonly string[];
  readonly countermodels?: readonly string[];
  readonly papers?: readonly string[];
  readonly visual?: VisualOptions;
  /** Materialized Gallery reference figure paths for true multimodal Visual Few-Shot inspiration. */
  readonly galleryReferencePaths?: readonly string[];
  /** Previously overused visual clichés/motifs to explicitly diverge away from across sibling cases. */
  readonly avoidOverusedMotifs?: readonly string[];
  /** Previously repeated page skeletons/layouts to explicitly break away from (e.g. 'left-65%-art + right-35%-3-card-sidebar'). */
  readonly avoidRepeatedLayouts?: readonly string[];
  /** Previously repeated background grounds & color palettes to break away from (e.g. 'warm cream parchment + sepia ink'). */
  readonly avoidRepeatedPalettes?: readonly string[];
  /** Authoring freedom hint ensuring the multimodal model is never caged in a fixed sidebar/card shell. */
  readonly compositionFreedom?: 'full-bleed-native' | 'bespoke-hybrid' | 'unconstrained';
}

export interface DivergentVisualBrief {
  readonly kind: 'divergent-visual-brief';
  readonly scopeIdentity: string;
  readonly subdomain: string;
  readonly briefSHA256: string;
  readonly galleryReferencePaths: readonly string[];
  readonly prompt: string;
}

/**
 * Synthesize full subdomain knowledge, formal countermodels, papers, and materialized
 * Gallery reference exemplars into an open divergent multimodal creative brief.
 *
 * Explicitly prevents BOTH motif lock-in (e.g. glass prisms) AND meta-template lock-in
 * (e.g. recycling the same warm-cream parchment background, vintage sepia aesthetic, or
 * left-illustration + right-3-card-sidebar skeleton across unrelated subdomains).
 */
export function buildDivergentVisualBrief(
  ctx: DomainVisualKnowledgeContext,
): DivergentVisualBrief {
  const refs = ctx.galleryReferencePaths ?? [];
  const avoidMotifs = ctx.avoidOverusedMotifs ?? [];
  const avoidLayouts = ctx.avoidRepeatedLayouts ?? [];
  const avoidPalettes = ctx.avoidRepeatedPalettes ?? [];
  const freedom = ctx.compositionFreedom ?? 'unconstrained';
  const lines: string[] = [
    `# Open Multimodal Divergent Visual Brief — ${ctx.title}`,
    `Scope: ${ctx.scopeIdentity} | Subdomain: ${ctx.subdomain} | Composition Freedom: ${freedom}`,
    '',
    '## Core Formal Invariant & Domain Knowledge',
    `Invariant: ${ctx.invariant}`,
  ];

  if (ctx.mechanismPrimitives.length > 0) {
    lines.push('Key Mechanism Primitives:');
    for (const m of ctx.mechanismPrimitives) {
      lines.push(`- ${m}`);
    }
  }
  if (ctx.countermodels && ctx.countermodels.length > 0) {
    lines.push('Adversarial Failure Modes / Countermodels to Dramatize Visually:');
    for (const cm of ctx.countermodels) {
      lines.push(`- ${cm}`);
    }
  }
  if (ctx.papers && ctx.papers.length > 0) {
    lines.push('Grounded Frontier Literature:');
    for (const p of ctx.papers) {
      lines.push(`- ${p}`);
    }
  }
  if (refs.length > 0) {
    lines.push('', '## Visual Few-Shot Gallery Exemplars (Study Composition & Visual Clarity)');
    for (const r of refs) {
      lines.push(`- ${r}`);
    }
  }

  lines.push(
    '',
    '## Creative Divergence Mandate (Anti-Template & Anti-Meta-Shell Rules)',
    '- Invent a VIVID, DOMAIN-NATIVE visual world across ALL FOUR axes simultaneously: (1) Artistic Era & Medium, (2) Canvas Ground & Lighting Temperature, (3) Chromatic Palette, and (4) Spatial Page Architecture.',
    '- Freely draw from the full spectrum of visual media appropriate to the subdomain: dark-room scientific oscilloscope / schlieren fluidics photography, Swiss International modernist poster, Dieter Rams physical industrial-design studio render, Bauhaus Risograph duotone, cyanotype blueprint, electron-microscopy cross-section, graphic storyboard sequence, or editorial illustration.',
    '- Let the subdomain mechanism dictate the spatial geometry (e.g., 50/50 before-vs-after catastrophe/recovery diptych, top-to-bottom phase-space cascade, full-bleed centered hero with integrated math curves, or radial telemetry dial) — DO NOT fall back to a copy-pasted left-art + right-3-card-sidebar + bottom-3-cards shell or warm-cream vintage paper.',
  );

  if (avoidMotifs.length > 0) {
    lines.push(`- Explicitly AVOID repeating these overused motifs: ${avoidMotifs.join(', ')}.`);
  }
  if (avoidLayouts.length > 0) {
    lines.push(`- Explicitly AVOID repeating these page layouts/skeletons: ${avoidLayouts.join(', ')}.`);
  }
  if (avoidPalettes.length > 0) {
    lines.push(`- Explicitly AVOID repeating these background grounds & color palettes: ${avoidPalettes.join(', ')}.`);
  }
  if (ctx.visual) {
    lines.push(
      `- Advisory Scheme Visual Direction: style=${ctx.visual.style ?? 'editorial-illustrated'}, colorMood=${ctx.visual.colorMood ?? 'vibrant-editorial'}, metaphorMode=${ctx.visual.metaphorMode ?? 'symbolic-icons'}, explanationDepth=${ctx.visual.explanationDepth ?? 'mechanism-principle'}.`,
    );
  }

  lines.push(
    '',
    '## Human-First Visual Storytelling & Adversarial Empathy Mandate (换位思考 · 图文声情并茂)',
    '- Audience is a HUMAN learner seeing this mechanism for the first time — NOT an LLM parsing a Quint AST.',
    '- Do NOT blindly delete explanation; instead eliminate REDUNDANCY and JARGON PRESSURE: never explain the same invariant 3 times across title pills, cards, sidebars, and fake 100%-bars.',
    '- Translate internal camelCase identifiers (`pastKeyRetained`, `stepNoFreshEntropyPcs`, etc.) into vivid plain-human cause-and-effect paired with visual cues (burned key, broken lock, brass scale, pressure valve, red slash). Keep formal verification badges in one quiet, crisp archival seal — never scatter internal dev-pipeline metadata (`Brief SHA-256`, `5th distinct visual world`, `runtime-mode`) onto human artwork.',
    '- Every word must earn its place alongside the visual: let the picture carry the spatial/physical intuition and let crisp human phrasing deliver the "Aha!" takeaway.',
  );

  const prompt = lines.join('\n');
  return Object.freeze({
    kind: 'divergent-visual-brief' as const,
    scopeIdentity: ctx.scopeIdentity,
    subdomain: ctx.subdomain,
    briefSHA256: sha256Hex(prompt),
    galleryReferencePaths: [...refs],
    prompt,
  });
}

export interface AdversarialHumanReviewCheck {
  readonly id:
    | 'first-glance-empathy'
    | 'redundancy-interrogation'
    | 'jargon-to-intuition'
    | 'visual-text-synergy'
    | 'teachability-aha-test';
  readonly title: string;
  readonly challengeQuestion: string;
}

export interface AdversarialHumanReviewRubric {
  readonly kind: 'adversarial-human-review-rubric';
  readonly rubricSHA256: string;
  readonly persona: string;
  readonly checks: readonly AdversarialHumanReviewCheck[];
  readonly prompt: string;
}

/**
 * Build a structured Adversarial Empathy Review Rubric (对抗性思维 + 换位思考) that every
 * multimodal LLM / VLM critic applies when inspecting a rendered image from a human
 * learner's visual perspective.
 */
export function buildAdversarialHumanReviewRubric(ctx?: {
  readonly title?: string;
  readonly audience?: string;
  readonly humanComprehension?: HumanVisualComprehensionReport;
}): AdversarialHumanReviewRubric {
  const persona =
    ctx?.audience ??
    'A curious, intelligent human engineer seeing this formal mechanism for the VERY FIRST TIME, with zero access to the Quint source file or paper and 15 seconds to grasp the core idea.';

  const checks: readonly AdversarialHumanReviewCheck[] = [
    {
      id: 'first-glance-empathy',
      title: '3-Second First-Glance Empathy',
      challengeQuestion:
        'Without reading any small print, can a human immediately see what goes wrong vs. what protects the system purely from the visual scene and spatial hierarchy?',
    },
    {
      id: 'redundancy-interrogation',
      title: 'Redundancy Interrogation (Anti-Echo)',
      challengeQuestion:
        'Which boxes, badges, or charts repeat the exact same point already stated elsewhere? Eliminate echo and decorative 100%-bars — never cut helpful intuition, only cut repetition.',
    },
    {
      id: 'jargon-to-intuition',
      title: 'Jargon-to-Intuition Translation',
      challengeQuestion:
        'Are raw code variable names (camelCase, :=, &&, internal TS function names, or pipeline metadata like Brief SHA-256) forcing a human to read like a compiler? Translate into vivid human cause-and-effect and isolate formal proof tokens into one quiet seal.',
    },
    {
      id: 'visual-text-synergy',
      title: 'Show-With-Visuals Synergy (图文声情并茂)',
      challengeQuestion:
        'Where are 2+ lines of prose doing work that a micro-illustration, state icon, broken/locked glyph, or visual contrast could communicate faster and more memorably?',
    },
    {
      id: 'teachability-aha-test',
      title: '20-Second Teachability & Aha-Moment Test',
      challengeQuestion:
        'After studying this image for 20 seconds and closing it, could a human explain WHY the invariant works and what breaks without it to a colleague in 2 plain sentences? If it feels like a crammed spec sheet, REJECT (humanComprehensionPassed: false).',
    },
  ];

  const lines: string[] = [
    `# Adversarial Human-Perspective Visual Review${ctx?.title ? ` — ${ctx.title}` : ''}`,
    `Persona (换位思考): ${persona}`,
    '',
    '## Five Adversarial Challenges (Actively Try to Break Your Own Figure)',
    ...checks.map((c, idx) => `${idx + 1}. **${c.title}** [${c.id}]: ${c.challengeQuestion}`),
  ];

  if (ctx?.humanComprehension) {
    const hc = ctx.humanComprehension;
    lines.push(
      '',
      '## Deterministic Cognitive-Load Telemetry',
      `- Verdict: ${hc.verdict} | Words: ${hc.totalWords} across ${hc.textNodeCount} text nodes | Code-dense nodes: ${hc.codeDenseTextNodeCount} | Internal dev leaks: ${hc.internalDevLeaks.length}`,
    );
    for (const critique of hc.adversarialCritiques) {
      lines.push(`- [ADVERSARIAL SIGNAL] ${critique}`);
    }
  }

  const prompt = lines.join('\n');
  return Object.freeze({
    kind: 'adversarial-human-review-rubric' as const,
    rubricSHA256: sha256Hex(prompt),
    persona,
    checks,
    prompt,
  });
}

export interface VisionCriticFeedback {
  readonly accepted: boolean;
  readonly score: number;
  readonly visualStrengths: readonly string[];
  readonly revisionInstructions: readonly string[];
  /** For pure-raster deliverables, fact IDs visually attested by the multimodal critic. */
  readonly visuallyVerifiedFactIds?: readonly string[];
  /** Explicit adversarial human-empathy gate verdict (when false, convergence is blocked). */
  readonly humanComprehensionPassed?: boolean;
  /** Specific adversarial human-perspective findings (redundancy, jargon pressure, visual-text balance). */
  readonly adversarialHumanFindings?: readonly string[];
}

export interface RefinementIterationRecord {
  readonly iteration: number;
  readonly kind: OpenCanvasSource['kind'];
  readonly pngSHA256: string;
  readonly verification: CanvasVerificationReport;
  readonly visionFeedback?: VisionCriticFeedback;
}

export interface MultimodalRefinementLoopResult {
  readonly converged: boolean;
  readonly iterations: readonly RefinementIterationRecord[];
  readonly finalResult: OpenCanvasResult;
}

/**
 * First-class `Synthesize -> Render -> Narrow-Waist Verify -> VLM Vision Critique -> Refine`
 * loop allowing a multimodal LLM to freely create, visually inspect its own output, and
 * iteratively polish composition until both deterministic invariants and visual quality pass.
 */
export async function runMultimodalRefinementLoop(params: {
  readonly maxIterations?: number;
  readonly visual?: VisualOptions;
  readonly groundedFacts?: readonly GroundedFactAssertion[];
  readonly synthesize: (ctx: {
    readonly iteration: number;
    readonly previousVerification?: CanvasVerificationReport;
    readonly previousVisionFeedback?: VisionCriticFeedback;
    readonly groundedFacts: readonly GroundedFactAssertion[];
  }) => OpenCanvasRequest | Promise<OpenCanvasRequest>;
  readonly critiqueVision?: (ctx: {
    readonly iteration: number;
    readonly rendered: OpenCanvasResult;
    readonly groundedFacts: readonly GroundedFactAssertion[];
    readonly adversarialReviewRubric: AdversarialHumanReviewRubric;
  }) => VisionCriticFeedback | Promise<VisionCriticFeedback>;
}): Promise<MultimodalRefinementLoopResult> {
  const maxIter = Math.max(1, params.maxIterations ?? 3);
  const groundedFacts = params.groundedFacts ?? [];
  const iterations: RefinementIterationRecord[] = [];
  let prevVerification: CanvasVerificationReport | undefined;
  let prevVision: VisionCriticFeedback | undefined;
  let lastResult: OpenCanvasResult | undefined;

  for (let i = 1; i <= maxIter; i++) {
    const req = await params.synthesize({
      iteration: i,
      previousVerification: prevVerification,
      previousVisionFeedback: prevVision,
      groundedFacts,
    });
    const rendered = await renderOpenMultimodalCanvas({
      ...req,
      visual: req.visual ?? params.visual,
      groundedFacts: req.groundedFacts ?? groundedFacts,
    });
    lastResult = rendered;
    prevVerification = rendered.verification;

    const adversarialReviewRubric = buildAdversarialHumanReviewRubric({
      humanComprehension: rendered.verification.humanComprehension,
    });

    const visionFeedback = params.critiqueVision
      ? await params.critiqueVision({
          iteration: i,
          rendered,
          groundedFacts,
          adversarialReviewRubric,
        })
      : undefined;
    prevVision = visionFeedback;

    iterations.push({
      iteration: i,
      kind: rendered.kind,
      pngSHA256: rendered.pngSHA256,
      verification: rendered.verification,
      ...(visionFeedback ? {visionFeedback} : {}),
    });

    const deterministicOk = rendered.verification.verdict === 'ADMIT_ARTIFACT';
    const pendingFactsAttested =
      rendered.verification.pendingVisionFacts.length === 0 ||
      rendered.verification.pendingVisionFacts.every(id =>
        visionFeedback?.visuallyVerifiedFactIds?.includes(id),
      );
    const humanEmpathyOk = visionFeedback?.humanComprehensionPassed !== false;
    const visionOk = visionFeedback
      ? visionFeedback.accepted && pendingFactsAttested && humanEmpathyOk
      : true;

    if (deterministicOk && visionOk) {
      return Object.freeze({
        converged: true,
        iterations,
        finalResult: rendered,
      });
    }
  }

  return Object.freeze({
    converged: false,
    iterations,
    finalResult: lastResult!,
  });
}
