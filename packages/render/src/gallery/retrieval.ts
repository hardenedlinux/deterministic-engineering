// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
//
// SPDX-License-Identifier: LGPL-2.1-or-later

import * as v from 'valibot';
import type {FigureInput} from '../figure';
import {deepFreeze} from '../immutable';
import {digest} from '../source/catalog';
import {
  GalleryBm25Schema,
  GalleryFigureSchema,
  GalleryQuerySchema,
  type GalleryBm25,
  type GalleryFigure,
  type GalleryIndex,
  type GalleryIndexRow,
  type GalleryPattern,
  type GalleryProvenance,
  type GalleryQuery,
  type LicenseClassification,
  type ReferenceAttribution,
  type ReferenceItem,
  type ReferencePack,
} from './types';

const STOP_WORDS = new Set(
  (
    'a an the of for to in on and or with by as at from is are be this that we our it its into ' +
    'using use used through via can has have do paper figure diagram draw create generate please ' +
    'scientific research illustration overview method approach proposed framework architecture ' +
    'show showing input output model network learning 请 帮我 绘制 生成 论文 主图 示意图'
  ).split(' '),
);

interface ConceptSpec {
  readonly label: string;
  readonly patterns: readonly string[];
  readonly structural: boolean;
}

const CONCEPTS: readonly ConceptSpec[] = [
  {label: 'multimodal', patterns: ['multimodal', 'multi-modal', '多模态'], structural: false},
  {label: 'vision-language', patterns: ['vision-language', 'image-text', '图文', '视觉语言'], structural: false},
  {label: 'diffusion', patterns: ['diffusion', 'denoising', '扩散', '去噪'], structural: false},
  {label: 'image-generation', patterns: ['image generation', 'image synthesis', 'text-to-image', '图像生成', '文生图'], structural: false},
  {label: 'graph-neural', patterns: ['graph neural', 'gnn', '图神经网络'], structural: false},
  {label: 'knowledge-graph', patterns: ['knowledge graph', '知识图谱'], structural: false},
  {label: 'reinforcement-learning', patterns: ['reinforcement learning', '强化学习'], structural: false},
  {label: 'segmentation', patterns: ['segmentation', '分割'], structural: false},
  {label: 'object-detection', patterns: ['object detection', '目标检测'], structural: false},
  {label: '3d', patterns: ['3d', 'three-dimensional', '三维'], structural: false},
  {label: 'robotics', patterns: ['robot', 'robotic', 'robotics', '机器人'], structural: false},
  {label: 'time-series', patterns: ['time series', '时间序列'], structural: false},
  {label: 'retrieval-augmented', patterns: ['retrieval augmented', 'retrieval-augmented', 'rag', '检索增强'], structural: false},
  {label: 'llm', patterns: ['large language', 'llm', 'llms', '大语言模型'], structural: false},
  {label: 'agent', patterns: ['agent', 'agents', 'multi-agent', '智能体'], structural: false},
  {label: 'verification', patterns: ['verification', 'formal', 'verifier', 'proof', 'audit', '形式化', '验证'], structural: false},
  {label: 'security', patterns: ['security', 'defense', 'safety', 'boundary', 'confinement', '安全', '防御'], structural: false},
  {label: 'causal', patterns: ['causal', 'causality', '因果'], structural: false},
  {label: 'attention', patterns: ['attention', '注意力'], structural: false},
  {label: 'dual-branch', patterns: ['dual-branch', 'two-branch', 'two-stream', 'dual-stream', '双分支', '双流'], structural: true},
  {label: 'encoder-decoder', patterns: ['encoder-decoder', 'encoder decoder', '编码器解码器', '编码解码'], structural: true},
  {label: 'fusion', patterns: ['fusion', 'fusing', '融合'], structural: true},
  {label: 'feedback', patterns: ['feedback', 'closed-loop', 'loop', '反馈', '闭环'], structural: true},
  {label: 'hierarchical', patterns: ['hierarchical', 'hierarchy', '分层', '层次'], structural: true},
  {label: 'pipeline', patterns: ['pipeline', 'workflow', '流水线', '流程图'], structural: true},
  {label: 'multi-stage', patterns: ['multi-stage', 'two-stage', 'staged', '多阶段', '两阶段'], structural: true},
];

const EMBEDDING_DIM = 512;

function tokenize(input: string): string[] {
  return String(input || '').toLowerCase().match(/[a-z0-9]+(?:-[a-z0-9]+)*/g) ?? [];
}

function uniqueStrings(items: readonly string[]): string[] {
  return [...new Set(items)];
}

function containsPhrase(haystack: string, phrase: string): boolean {
  if (/[\u3400-\u9fff]/.test(phrase)) return haystack.includes(phrase);
  const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '[\\s-]+');
  return new RegExp(`(^|[^a-z0-9])${escaped}($|[^a-z0-9])`, 'i').test(haystack);
}

function detectConcepts(text: string): readonly ConceptSpec[] {
  return CONCEPTS.filter(spec => spec.patterns.some(p => containsPhrase(text, p)));
}

/**
 * Classify upstream paper figure licensing per topconf-paper-figure-gallery IMAGES_POLICY.md.
 * Classification guides filtering and attribution only; it is not legal advice.
 */
export function classifyFigureLicense(figure: Pick<GalleryFigure, 'venue' | 'year' | 'pdf_source'>): LicenseClassification {
  if (figure.venue === 'aaai') return 'fair-use-only';
  const pdf = figure.pdf_source.toLowerCase();
  if (pdf.includes('arxiv.org')) return 'arxiv-check-required';
  if (figure.venue === 'neurips' && figure.year < 2023) return 'fair-use-only';
  return 'cc-by-4.0';
}

function buildAttribution(figure: GalleryFigure): ReferenceAttribution {
  const licenseClassification = classifyFigureLicense(figure);
  const attributionNote =
    licenseClassification === 'cc-by-4.0'
      ? `Original paper figure from ${figure.venue.toUpperCase()} ${figure.year} (${figure.paper}); verify publisher CC BY 4.0 terms before redistribution.`
      : licenseClassification === 'arxiv-check-required'
        ? `PDF sourced from arXiv (${figure.pdf_source}); check per-paper arXiv license before any reuse outside inspiration.`
        : `Academic fair-use reference from ${figure.venue.toUpperCase()} ${figure.year} (${figure.paper}); do not redistribute figure assets.`;
  return {
    id: figure.id,
    venue: figure.venue,
    year: figure.year,
    title: figure.title,
    authors: [...figure.authors],
    paperUrl: figure.paper,
    pdfSourceUrl: figure.pdf_source,
    licenseClassification,
    attributionNote,
  };
}

export interface PreparedQuery {
  readonly raw: string;
  readonly terms: readonly string[];
  readonly topicTerms: readonly string[];
  readonly concepts: readonly ConceptSpec[];
  readonly clipText: string;
}

export function prepareGalleryQuery(raw: string, idf: Readonly<Record<string, number>> = {}): PreparedQuery {
  const text = String(raw || '').toLowerCase();
  const found = detectConcepts(text);
  const terms = uniqueStrings(tokenize(raw).filter(w => !STOP_WORDS.has(w)));
  const expanded = uniqueStrings([
    ...found.flatMap(spec => tokenize(spec.patterns[0] ?? '')),
    ...terms,
  ]);
  const structuralTerms = new Set(
    found.filter(spec => spec.structural).flatMap(spec => spec.patterns.flatMap(tokenize)),
  );
  const topicTerms = expanded.filter(t => !structuralTerms.has(t));
  const prioritized = [...expanded].sort((a, b) => (idf[b] ?? 0) - (idf[a] ?? 0) || a.localeCompare(b));
  const clipText =
    uniqueStrings([...found.map(spec => spec.patterns[0] ?? ''), ...prioritized])
      .join(' ')
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 40)
      .join(' ') || raw.trim();
  return deepFreeze({raw, terms: expanded, topicTerms, concepts: found, clipText});
}

export interface BuildGalleryIndexInput {
  readonly figures: unknown;
  readonly ids: unknown;
  readonly bm25: unknown;
  readonly imageEmbeddings?: Float32Array;
  readonly textEmbeddings?: Float32Array;
  readonly provenance?: Partial<Omit<GalleryProvenance, 'figureCount' | 'indexSHA256'>>;
}

/**
 * Pure, strictly validated gallery index builder compatible with
 * qwdwqfwq/topconf-paper-figure-gallery forge/data/*.
 */
export function buildGalleryIndex(input: BuildGalleryIndexInput): GalleryIndex {
  const figures = v.parse(v.pipe(v.array(GalleryFigureSchema), v.readonly()), input.figures);
  const ids = v.parse(v.pipe(v.array(v.string()), v.readonly()), input.ids);
  const bm25: GalleryBm25 = v.parse(GalleryBm25Schema, input.bm25);

  if (figures.length === 0) throw new Error('Gallery index must contain at least one figure');
  if (figures.length !== ids.length || bm25.docs.length !== ids.length) {
    throw new Error(
      `Gallery index row count mismatch: figures=${figures.length}, ids=${ids.length}, bm25.docs=${bm25.docs.length}`,
    );
  }
  if (input.imageEmbeddings && input.imageEmbeddings.length !== ids.length * EMBEDDING_DIM) {
    throw new Error(
      `Gallery imageEmbeddings length mismatch: expected ${ids.length * EMBEDDING_DIM}, got ${input.imageEmbeddings.length}`,
    );
  }
  if (input.textEmbeddings && input.textEmbeddings.length !== ids.length * EMBEDDING_DIM) {
    throw new Error(
      `Gallery textEmbeddings length mismatch: expected ${ids.length * EMBEDDING_DIM}, got ${input.textEmbeddings.length}`,
    );
  }

  const seenIds = new Set<string>();
  for (let i = 0; i < figures.length; i++) {
    const figure = figures[i]!;
    if (figure.id !== ids[i]) {
      throw new Error(`Gallery index alignment mismatch at row ${i}: figure.id=${figure.id}, ids[${i}]=${ids[i]}`);
    }
    if (seenIds.has(figure.id)) {
      throw new Error(`Duplicate gallery figure id: ${figure.id}`);
    }
    seenIds.add(figure.id);
  }

  const df = new Map<string, number>();
  const rows: GalleryIndexRow[] = figures.map((figure, i) => {
    const docTokens = tokenize((bm25.docs[i] ?? []).join(' '));
    const tf = new Map<string, number>();
    for (const token of docTokens) tf.set(token, (tf.get(token) ?? 0) + 1);
    for (const token of tf.keys()) df.set(token, (df.get(token) ?? 0) + 1);
    const title = new Set(tokenize(figure.title));
    const structuralTags = detectConcepts(docTokens.join(' '))
      .filter(spec => spec.structural)
      .map(spec => spec.label);
    return {tf, title, length: docTokens.length, structuralTags};
  });

  const idf: Record<string, number> = {};
  for (const [token, count] of df.entries()) {
    idf[token] = Math.log(1 + (ids.length - count + 0.5) / (count + 0.5));
  }
  const avgdl = rows.reduce((sum, row) => sum + row.length, 0) / rows.length;

  const indexSHA256 = digest(
    JSON.stringify({
      ids,
      figures: figures.map(f => [f.id, f.venue, f.year, f.pattern, f.image, f.w, f.h]),
    }),
  );

  const provenance: GalleryProvenance = {
    ...(input.provenance?.repoUrl ? {repoUrl: input.provenance.repoUrl} : {}),
    ...(input.provenance?.commit ? {commit: input.provenance.commit} : {}),
    ...(input.provenance?.galleryRoot ? {galleryRoot: input.provenance.galleryRoot} : {}),
    figureCount: figures.length,
    indexSHA256,
  };

  // Preserve Float32Array instances directly (Object.freeze cannot freeze typed arrays with elements).
  return Object.freeze({
    provenance: deepFreeze(provenance),
    figures: deepFreeze(structuredClone(figures)),
    ids: deepFreeze([...ids]),
    rows: Object.freeze(rows),
    idf: deepFreeze(idf),
    avgdl,
    ...(input.imageEmbeddings ? {imageEmbeddings: input.imageEmbeddings} : {}),
    ...(input.textEmbeddings ? {textEmbeddings: input.textEmbeddings} : {}),
  });
}

function matchesAspectRatio(figure: GalleryFigure, filter: 'any' | 'landscape' | 'portrait' | 'square'): boolean {
  if (filter === 'any') return true;
  const ratio = figure.w / figure.h;
  if (filter === 'landscape') return ratio >= 1.2;
  if (filter === 'portrait') return ratio <= 0.85;
  return ratio > 0.85 && ratio < 1.2;
}

const clamp01 = (x: number): number => Math.max(0, Math.min(1, x));

interface ScoredCandidate {
  readonly index: number;
  readonly lexical: number;
  readonly coverage: number;
  readonly structure: number;
  readonly image: number;
  readonly text: number;
  readonly hits: readonly string[];
  readonly structuralClues: readonly string[];
  rrf: number;
  rawScore: number;
  score: number;
}

/**
 * Deterministic multi-axis retrieval over a GalleryIndex.
 * Supports venue/pattern/tier/award/year/license/aspect-ratio filtering and
 * hybrid BM25 + structural-clue + optional CLIP score fusion.
 */
export function queryGallery(
  index: GalleryIndex,
  rawQuery: GalleryQuery,
  inputBindingSHA256?: string,
): ReferencePack {
  const query = v.parse(GalleryQuerySchema, rawQuery);
  const licenseFilter = query.licenseFilter ?? 'all';
  const aspectRatio = query.aspectRatio ?? 'any';
  const awardsOnly = query.awardsOnly ?? false;
  const limit = query.limit ?? 8;

  if (query.imageScores && query.imageScores.length !== index.figures.length) {
    throw new Error(`imageScores length mismatch: expected ${index.figures.length}, got ${query.imageScores.length}`);
  }
  if (query.textScores && query.textScores.length !== index.figures.length) {
    throw new Error(`textScores length mismatch: expected ${index.figures.length}, got ${query.textScores.length}`);
  }

  const venueSet = query.venues?.length ? new Set(query.venues) : undefined;
  const patternSet = query.patterns?.length ? new Set(query.patterns) : undefined;
  const tierSet = query.tiers?.length ? new Set(query.tiers) : undefined;
  const yearSet = query.years?.length ? new Set(query.years) : undefined;

  const candidates: number[] = [];
  for (let i = 0; i < index.figures.length; i++) {
    const figure = index.figures[i]!;
    if (venueSet && !venueSet.has(figure.venue)) continue;
    if (patternSet && !patternSet.has(figure.pattern)) continue;
    if (tierSet && (!figure.tier || !tierSet.has(figure.tier))) continue;
    if (awardsOnly && !figure.award) continue;
    if (yearSet && !yearSet.has(figure.year)) continue;
    if (licenseFilter === 'cc-by-only' && classifyFigureLicense(figure) !== 'cc-by-4.0') continue;
    if (!matchesAspectRatio(figure, aspectRatio)) continue;
    candidates.push(i);
  }

  const prepared = prepareGalleryQuery(query.text, index.idf);
  const terms = prepared.terms.filter(t => !STOP_WORDS.has(t));
  const requestedStructure = prepared.concepts.filter(spec => spec.structural).map(spec => spec.label);
  const importance = (term: string): number =>
    Math.min(index.idf[term] ?? 6, 6) *
    (prepared.topicTerms.length > 0 && !prepared.topicTerms.includes(term) ? 0.2 : 1);
  const totalImportance = terms.reduce((sum, term) => sum + importance(term), 0) || 1;
  const avgdl = index.avgdl > 0 ? index.avgdl : 1;

  const scored: ScoredCandidate[] = candidates.map(i => {
    const row = index.rows[i]!;
    let lexical = 0;
    let covered = 0;
    const hits: string[] = [];
    for (const term of terms) {
      const tf = row.tf.get(term) ?? 0;
      if (!tf) continue;
      const inTitle = row.title.has(term);
      lexical +=
        ((index.idf[term] ?? 0) * tf * 2.5) /
        (tf + 1.5 * (0.25 + (0.75 * row.length) / avgdl)) *
        (inTitle ? 1.7 : 1);
      covered += importance(term) * (inTitle ? 1 : 0.8);
      hits.push(term);
    }
    const structuralClues = requestedStructure.filter(tag => row.structuralTags.includes(tag));
    const coverage = terms.length > 0 ? covered / totalImportance : 0;
    const structure = requestedStructure.length > 0 ? structuralClues.length / requestedStructure.length : 0;
    const image = query.imageScores ? (query.imageScores[i] ?? 0) : 0;
    const text = query.textScores ? (query.textScores[i] ?? 0) : 0;
    return {
      index: i,
      lexical,
      coverage,
      structure,
      image,
      text,
      hits,
      structuralClues,
      rrf: 0,
      rawScore: 0,
      score: 0,
    };
  });

  const routes: readonly (readonly ['image' | 'text' | 'lexical' | 'structure', number])[] = [
    ['image', 0.35],
    ['text', 0.25],
    ['lexical', 0.3],
    ['structure', 0.1],
  ];
  for (const [field, weight] of routes) {
    const ordered = scored
      .filter(item => Number.isFinite(item[field]) && item[field] > 0)
      .sort((a, b) => b[field] - a[field] || a.index - b.index);
    let tieRank = 0;
    for (let k = 0; k < ordered.length; k++) {
      const item = ordered[k]!;
      if (k > 0 && item[field] !== ordered[k - 1]![field]) tieRank = k;
      item.rrf += (weight * 61) / (61 + tieRank);
    }
  }

  const hasEmbeddings = Boolean(query.imageScores || query.textScores);
  for (const item of scored) {
    const semantic = hasEmbeddings ? clamp01((0.6 * item.image + 0.4 * item.text - 0.1) / 0.45) : 0;
    const lexicalNorm = item.lexical / (item.lexical + 12);
    const qualityPrior = clamp01(((index.figures[item.index]!.score ?? 50) / 100));
    if (terms.length === 0 && !hasEmbeddings) {
      // Pure filter query (e.g. "NeurIPS Oral framework"): rank deterministically by curated gallery score + tier/award.
      const tierBoost = index.figures[item.index]!.award ? 0.15 : index.figures[item.index]!.tier === 'oral' ? 0.1 : index.figures[item.index]!.tier === 'spotlight' ? 0.05 : 0;
      item.rawScore = clamp01(0.85 * qualityPrior + tierBoost);
    } else if (hasEmbeddings) {
      item.rawScore = 0.3 * semantic + 0.4 * item.coverage + 0.1 * lexicalNorm + 0.15 * item.rrf + 0.05 * item.structure;
    } else {
      // Lexical-only mode rescales weights cleanly while preserving quality tie-break signal.
      item.rawScore = 0.52 * item.coverage + 0.18 * lexicalNorm + 0.2 * item.rrf + 0.07 * item.structure + 0.03 * qualityPrior;
    }
    item.score = Math.round(1000 * item.rawScore) / 10;
  }

  scored.sort((a, b) => b.rawScore - a.rawScore || a.index - b.index);

  const items: ReferenceItem[] = scored.slice(0, limit).map((item, rankIndex) => {
    const figure = index.figures[item.index]!;
    return {
      rank: rankIndex + 1,
      figure,
      score: item.score,
      rawScore: Number(item.rawScore.toFixed(6)),
      hits: item.hits.slice(0, 12),
      structuralClues: item.structuralClues,
      attribution: buildAttribution(figure),
    };
  });

  const normalizedQuery = {
    text: query.text,
    ...(query.venues ? {venues: [...query.venues]} : {}),
    ...(query.patterns ? {patterns: [...query.patterns]} : {}),
    ...(query.tiers ? {tiers: [...query.tiers]} : {}),
    awardsOnly,
    ...(query.years ? {years: [...query.years]} : {}),
    licenseFilter,
    aspectRatio,
    limit,
    clipText: prepared.clipText,
    terms: prepared.terms,
  };

  const packSHA256 = digest(
    JSON.stringify({
      indexSHA256: index.provenance.indexSHA256,
      inputBindingSHA256,
      query: normalizedQuery,
      ids: items.map(item => item.figure.id),
    }),
  );

  return deepFreeze({
    provenance: index.provenance,
    query: normalizedQuery,
    candidateCount: candidates.length,
    items,
    packSHA256,
    ...(inputBindingSHA256 ? {inputBindingSHA256} : {}),
  });
}

export interface FigureGalleryQueryOptions {
  readonly extraKeywords?: readonly string[];
  readonly venues?: GalleryQuery['venues'];
  readonly patterns?: GalleryQuery['patterns'];
  readonly tiers?: GalleryQuery['tiers'];
  readonly awardsOnly?: boolean;
  readonly years?: GalleryQuery['years'];
  readonly licenseFilter?: GalleryQuery['licenseFilter'];
  readonly aspectRatio?: GalleryQuery['aspectRatio'];
  readonly limit?: number;
  readonly imageScores?: GalleryQuery['imageScores'];
  readonly textScores?: GalleryQuery['textScores'];
}

function defaultPatternsForFigure(input: FigureInput): readonly GalleryPattern[] {
  if (input.view.purpose === 'workflow') return ['pipeline', 'framework'];
  const kind = input.view.kind.toLowerCase();
  if (kind.includes('comparison') || kind.includes('matrix')) return ['comparison', 'framework'];
  if (kind.includes('concept') || kind.includes('taxonomy')) return ['conceptual', 'taxonomy'];
  return ['architecture', 'framework'];
}

/** Compute the canonical semantic binding hash for a FigureInput. */
export function computeFigureInputBinding(input: FigureInput): string {
  return digest(
    JSON.stringify({
      view: input.view,
      design: input.design ?? null,
      questions: input.questions,
      model: input.model ?? null,
    }),
  );
}

/**
 * Derive a deterministic GalleryQuery directly from a captured FigureInput + Design,
 * binding the FigureInput semantic identity into the returned ReferencePack.
 */
export function queryGalleryFromFigure(
  index: GalleryIndex,
  input: FigureInput,
  options: FigureGalleryQueryOptions = {},
): ReferencePack {
  const parts: string[] = [
    input.view.title,
    input.view.purpose,
    input.view.kind,
    input.view.question.text,
  ];
  if (input.design) {
    parts.push(input.design.message, input.design.audience);
  }
  for (const question of input.questions) {
    parts.push(question.text);
  }
  if (input.model) {
    for (const subject of input.model.subjects) {
      parts.push(subject.label ?? subject.id);
    }
    for (const relation of input.model.relations) {
      if (relation.label) parts.push(relation.label);
    }
  }
  if (options.extraKeywords?.length) {
    parts.push(...options.extraKeywords);
  }

  const inputBindingSHA256 = computeFigureInputBinding(input);

  return queryGallery(
    index,
    {
      text: parts.filter(Boolean).join(' '),
      patterns: options.patterns ?? defaultPatternsForFigure(input),
      ...(options.venues ? {venues: options.venues} : {}),
      ...(options.tiers ? {tiers: options.tiers} : {}),
      ...(options.awardsOnly !== undefined ? {awardsOnly: options.awardsOnly} : {}),
      ...(options.years ? {years: options.years} : {}),
      ...(options.licenseFilter ? {licenseFilter: options.licenseFilter} : {}),
      ...(options.aspectRatio ? {aspectRatio: options.aspectRatio} : {}),
      ...(options.limit !== undefined ? {limit: options.limit} : {}),
      ...(options.imageScores ? {imageScores: options.imageScores} : {}),
      ...(options.textScores ? {textScores: options.textScores} : {}),
    },
    inputBindingSHA256,
  );
}
