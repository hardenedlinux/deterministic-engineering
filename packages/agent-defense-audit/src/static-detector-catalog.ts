// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Declarative `de.static-detector.v1` catalog loader + generic evaluator.
 *
 * Detection knowledge lives ONLY in `catalog/rule-id-contract.org` as
 * `#+begin_src json :static-detector` blocks bound to registered Rule-IDs. The
 * same catalog is evaluated by the DE Scheme engine
 * (`library/org-contracts/static-detector-engine.ss`, consumed by lambda-aitia)
 * and by this TypeScript CLI evaluator. Neither runtime hardcodes a rule pattern;
 * parity is enforced by mirrored fixture suites in both runtimes.
 */

import {readFileSync} from 'node:fs';

export type StaticPredicate = readonly unknown[];

export interface StaticDetector {
  readonly schema: 'de.static-detector.v1';
  readonly id: string;
  readonly kind: 'anchor-block' | 'pass-sequence-dag' | 'catalog-coherence' | 'line-lens';
  readonly ruleId?: string;
  readonly lens?: string;
  readonly subdomain?: string;
  readonly languages?: readonly string[];
  readonly severity?: string;
  readonly fileGate?: StaticPredicate;
  readonly anchor?: string;
  readonly when?: StaticPredicate;
  readonly snippet?: 'block' | 'match' | 'lead';
  readonly detail?: string;
  readonly pattern?: string;
  readonly sequenceAnchor?: string;
  readonly passHeader?: string;
  readonly detailDangling?: string;
  readonly detailStale?: string;
  readonly legacyEntry?: string;
  readonly typedBlockAnchor?: string;
  readonly typedEntry?: string;
}

export interface StaticRuleSpec {
  readonly ruleId: string;
  readonly subdomain: string;
  readonly severity: string;
  readonly pathology: string;
}

export interface StaticDetectorCatalog {
  readonly detectors: readonly StaticDetector[];
  readonly lenses: readonly StaticDetector[];
  readonly rules: ReadonlyMap<string, StaticRuleSpec>;
}

const DEFAULT_CATALOG_URL = new URL('../../../catalog/rule-id-contract.org', import.meta.url);
let cachedDefault: StaticDetectorCatalog | undefined;

export function parseStaticDetectorCatalog(orgText: string): StaticDetectorCatalog {
  const detectors: StaticDetector[] = [];
  const lenses: StaticDetector[] = [];
  const blockRe = /^#\+begin_src json :static-detector\s*\n([\s\S]*?)\n#\+end_src/gm;
  let m: RegExpExecArray | null;
  while ((m = blockRe.exec(orgText)) !== null) {
    const d = JSON.parse(m[1]!) as StaticDetector;
    if (d.schema !== 'de.static-detector.v1') throw new Error(`unsupported static detector schema: ${d.id}`);
    if (d.kind === 'line-lens') lenses.push(d);
    else if (!d.ruleId) throw new Error(`static detector missing ruleId: ${d.id}`);
    else detectors.push(d);
  }
  const rules = new Map<string, StaticRuleSpec>();
  const drawerRe = /:PROPERTIES:\n([\s\S]*?)\n:END:/g;
  while ((m = drawerRe.exec(orgText)) !== null) {
    const props = new Map<string, string>();
    for (const line of m[1]!.split('\n')) {
      const pm = /^:([A-Z_]+):\s*(.*)$/.exec(line.trim());
      if (pm) props.set(pm[1]!, pm[2]!.trim());
    }
    if (props.get('ENTRY_KIND') === 'rule-id' && props.get('RULE_ID')) {
      rules.set(props.get('RULE_ID')!, {
        ruleId: props.get('RULE_ID')!,
        subdomain: (props.get('SUBDOMAIN') ?? '').toLowerCase(),
        severity: (props.get('SEVERITY') ?? 'medium').toLowerCase(),
        pathology: props.get('PATHOLOGY') ?? '',
      });
    }
  }
  for (const d of detectors) {
    if (!rules.has(d.ruleId!)) throw new Error(`static detector bound to unregistered rule: ${d.ruleId}`);
  }
  return Object.freeze({detectors, lenses, rules});
}

export function loadDefaultStaticDetectorCatalog(): StaticDetectorCatalog {
  cachedDefault ??= parseStaticDetectorCatalog(readFileSync(DEFAULT_CATALOG_URL, 'utf8'));
  return cachedDefault;
}

export function stripSchemeCommentsAndStrings(src: string): string {
  let out = '';
  let i = 0;
  let blockDepth = 0;
  let inString = false;
  const n = src.length;
  while (i < n) {
    const ch = src[i]!;
    const next = src[i + 1];
    if (blockDepth > 0) {
      if (ch === '#' && next === '|') {
        blockDepth++;
        i += 2;
      } else if (ch === '|' && next === '#') {
        blockDepth--;
        i += 2;
      } else {
        if (ch === '\n') out += '\n';
        i++;
      }
      continue;
    }
    if (inString) {
      if (ch === '\\' && next !== undefined) {
        if (next === '\n') out += '\n';
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
        out += '"';
      } else if (ch === '\n') {
        out += '\n';
      }
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += '"';
      i++;
      continue;
    }
    if (ch === '#' && next === '|') {
      blockDepth = 1;
      i += 2;
      continue;
    }
    if (ch === ';') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

export function findBalancedParenEnd(text: string, openIndex: number): number {
  let depth = 0;
  for (let j = openIndex; j < text.length; j++) {
    const ch = text[j];
    if (ch === '(' || ch === '[') depth++;
    else if (ch === ')' || ch === ']') {
      depth--;
      if (depth === 0) return j + 1;
    }
  }
  return text.length;
}

export function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text[i] === '\n') line++;
  return line;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function substituteCaptures(template: string, captures: readonly (string | undefined)[], quote: boolean): string {
  let out = template;
  captures.forEach((c, k) => {
    out = out.split(`{${k + 1}}`).join(quote ? escapeRe(c ?? '') : (c ?? ''));
  });
  return out;
}

interface PredCtx {
  readonly text: string;
  readonly path: string;
  readonly start: number;
  readonly blockEnd: number;
  readonly captures: readonly (string | undefined)[];
}

export function evalStaticPredicate(pred: StaticPredicate, ctx: PredCtx): boolean {
  const [op, ...args] = pred as [string, ...unknown[]];
  const search = (re: string, s: number, e: number) =>
    new RegExp(substituteCaptures(re, ctx.captures, true)).test(
      ctx.text.slice(Math.max(0, s), Math.min(ctx.text.length, Math.max(Math.max(0, s), e))),
    );
  switch (op) {
    case 'true':
      return true;
    case 'all':
      return args.every(p => evalStaticPredicate(p as StaticPredicate, ctx));
    case 'any':
      return args.some(p => evalStaticPredicate(p as StaticPredicate, ctx));
    case 'not':
      return !evalStaticPredicate(args[0] as StaticPredicate, ctx);
    case 'block':
      return search(args[0] as string, ctx.start, ctx.blockEnd);
    case 'head':
      return search(args[1] as string, ctx.start, Math.min(ctx.blockEnd, ctx.start + (args[0] as number)));
    case 'window':
      return search(args[2] as string, ctx.start - (args[0] as number), ctx.blockEnd + (args[1] as number));
    case 'around':
      return search(args[2] as string, ctx.start - (args[0] as number), ctx.start + (args[1] as number));
    case 'file':
      return new RegExp(substituteCaptures(args[0] as string, ctx.captures, true)).test(ctx.text);
    case 'path-suffix':
      return ctx.path.endsWith(args[0] as string);
    default:
      return false;
  }
}

export interface StaticFinding {
  readonly ruleId: string;
  readonly detectorId: string;
  readonly severity: string;
  readonly file: string;
  readonly line: number;
  readonly snippet: string;
  readonly detail: string;
}

export interface StaticLensHit {
  readonly file: string;
  readonly line: number;
  readonly lens: string;
  readonly snippet: string;
}

export interface PassNode {
  readonly name: string;
  readonly line: number;
  readonly requires: readonly string[];
  readonly produces: readonly string[];
  readonly invalidates: readonly string[];
}

export function collectPassSequence(det: StaticDetector, stripped: string): PassNode[] {
  const passes: PassNode[] = [];
  const seqRe = new RegExp(det.sequenceAnchor!, 'g');
  let sm: RegExpExecArray | null;
  while ((sm = seqRe.exec(stripped)) !== null) {
    const end = findBalancedParenEnd(stripped, sm.index);
    const body = stripped.slice(sm.index, end);
    const hdrRe = new RegExp(det.passHeader!, 'g');
    let hm: RegExpExecArray | null;
    while ((hm = hdrRe.exec(body)) !== null) {
      const toks = (s: string) => s.trim().split(/\s+/).filter(t => t.length > 0);
      passes.push({
        name: hm[1]!,
        line: lineNumberAt(stripped, sm.index + hm.index),
        requires: toks(hm[2]!),
        produces: toks(hm[3]!),
        invalidates: toks(hm[4]!),
      });
    }
  }
  return passes;
}

export function adjudicatePassDag(passes: readonly PassNode[]) {
  const available = new Set<string>();
  const everInvalidated = new Set<string>();
  const seen = new Set<string>();
  const duplicatePasses: string[] = [];
  const danglingRequires: {pass: string; token: string; line: number}[] = [];
  const consumedAfterInvalidation: {pass: string; token: string; line: number}[] = [];
  for (const p of passes) {
    if (seen.has(p.name)) duplicatePasses.push(p.name);
    seen.add(p.name);
    for (const req of p.requires) {
      if (!available.has(req)) {
        (everInvalidated.has(req) ? consumedAfterInvalidation : danglingRequires).push({pass: p.name, token: req, line: p.line});
      }
    }
    for (const inv of p.invalidates) {
      available.delete(inv);
      everInvalidated.add(inv);
    }
    for (const prod of p.produces) {
      available.add(prod);
      everInvalidated.delete(prod);
    }
  }
  return {duplicatePasses, danglingRequires, consumedAfterInvalidation};
}

function langOf(path: string): string | undefined {
  const p = path.toLowerCase();
  if (/\.(ss|scm|sld)$/.test(p)) return 'scheme';
  if (p.endsWith('.rs')) return 'rust';
  if (p.endsWith('.go')) return 'go';
  if (p.endsWith('.py')) return 'python';
  if (/\.(ts|tsx|mts)$/.test(p)) return 'typescript';
  if (/\.(c|h)$/.test(p)) return 'c';
  if (/\.(cc|cpp|hpp)$/.test(p)) return 'cpp';
  return undefined;
}

const admits = (d: StaticDetector, lang: string) => !d.languages || d.languages.length === 0 || d.languages.includes(lang);
const collapse = (s: string) => s.replace(/\s+/g, ' ');

export function runStaticDetectors(
  files: ReadonlyArray<{readonly file: string; readonly source: string}>,
  catalog: StaticDetectorCatalog,
  enabledSubdomains: readonly string[],
): {findings: StaticFinding[]; lensHits: StaticLensHit[]} {
  const findings: StaticFinding[] = [];
  const lensHits: StaticLensHit[] = [];
  const active = catalog.detectors.filter(d => enabledSubdomains.includes(catalog.rules.get(d.ruleId!)!.subdomain));
  const activeLenses = catalog.lenses.filter(l => enabledSubdomains.includes(l.subdomain ?? ''));
  const sevOf = (d: StaticDetector) => d.severity ?? catalog.rules.get(d.ruleId!)!.severity;
  const prepared = files
    .map(f => ({...f, lang: langOf(f.file)}))
    .filter((f): f is {file: string; source: string; lang: string} => f.lang !== undefined)
    .map(f => ({...f, stripped: f.lang === 'scheme' ? stripSchemeCommentsAndStrings(f.source) : f.source}));

  for (const f of prepared) {
    const text = f.stripped;
    for (const d of active) {
      if (!admits(d, f.lang)) continue;
      if (d.kind === 'anchor-block') {
        const gateCtx = {text, path: f.file, start: 0, blockEnd: text.length, captures: []};
        if (d.fileGate && !evalStaticPredicate(d.fileGate, gateCtx)) continue;
        const re = new RegExp(d.anchor!, 'g');
        let m: RegExpExecArray | null;
        while ((m = re.exec(text)) !== null) {
          if (m[0].length === 0) re.lastIndex++;
          const start = m.index;
          const blockEnd = findBalancedParenEnd(text, start);
          const captures = m.slice(1);
          if (!evalStaticPredicate(d.when ?? ['true'], {text, path: f.file, start, blockEnd, captures})) continue;
          const mode = d.snippet ?? 'block';
          const snippet =
            mode === 'match'
              ? collapse(m[0]).slice(0, 120)
              : mode === 'lead'
                ? collapse(text.slice(start, start + 120)).trim().slice(0, 120)
                : collapse(text.slice(start, blockEnd)).trim().slice(0, 120);
          findings.push({
            ruleId: d.ruleId!,
            detectorId: d.id,
            severity: sevOf(d),
            file: f.file,
            line: lineNumberAt(text, start),
            snippet,
            detail: substituteCaptures(d.detail ?? '', captures, false),
          });
        }
      } else if (d.kind === 'pass-sequence-dag') {
        const dag = adjudicatePassDag(collectPassSequence(d, text));
        for (const x of dag.danglingRequires) {
          findings.push({
            ruleId: d.ruleId!, detectorId: d.id, severity: sevOf(d), file: f.file, line: x.line,
            snippet: `pass=${x.pass} missing-requires=${x.token}`,
            detail: (d.detailDangling ?? '').replace('{pass}', x.pass).replace('{token}', x.token),
          });
        }
        for (const x of dag.consumedAfterInvalidation) {
          findings.push({
            ruleId: d.ruleId!, detectorId: d.id, severity: sevOf(d), file: f.file, line: x.line,
            snippet: `pass=${x.pass} stale-requires=${x.token}`,
            detail: (d.detailStale ?? '').replace('{pass}', x.pass).replace('{token}', x.token),
          });
        }
      }
    }
    for (const l of activeLenses) {
      if (!admits(l, f.lang)) continue;
      const re = new RegExp(l.pattern!);
      text.split(/\r?\n/).forEach((line, i) => {
        if (line.trim() && re.test(line)) lensHits.push({file: f.file, line: i + 1, lens: l.lens!, snippet: line.trim().slice(0, 120)});
      });
    }
  }

  for (const d of active) {
    if (d.kind !== 'catalog-coherence') continue;
    const legacy = new Map<string, {file: string; line: number; desc: string; pred: string}>();
    const typed = new Map<string, {file: string; line: number; desc: string; pred: string}>();
    for (const f of prepared) {
      if (!admits(d, f.lang)) continue;
      const text = f.stripped;
      const lre = new RegExp(d.legacyEntry!, 'g');
      let lm: RegExpExecArray | null;
      while ((lm = lre.exec(text)) !== null) {
        legacy.set(lm[1]!, {file: f.file, line: lineNumberAt(text, lm.index), desc: lm[2]!, pred: lm[3]!});
      }
      const bre = new RegExp(d.typedBlockAnchor!, 'g');
      let bm: RegExpExecArray | null;
      while ((bm = bre.exec(text)) !== null) {
        const body = text.slice(bm.index, findBalancedParenEnd(text, bm.index));
        const tre = new RegExp(d.typedEntry!, 'g');
        let tm: RegExpExecArray | null;
        while ((tm = tre.exec(body)) !== null) {
          typed.set(tm[1]!, {file: f.file, line: lineNumberAt(text, bm.index + tm.index), desc: tm[2]!, pred: tm[3]!});
        }
      }
    }
    for (const [id, l] of legacy.entries()) {
      const t = typed.get(id);
      if (t && l.desc === t.desc && l.pred !== t.pred) {
        findings.push({
          ruleId: d.ruleId!, detectorId: d.id, severity: sevOf(d), file: l.file, line: l.line,
          snippet: `${id} (${l.desc}): legacy=${l.pred} vs catalog=${t.pred}`,
          detail: (d.detail ?? '')
            .replace('{id}', id)
            .replace('{legacy}', l.pred)
            .replace('{typed}', t.pred)
            .replace('{typedFile}', t.file)
            .replace('{typedLine}', String(t.line)),
        });
      }
    }
  }
  return {findings, lensHits};
}
