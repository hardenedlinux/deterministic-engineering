// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Typed Gerbil Compiler Soundness, ASP Lens (`semantic-open-edb.v1`), and
 * `ir-pass-sequence` DAG Static Auditor (ADR 10.225).
 *
 * Pure functional TypeScript (zero I/O, zero eval, PR04 zero hardcoded host paths).
 * Grounded in DE `compiler-soundness` catalog rules (`COMP-P1-*`, `COMP-P2-*`, `COMP-P4-*`),
 * `TypedCompilerConstructionEscape.qnt`, `CompilerGuardHoistAliasInvalidation.qnt`, and
 * `DeterministicEngineering.Engineering.TypedGerbilLoweringSoundness`.
 */

import {createHash} from 'node:crypto';

export type GerbilCompilerAspLens =
  | 'unchecked-lowering-escape'
  | 'init-escape-boundary'
  | 'continuation-reentry-boundary'
  | 'cross-module-ssxi-trust'
  | 'compiler-self-cert-annotation'
  | 'debug-only-admission-guard';

export type GerbilCompilerRuleId =
  | 'COMP-P2-GERBIL-UNCHECKED-LOWERING'
  | 'COMP-P2-GERBIL-INIT-ESCAPE'
  | 'COMP-P2-GERBIL-GUARD-ALIAS-TOCTOU'
  | 'COMP-P2-GERBIL-SSXI-EPOCH-DRIFT'
  | 'COMP-P2-GERBIL-INTRINSIC-IDENTITY-CONFUSION'
  | 'COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS'
  | 'COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS'
  | 'COMP-P1-DEBUG-ONLY-ADMISSION-MASK'
  | 'COMP-P4-COMPILER-ESCAPE-HATCH'
  | 'API-P1-NEGATIVE-CACHE-DIAGNOSTIC-LOSS';

export interface GerbilAspLensHit {
  readonly file: string;
  readonly line: number;
  readonly lens: GerbilCompilerAspLens;
  readonly snippet: string;
}

export interface GerbilCompilerFinding {
  readonly ruleId: GerbilCompilerRuleId;
  readonly severity: 'critical' | 'high' | 'medium';
  readonly file: string;
  readonly line: number;
  readonly snippet: string;
  readonly detail: string;
}

export interface IrPassNode {
  readonly name: string;
  readonly line: number;
  readonly requires: readonly string[];
  readonly produces: readonly string[];
  readonly invalidates: readonly string[];
}

export interface IrPassDagAuditReport {
  readonly passesFound: number;
  readonly passes: readonly IrPassNode[];
  readonly danglingRequires: readonly {readonly pass: string; readonly token: string; readonly line: number}[];
  readonly consumedAfterInvalidation: readonly {readonly pass: string; readonly token: string; readonly line: number}[];
  readonly duplicatePasses: readonly string[];
  readonly dagSound: boolean;
}

export interface GerbilPrFilePartition {
  readonly semanticCompilerFiles: readonly string[];
  readonly generatedBootstrapFiles: readonly string[];
  readonly otherFiles: readonly string[];
  readonly bootstrapRatio: number;
}

export interface GerbilCompilerAuditReport {
  readonly fileCount: number;
  readonly lensHits: readonly GerbilAspLensHit[];
  readonly activeLenses: readonly GerbilCompilerAspLens[];
  readonly findings: readonly GerbilCompilerFinding[];
  readonly passDag: IrPassDagAuditReport;
  readonly reportSHA256: string;
}

/**
 * Strip Scheme/Gerbil line comments (`;...`), nested block comments (`#|...|#`),
 * and string literals (`"..."`) while preserving exact newline line numbers.
 */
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

/**
 * M1 Bootstrap Noise Filter: separates generated `src/bootstrap/**` artifacts from
 * semantic compiler/core/runtime sources so Marlin ASP & LLM contexts never drown in noise.
 */
export function partitionGerbilPrFiles(paths: readonly string[]): GerbilPrFilePartition {
  const semanticCompilerFiles: string[] = [];
  const generatedBootstrapFiles: string[] = [];
  const otherFiles: string[] = [];

  for (const raw of paths) {
    const p = raw.replace(/^\/+/, '');
    if (p.startsWith('src/bootstrap/') || p.includes('/src/bootstrap/')) {
      generatedBootstrapFiles.push(p);
    } else if (
      /^(?:src\/)?gerbil\/(?:compiler|core|runtime|expander)\/.*\.ss$/.test(p) ||
      /^(?:compiler|core|runtime|expander)\/.*\.ss$/.test(p)
    ) {
      semanticCompilerFiles.push(p);
    } else {
      otherFiles.push(p);
    }
  }

  const total = paths.length;
  return Object.freeze({
    semanticCompilerFiles,
    generatedBootstrapFiles,
    otherFiles,
    bootstrapRatio: total > 0 ? generatedBootstrapFiles.length / total : 0,
  });
}

function findBalancedParenEnd(text: string, openIndex: number): number {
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

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

function parseTokenList(raw: string): string[] {
  return raw
    .trim()
    .split(/\s+/)
    .filter(t => t.length > 0);
}

/**
 * Parse and adjudicate Gerbil's `(ir-pass-sequence (...) ((pass requires: (...) produces: (...) invalidates: (...)) ...))`
 * mirroring ASCENT MR03/MR04/MR07/MR08 DAG soundness checks.
 */
export function auditIrPassSequenceDag(source: string): IrPassDagAuditReport {
  const stripped = stripSchemeCommentsAndStrings(source);
  const passes: IrPassNode[] = [];
  const seqRegex = /\(\s*ir-pass-sequence\b/g;
  let seqMatch: RegExpExecArray | null;

  while ((seqMatch = seqRegex.exec(stripped)) !== null) {
    const seqEnd = findBalancedParenEnd(stripped, seqMatch.index);
    const seqBody = stripped.slice(seqMatch.index, seqEnd);
    const headerRegex =
      /\(\s*\(\s*([A-Za-z0-9_?!-]+)\s+requires:\s*\(([^)]*)\)\s+produces:\s*\(([^)]*)\)\s+invalidates:\s*\(([^)]*)\)\s*\)/g;
    let hm: RegExpExecArray | null;
    while ((hm = headerRegex.exec(seqBody)) !== null) {
      passes.push({
        name: hm[1]!,
        line: lineNumberAt(stripped, seqMatch.index + hm.index),
        requires: parseTokenList(hm[2]!),
        produces: parseTokenList(hm[3]!),
        invalidates: parseTokenList(hm[4]!),
      });
    }
  }

  const available = new Set<string>();
  const everInvalidated = new Set<string>();
  const seenNames = new Set<string>();
  const duplicatePasses: string[] = [];
  const danglingRequires: {pass: string; token: string; line: number}[] = [];
  const consumedAfterInvalidation: {pass: string; token: string; line: number}[] = [];

  for (const p of passes) {
    if (seenNames.has(p.name)) duplicatePasses.push(p.name);
    seenNames.add(p.name);

    for (const req of p.requires) {
      if (!available.has(req)) {
        if (everInvalidated.has(req)) {
          consumedAfterInvalidation.push({pass: p.name, token: req, line: p.line});
        } else {
          danglingRequires.push({pass: p.name, token: req, line: p.line});
        }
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

  return Object.freeze({
    passesFound: passes.length,
    passes,
    danglingRequires,
    consumedAfterInvalidation,
    duplicatePasses,
    dagSound:
      danglingRequires.length === 0 &&
      consumedAfterInvalidation.length === 0 &&
      duplicatePasses.length === 0,
  });
}

const ASP_LENS_PATTERNS: ReadonlyArray<{
  readonly lens: GerbilCompilerAspLens;
  readonly pattern: RegExp;
}> = [
  {
    lens: 'unchecked-lowering-escape',
    pattern: /##unchecked-structure-(?:ref|set!)|\(\s*declare\s+\(\s*not\s+safe\s*\)\s*\)|%#struct-unchecked-|IRStructUnchecked(?:Ref|Set)|IRCallUnchecked\b/,
  },
  {
    lens: 'init-escape-boundary',
    pattern: /\bir-needs-construction-proof\?|\bir-check-lazy-storage\b|\bir-lazy-bind!|\bbinding-declaration-rebind\?|\bir-check-initializer-/,
  },
  {
    lens: 'continuation-reentry-boundary',
    pattern: /\bcall\/cc\b|\bcall-with-current-continuation\b|\bIRAbortAnnotation\b|\bir-expression-nonreturn-type\b/,
  },
  {
    lens: 'cross-module-ssxi-trust',
    pattern: /\bir-load-ssxi!|\bIRSSXICodec\b|\bssxi-declaration\b|\bir-finalize-metadata!|\bir-capture-procedure-code!/,
  },
  {
    lens: 'compiler-self-cert-annotation',
    pattern: /(?:^|[\s('])@(?:unsafe|effect|type-assert|lazy-init)\b/,
  },
  {
    lens: 'debug-only-admission-guard',
    pattern: /\(\s*with-debug\b/,
  },
];

export function extractGerbilCompilerAspLenses(
  file: string,
  source: string,
): readonly GerbilAspLensHit[] {
  const stripped = stripSchemeCommentsAndStrings(source);
  const lines = stripped.split(/\r?\n/);
  const hits: GerbilAspLensHit[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (!line.trim()) continue;
    for (const spec of ASP_LENS_PATTERNS) {
      if (spec.pattern.test(line)) {
        hits.push({
          file,
          line: i + 1,
          lens: spec.lens,
          snippet: line.trim().slice(0, 120),
        });
      }
    }
  }
  return hits;
}

/**
 * Audit a collection of Gerbil compiler source files (`{file, source}`) against
 * DE's `compiler-soundness` static rules, ASP lenses, and `ir-pass-sequence` DAG checks.
 */
export function auditGerbilCompilerSources(
  files: ReadonlyArray<{readonly file: string; readonly source: string}>,
): GerbilCompilerAuditReport {
  const lensHits: GerbilAspLensHit[] = [];
  const findings: GerbilCompilerFinding[] = [];
  let passDag: IrPassDagAuditReport = {
    passesFound: 0,
    passes: [],
    danglingRequires: [],
    consumedAfterInvalidation: [],
    duplicatePasses: [],
    dagSound: true,
  };

  for (const entry of files) {
    const {file, source} = entry;
    lensHits.push(...extractGerbilCompilerAspLenses(file, source));
    const stripped = stripSchemeCommentsAndStrings(source);

    // 1. Pass-DAG audit whenever `ir-pass-sequence` appears
    if (/\(\s*ir-pass-sequence\b/.test(stripped)) {
      const dag = auditIrPassSequenceDag(source);
      if (dag.passesFound > 0) passDag = dag;
      for (const d of dag.danglingRequires) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-SSXI-EPOCH-DRIFT',
          severity: 'critical',
          file,
          line: d.line,
          snippet: `pass=${d.pass} missing-requires=${d.token}`,
          detail: `Compiler pass '${d.pass}' requires unproduced fact '${d.token}' in ir-pass-sequence.`,
        });
      }
      for (const inv of dag.consumedAfterInvalidation) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-SSXI-EPOCH-DRIFT',
          severity: 'critical',
          file,
          line: inv.line,
          snippet: `pass=${inv.pass} stale-requires=${inv.token}`,
          detail: `Compiler pass '${inv.pass}' consumes '${inv.token}' after an earlier pass invalidated it.`,
        });
      }
    }

    // 2. COMP-P1-DEBUG-ONLY-ADMISSION-MASK: source admission error inside removable `with-debug`
    const wdRegex = /\(\s*with-debug\b/g;
    let wdMatch: RegExpExecArray | null;
    while ((wdMatch = wdRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, wdMatch.index);
      const block = stripped.slice(wdMatch.index, end);
      if (/\braise-(?:compile|syntax)-error\b/.test(block)) {
        findings.push({
          ruleId: 'COMP-P1-DEBUG-ONLY-ADMISSION-MASK',
          severity: 'high',
          file,
          line: lineNumberAt(stripped, wdMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: 'Required compiler/syntax admission error is wrapped inside removable `with-debug`; disabling debug masks invalid source.',
        });
      }
    }

    // 3. COMP-P4-COMPILER-ESCAPE-HATCH: silent `with-catch` returning `#f` without re-raising
    // inside compiler analysis/optimization passes (epistemic collapse).
    const wcRegex = /\(\s*with-catch\b/g;
    let wcMatch: RegExpExecArray | null;
    while ((wcMatch = wcRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, wcMatch.index);
      const block = stripped.slice(wcMatch.index, end);
      if (/\(\s*lambda\s*\([^)]*\)\s*#f\s*\)/.test(block) || /\bfalse\b/.test(block.slice(0, 48))) {
        findings.push({
          ruleId: 'COMP-P4-COMPILER-ESCAPE-HATCH',
          severity: 'high',
          file,
          line: lineNumberAt(stripped, wcMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: 'Compiler `with-catch` swallows exception into `#f` fallback instead of failing closed or invalidating session.',
        });
      }
    }

    // 4. COMP-P2-GERBIL-INTRINSIC-IDENTITY-CONFUSION: bare emitted runtime-name comparison
    // (`ir-state-runtime-name` or `ir-binding-name`) matched against builtin tables/symbols
    // without verifying admitted binding identity (IRRuntimeBinding? / extern / descriptor eq?).
    const bareNameRegex = /\(\s*(?:eq\?|memq|hash-get)\s+(?:\(\s*ir-state-runtime-name\b|\(\s*ir-binding-name\b|ir-call-(?:inline|lowering)-rules\s+name\b)/g;
    let bnMatch: RegExpExecArray | null;
    while ((bnMatch = bareNameRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, bnMatch.index);
      const block = stripped.slice(bnMatch.index, end);
      const windowEnd = Math.min(stripped.length, end + 180);
      const nearby = stripped.slice(Math.max(0, bnMatch.index - 120), windowEnd);
      const hasIdentityGuard =
        /\bIRRuntimeBinding\?|\bextern-binding\?|\bir-env-resolve-type\b|\binline-helpers\.ref\b/.test(nearby) &&
        !/\(\s*if\s+\(\s*or\s+\(\s*hash-get\s+ir-call-inline-rules\s+name\b/.test(nearby);
      if (!hasIdentityGuard) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-INTRINSIC-IDENTITY-CONFUSION',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, bnMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: 'Bare emitted runtime-name match without admitted binding/descriptor identity guard can hijack `namespace: #f` user definitions.',
        });
      }
    }

    // 5. COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS:
    // (a) `(let (off (class-slot-offset ...)) (##unchecked-structure-(ref|set!) ... off ...))` without checking `off` non-#f
    // (b) `(unchecked-slot-(ref|set!) obj field)` passing numeric `field` to symbol-keyed `unchecked-slot-*`
    const offRegex = /\(\s*let\s*\(\s*([A-Za-z0-9_?!-]+)\s*\(\s*class-slot-offset\b/g;
    let offMatch: RegExpExecArray | null;
    while ((offMatch = offRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, offMatch.index);
      const block = stripped.slice(offMatch.index, end);
      const offVar = offMatch[1]!;
      const usesUnchecked = /##unchecked-structure-(?:ref|set!)\b/.test(block);
      const checksOff = new RegExp(`\\(\\s*(?:if|when|unless|and|cond)\\s+(?:\\(\\s*not\\s+)?${offVar}\\b`).test(block);
      if (usesUnchecked && !checksOff) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, offMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: `Nullable \`class-slot-offset\` binding '${offVar}' flows directly into unchecked structure access without non-#f guard (OOB/SIGBUS).`,
        });
      }
    }

    const fieldSlotRegex = /\(\s*unchecked-slot-(?:ref|set!)\s+[^\s()]+\s+field\b/g;
    let fsMatch: RegExpExecArray | null;
    while ((fsMatch = fieldSlotRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, fsMatch.index);
      const block = stripped.slice(fsMatch.index, end);
      findings.push({
        ruleId: 'COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS',
        severity: 'critical',
        file,
        line: lineNumberAt(stripped, fsMatch.index),
        snippet: block.replace(/\s+/g, ' ').slice(0, 120),
        detail: 'Numeric `field` offset passed to symbol-keyed `unchecked-slot-ref/set!` instead of `unchecked-field-ref/set!` (SIGSEGV in symbolic-hash).',
      });
    }

    // (c) Reflective MOP mutators (`slot-set!`, `object-fill!`, `___struct-instance-init!`, `___class-instance-init!`)
    // performing unchecked field/structure mutation without enforcing slot contract or write-policy guards.
    const reflMutRegex = /\(\s*def\s+\(\s*(slot-set!|object-fill!|___struct-instance-init!|___class-instance-init!)(?=[\s)])/g;
    let rmMatch: RegExpExecArray | null;
    while ((rmMatch = reflMutRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, rmMatch.index);
      const block = stripped.slice(rmMatch.index, end);
      const mutName = rmMatch[1]!;
      const writesUnchecked = /(?:unchecked-field-set!|##unchecked-structure-set!)(?=[\s)])/.test(block);
      const hasContractGuard = /(?:slot-contract|slot-validator|slot-write-policy|const-slot|slot-mutator|check-slot-write|class-type-typed\?|class-type-sealed\?)\b/.test(block);
      if (writesUnchecked && !hasContractGuard) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, rmMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: `Reflective MOP mutator \`${mutName}\` performs unchecked structure mutation without enforcing slot write-policy or type contracts (breaks typed -O1 soundness).`,
        });
      }
    }

    // 6. COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS: unchecked `##make-structure` without size lower-bound check
    const allocRegex = /\(\s*def\s+\(\s*make-object\b/g;
    let alMatch: RegExpExecArray | null;
    while ((alMatch = allocRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, alMatch.index);
      const block = stripped.slice(alMatch.index, end);
      if (/##make-structure\b/.test(block) && !/(?:##fx<|fx<|<|##fx>=|fx>=|>=)\s/.test(block)) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, alMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: '`make-object` invokes unchecked `##make-structure` without validating size lower bound against class layout (SIGBUS/OOB).',
        });
      }
    }

    // 7. COMP-P2-GERBIL-INIT-ESCAPE (custom-constructor annotation): expander emitting non-nullable `(@type ...)`
    // on dotted slot reads using only `!class-slot-nullable?` without checking `constructor-method`/`metaclass`.
    const slotTypeAnnRegex = /\(\s*if\s+\(\s*!class-slot-nullable\?\s+type\s+part\s*\)/g;
    let staMatch: RegExpExecArray | null;
    while ((staMatch = slotTypeAnnRegex.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, staMatch.index);
      const nearby = stripped.slice(Math.max(0, staMatch.index - 120), Math.min(stripped.length, end + 180));
      if (/@type\b/.test(nearby) && !/!class-type-constructor-method|!class-type-metaclass/.test(nearby)) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-INIT-ESCAPE',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, staMatch.index),
          snippet: stripped.slice(staMatch.index, end).replace(/\s+/g, ' ').slice(0, 120),
          detail: 'Dotted slot-read `(@type ...)` checks `!class-slot-nullable?` without widening custom `constructor:`/`metaclass:` classes lacking construction proofs (-O1 SIGSEGV).',
        });
      }
    }

    // 8. COMP-P2-GERBIL-INIT-ESCAPE (protected initializer rebind): `bind-class-initializer!` skipping
    // declaration identity check when `(car declaration)` is `#f` on a protected initializer.
    const protRebindRegex = /\(\s*when\s+\(\s*and\s+\(\s*car\s+declaration\s*\)\s+\(\s*car\s+original\s*\)/g;
    let prMatch: RegExpExecArray | null;
    while ((prMatch = protRebindRegex.exec(stripped)) !== null) {
      const nearby = stripped.slice(Math.max(0, prMatch.index - 240), Math.min(stripped.length, prMatch.index + 240));
      if (!/\(\s*not\s+\(\s*car\s+declaration\s*\)\s*\)/.test(nearby)) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-INIT-ESCAPE',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, prMatch.index),
          snippet: stripped.slice(prMatch.index, Math.min(stripped.length, prMatch.index + 120)).replace(/\s+/g, ' '),
          detail: 'Protected constructor rebind check skips `(not (car declaration))`, allowing unverified `#f` identity to replace compiled `const:`/typed initializers.',
        });
      }
    }

    // 9. COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS (pre-check specializer erasure): method specializer lowering
    // reflective `slot-set!` / `unchecked-slot-set!` into raw `%#struct-unchecked-set!`.
    const specWriteRegex = /\(\s*memq\s+name\s+'\(\s*[^)]*(?:slot-set!|unchecked-slot-set!)(?=[\s)])[^)]*\)\s*\)/g;
    let swMatch: RegExpExecArray | null;
    while ((swMatch = specWriteRegex.exec(stripped)) !== null) {
      if (/%#struct-unchecked-set!(?=[\s)])/.test(stripped)) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-REFLECTIVE-SLOT-BYPASS',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, swMatch.index),
          snippet: swMatch[0].replace(/\s+/g, ' ').slice(0, 120),
          detail: 'Method specializer matches reflective `slot-set!`/`unchecked-slot-set!` for raw `%#struct-unchecked-set!` lowering prior to reference/contract access checks.',
        });
      }
    }

    // 10. COMP-P2-GERBIL-UNCHECKED-LOWERING (unsafe container resize & cast): `(declare (not safe))` container
    // resize zero-growth fixed-point `(fxquotient (fx* 3 len) 2)` and bogus `:fixnum` casts
    // on pair elements extracted from generic `:vector` containers.
    if (/\(\s*declare\s+\(\s*not\s+safe\s*\)\s*\)/.test(stripped)) {
      const resizeRegex = /\(\s*fxquotient\s+\(\s*fx\*\s+3\s+[A-Za-z0-9_?!-]+\s*\)\s+2\s*\)/g;
      let rzMatch: RegExpExecArray | null;
      while ((rzMatch = resizeRegex.exec(stripped)) !== null) {
        const nearby = stripped.slice(Math.max(0, rzMatch.index - 80), Math.min(stripped.length, rzMatch.index + 120));
        if (!/\bfxmax\b/.test(nearby)) {
          findings.push({
            ruleId: 'COMP-P2-GERBIL-UNCHECKED-LOWERING',
            severity: 'critical',
            file,
            line: lineNumberAt(stripped, rzMatch.index),
            snippet: rzMatch[0],
            detail: 'Unchecked `(declare (not safe))` resize `(fxquotient (fx* 3 len) 2)` stalls at `len=1` (zero growth -> heap OOB / SIGSEGV) and risks fixnum multiplication overflow.',
          });
        }
      }
      const defHeadRegex = /\(\s*def\s+\(\s*([A-Za-z0-9_?!-]+)\s+/g;
      let defMatch: RegExpExecArray | null;
      while ((defMatch = defHeadRegex.exec(stripped)) !== null) {
        const end = findBalancedParenEnd(stripped, defMatch.index);
        const block = stripped.slice(defMatch.index, end);
        const fnName = defMatch[1]!;
        if (
          /=>\s*:fixnum(?=[\s)])/.test(block) &&
          /\(\s*:-\s*\(\s*(?:car|cdr)\s+\(\s*vector-ref\b/.test(block)
        ) {
          findings.push({
            ruleId: 'COMP-P2-GERBIL-UNCHECKED-LOWERING',
            severity: 'critical',
            file,
            line: lineNumberAt(stripped, defMatch.index),
            snippet: block.replace(/\s+/g, ' ').slice(0, 120),
            detail: `Generic container helper \`${fnName}\` forces \`=> :fixnum\` on a pair element from \`vector-ref\`, causing -O1 flonum comparison inversion and wrong predicate constant-folding.`,
          });
        }
      }
    }

    // 11. API-P1-NEGATIVE-CACHE-DIAGNOSTIC-LOSS: opaque `#!void` negative prototype
    // cache hit forwarding bare `#f` to `do-instance` instead of preserving missing-method diagnostics.
    if (/__prototype-table-set![\s\S]*?#!void/.test(stripped)) {
      const negHitRegex = /\(\s*if\s+\(\s*void\?\s+([A-Za-z0-9_?!-]+)\s*\)\s*\(\s*do-instance\s+[^\s()]+\s+#f\b/g;
      let nhMatch: RegExpExecArray | null;
      while ((nhMatch = negHitRegex.exec(stripped)) !== null) {
        const end = findBalancedParenEnd(stripped, nhMatch.index);
        const block = stripped.slice(nhMatch.index, end);
        findings.push({
          ruleId: 'API-P1-NEGATIVE-CACHE-DIAGNOSTIC-LOSS',
          severity: 'medium',
          file,
          line: lineNumberAt(stripped, nhMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: 'Negative prototype cache stores bare `#!void` and routes cached hits to `(do-instance descriptor #f obj)`, silently discarding the missing-method diagnostic emitted on the first failed `cast`.',
        });
      }
    }

    // 12. COMP-P2-GERBIL-UNCHECKED-LOWERING (SSXI sentinel return metadata):
    // Non-nullable SSXI return declarations on R5RS/R7RS primitives that can return `#f` or `#!eof`.
    const sentinelSsxiPrimitives: ReadonlyArray<{readonly name: string; readonly badRet: string; readonly sentinel: string}> = [
      {name: 'string->number', badRet: 'number::t', sentinel: '#f'},
      {name: 'digit-value', badRet: 'fixnum::t', sentinel: '#f'},
      {name: 'get-environment-variable', badRet: 'string::t', sentinel: '#f'},
      {name: 'read-bytevector', badRet: 'u8vector::t', sentinel: '#!eof'},
      {name: 'read-bytevector!', badRet: 'fixnum::t', sentinel: '#!eof'},
      {name: 'read-string', badRet: 'string::t', sentinel: '#!eof'},
    ];
    if (file.endsWith('.ssxi.ss') || /\(\s*(?:string->number|get-environment-variable|digit-value|read-bytevector!?|read-string)\s+[\[(]/.test(stripped)) {
      for (const spec of sentinelSsxiPrimitives) {
        const escapedName = spec.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const escapedRet = spec.badRet.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const entryRe = new RegExp(`\\(\\s*${escapedName}(?=[\\s\\[(])`, 'g');
        let em: RegExpExecArray | null;
        while ((em = entryRe.exec(stripped)) !== null) {
          const end = findBalancedParenEnd(stripped, em.index);
          const block = stripped.slice(em.index, end);
          // Match a clause `((arg ...) <badRet> ...)` or single signature `(name (arg ...) <badRet> ...)`
          const badClauseRe = new RegExp(`\\)\\s+${escapedRet}(?=[\\s)\\]])`);
          if (badClauseRe.test(block) && !new RegExp(`\\(\\s*nullable\\s+${escapedRet}\\s*\\)`).test(block)) {
            findings.push({
              ruleId: 'COMP-P2-GERBIL-UNCHECKED-LOWERING',
              severity: 'high',
              file,
              line: lineNumberAt(stripped, em.index),
              snippet: block.replace(/\s+/g, ' ').slice(0, 120),
              detail: `SSXI builtin \`${spec.name}\` declares non-nullable \`${spec.badRet}\` despite returning \`${spec.sentinel}\`, causing unsound \`-O1\` predicate constant-folding.`,
            });
          }
        }
      }
    }

    // 13. COMP-P2-GERBIL-UNCHECKED-LOWERING (nested method registration invalidation):
    // Top-level-only `ir-collect-module-methods` using `default: ignore`, dropping nested
    // `bind-method!` / `bind-class-initializer!` inside `let`/`when`/`def` so `-O1`
    // devirtualizes constructors to stale initializers.
    const modMethodsRe = /\(\s*defir-visitor\s+\(\s*ir-collect-module-methods\b/g;
    let mmMatch: RegExpExecArray | null;
    while ((mmMatch = modMethodsRe.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, mmMatch.index);
      const block = stripped.slice(mmMatch.index, end);
      if (
        /\bdefault:\s+ignore\b/.test(block) &&
        /\bbind-method!/.test(block) &&
        !/\(\s*\(\s*(?:IRIf|IRBindingForm|IRLambda)\b/.test(block)
      ) {
        findings.push({
          ruleId: 'COMP-P2-GERBIL-UNCHECKED-LOWERING',
          severity: 'critical',
          file,
          line: lineNumberAt(stripped, mmMatch.index),
          snippet: block.replace(/\s+/g, ' ').slice(0, 120),
          detail: '`ir-collect-module-methods` uses `default: ignore` without invalidating nested `bind-method!`/`bind-class-initializer!` inside `let`/`when`/`def`, causing `-O1` stale constructor devirtualization.',
        });
      }
    }
  }

  // 14. COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS (dual system class catalog coherence):
  // Cross-file split-brain system class catalog (`defsystem-class-info` vs `system-class-catalog`) with conflicting predicates.
  const legacyCatalog = new Map<string, {file: string; line: number; descriptor: string; predicate: string}>();
  const typedCatalog = new Map<string, {file: string; line: number; descriptor: string; predicate: string}>();
  for (const entry of files) {
    const stripped = stripSchemeCommentsAndStrings(entry.source);
    const legacyRe = /\(\s*defsystem-class-info\s+(:[A-Za-z0-9_-]+)\s+([^\s()]+::t)\s+\([^)]*\)\s+([^\s()]+)\s*\)/g;
    let lm: RegExpExecArray | null;
    while ((lm = legacyRe.exec(stripped)) !== null) {
      legacyCatalog.set(lm[1]!, {
        file: entry.file,
        line: lineNumberAt(stripped, lm.index),
        descriptor: lm[2]!,
        predicate: lm[3]!,
      });
    }
    const sysBlockRe = /\(\s*defsystem-types\s+system-class-catalog\b/g;
    let sbm: RegExpExecArray | null;
    while ((sbm = sysBlockRe.exec(stripped)) !== null) {
      const end = findBalancedParenEnd(stripped, sbm.index);
      const block = stripped.slice(sbm.index, end);
      const typedRe = /\(\s*(:[A-Za-z0-9_-]+)\s+([^\s()]+::t)\s+([^\s()]+)\s+\([^)]*\)\s*\)/g;
      let tm: RegExpExecArray | null;
      while ((tm = typedRe.exec(block)) !== null) {
        typedCatalog.set(tm[1]!, {
          file: entry.file,
          line: lineNumberAt(stripped, sbm.index + tm.index),
          descriptor: tm[2]!,
          predicate: tm[3]!,
        });
      }
    }
  }
  for (const [id, legacy] of legacyCatalog.entries()) {
    const typed = typedCatalog.get(id);
    if (typed && legacy.descriptor === typed.descriptor && legacy.predicate !== typed.predicate) {
      findings.push({
        ruleId: 'COMP-P2-GERBIL-PAIRED-LOWERING-BYPASS',
        severity: 'high',
        file: legacy.file,
        line: legacy.line,
        snippet: `${id} (${legacy.descriptor}): legacy=${legacy.predicate} vs system-catalog=${typed.predicate}`,
        detail: `Split-brain system class catalog for \`${id}\`: legacy \`defsystem-class-info\` checks \`${legacy.predicate}\` while \`${typed.file}:${typed.line}\` binds \`${typed.predicate}\` (enables -O1 predicate folding contradiction or #!unbound crash).`,
      });
    }
  }

  const activeLenses = Array.from(new Set(lensHits.map(h => h.lens))).sort() as GerbilCompilerAspLens[];
  const core = {
    fileCount: files.length,
    lensHits,
    activeLenses,
    findings,
    passDag,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');
  return Object.freeze({...core, reportSHA256});
}
