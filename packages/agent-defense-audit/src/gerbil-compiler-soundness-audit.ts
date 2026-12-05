// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Typed Gerbil Compiler Soundness, ASP Lens (`semantic-open-edb.v1`), and
 * `ir-pass-sequence` DAG Static Auditor (ADR 10.225) — thin CLI facade.
 *
 * ZERO embedded rule patterns: every lens, anchor, predicate, and structural
 * detector is declared once in `catalog/rule-id-contract.org`
 * (`#+begin_src json :static-detector`, schema `de.static-detector.v1`) and is
 * evaluated identically by the DE Scheme engine consumed by lambda-aitia
 * (`library/org-contracts/static-detector-engine.ss`).
 */

import {createHash} from 'node:crypto';
import {
  adjudicatePassDag,
  collectPassSequence,
  loadDefaultStaticDetectorCatalog,
  runStaticDetectors,
  stripSchemeCommentsAndStrings,
  type PassNode,
  type StaticDetectorCatalog,
} from './static-detector-catalog.ts';

export {stripSchemeCommentsAndStrings} from './static-detector-catalog.ts';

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
  readonly detectorId: string;
  readonly severity: 'critical' | 'high' | 'medium';
  readonly file: string;
  readonly line: number;
  readonly snippet: string;
  readonly detail: string;
}

export type IrPassNode = PassNode;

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

/** Subdomains whose catalog detectors this compiler-soundness facade evaluates. */
export const GERBIL_COMPILER_AUDIT_SUBDOMAINS: readonly string[] = ['compiler-soundness', 'api-contracts'];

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

function passDagDetector(catalog: StaticDetectorCatalog) {
  const det = catalog.detectors.find(d => d.kind === 'pass-sequence-dag');
  if (!det) throw new Error('catalog declares no pass-sequence-dag detector');
  return det;
}

/** Adjudicate `ir-pass-sequence` DAG soundness using the catalog-declared pass grammar. */
export function auditIrPassSequenceDag(
  source: string,
  catalog: StaticDetectorCatalog = loadDefaultStaticDetectorCatalog(),
): IrPassDagAuditReport {
  const passes = collectPassSequence(passDagDetector(catalog), stripSchemeCommentsAndStrings(source));
  const dag = adjudicatePassDag(passes);
  return Object.freeze({
    passesFound: passes.length,
    passes,
    ...dag,
    dagSound: dag.danglingRequires.length === 0 && dag.consumedAfterInvalidation.length === 0 && dag.duplicatePasses.length === 0,
  });
}

export function extractGerbilCompilerAspLenses(
  file: string,
  source: string,
  catalog: StaticDetectorCatalog = loadDefaultStaticDetectorCatalog(),
): readonly GerbilAspLensHit[] {
  return runStaticDetectors([{file, source}], {...catalog, detectors: []}, GERBIL_COMPILER_AUDIT_SUBDOMAINS)
    .lensHits as GerbilAspLensHit[];
}

/**
 * Audit Gerbil compiler source files (`{file, source}`) against the DE catalog's
 * `compiler-soundness` / `api-contracts` static detectors, ASP lenses, and pass-DAG checks.
 */
export function auditGerbilCompilerSources(
  files: ReadonlyArray<{readonly file: string; readonly source: string}>,
  catalog: StaticDetectorCatalog = loadDefaultStaticDetectorCatalog(),
): GerbilCompilerAuditReport {
  const {findings, lensHits} = runStaticDetectors(files, catalog, GERBIL_COMPILER_AUDIT_SUBDOMAINS);
  let passDag: IrPassDagAuditReport = {
    passesFound: 0, passes: [], danglingRequires: [], consumedAfterInvalidation: [], duplicatePasses: [], dagSound: true,
  };
  for (const f of files) {
    const dag = auditIrPassSequenceDag(f.source, catalog);
    if (dag.passesFound > 0) passDag = dag;
  }
  const activeLenses = Array.from(new Set(lensHits.map(h => h.lens))).sort() as GerbilCompilerAspLens[];
  const core = {
    fileCount: files.length,
    lensHits: lensHits as GerbilAspLensHit[],
    activeLenses,
    findings: findings as GerbilCompilerFinding[],
    passDag,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');
  return Object.freeze({...core, reportSHA256});
}
