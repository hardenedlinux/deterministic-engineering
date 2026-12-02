// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Pure ASP (`agent-semantic-protocols`) Open-EDB Finding Contract.
 *
 * Ownership Boundary (`10.148` / `10.219` / `adaptive-hunting.sysml`):
 *   - Source-code AST parsing and semantic extraction belong exclusively to
 *     ASP language providers (`agent-semantic-protocols`) and Marlin's
 *     `OpenEdbReviewSummary` (`semantic-open-edb.v1`).
 *   - Deterministic Engineering (Library) NEVER hand-rolls TypeScript AST
 *     lexers/parsers; it consumes structured ASP Open-EDB signals and
 *     adjudicates them against DE's Scheme/ASCENT governance rules.
 */

export type HallucinationClass =
  | 'silent-fallback'
  | 'floor-weakening'
  | 'redundant-defensive-glue'
  | 'fabricated-evidence';

export interface AstAuditFinding {
  hallucinationClass: HallucinationClass;
  rule: string;
  line: number;
  column: number;
  detail: string;
}

export interface TsAgentAuditReport {
  fileName: string;
  passed: boolean;
  findings: AstAuditFinding[];
  countsByClass: Record<HallucinationClass, number>;
}

/**
 * 1-to-1 wire schema with `marlin-agent-core`'s `OpenEdbSignalEvidence`
 * (`crates/marlin-agent-tooling/src/aitia_review_tool/open_edb.rs`).
 */
export interface AspOpenEdbSignalEvidence {
  readonly signal: string;
  readonly file: string;
  readonly line: number;
  readonly symbol: string;
  readonly detail: string;
}

/**
 * 1-to-1 wire schema with `marlin-agent-core`'s `OpenEdbReviewSummary`
 * (`semantic-open-edb.v1`).
 */
export interface AspOpenEdbReviewSummary {
  readonly schema: string;
  readonly generationDigest?: string;
  readonly scannedFiles?: number;
  readonly scannedEntities?: number;
  readonly scannedEdges?: number;
  readonly signals: readonly string[];
  readonly evidence: readonly AspOpenEdbSignalEvidence[];
}

interface AspSignalMapping {
  readonly hallucinationClass: HallucinationClass;
  readonly rule: string;
}

const ASP_SIGNAL_TO_G2_FINDING: Record<string, AspSignalMapping> = {
  'defensive-swallow-candidate': {
    hallucinationClass: 'silent-fallback',
    rule: 'asp-defensive-swallow-candidate',
  },
  'dirty-string-template-concat': {
    hallucinationClass: 'redundant-defensive-glue',
    rule: 'asp-dirty-string-template-concat',
  },
  'floor-weakening': {
    hallucinationClass: 'floor-weakening',
    rule: 'asp-floor-weakening',
  },
  'fabricated-evidence': {
    hallucinationClass: 'fabricated-evidence',
    rule: 'asp-fabricated-evidence',
  },
};

export function buildAuditReportFromFindings(
  fileName: string,
  findings: readonly AstAuditFinding[],
): TsAgentAuditReport {
  const countsByClass: Record<HallucinationClass, number> = {
    'silent-fallback': 0,
    'floor-weakening': 0,
    'redundant-defensive-glue': 0,
    'fabricated-evidence': 0,
  };
  const copied = findings.map(f => ({...f}));
  for (const f of copied) {
    countsByClass[f.hallucinationClass]++;
  }
  return {
    fileName,
    passed: copied.length === 0,
    findings: copied,
    countsByClass,
  };
}

/**
 * Convert structured ASP `semantic-open-edb.v1` evidence emitted by Marlin/ASP
 * into canonical G2 `TsAgentAuditReport` records without performing any local
 * TypeScript lexing or AST parsing.
 */
export function evaluateAspOpenEdbSummary(
  summary: AspOpenEdbReviewSummary,
  filterFile?: string,
): TsAgentAuditReport[] {
  const byFile = new Map<string, AstAuditFinding[]>();

  for (const ev of summary.evidence) {
    if (filterFile && ev.file !== filterFile) continue;
    if (!Object.prototype.hasOwnProperty.call(ASP_SIGNAL_TO_G2_FINDING, ev.signal)) {
      continue;
    }
    const mapping = ASP_SIGNAL_TO_G2_FINDING[ev.signal]!;
    const line = Number.isSafeInteger(ev.line) && ev.line >= 1 ? ev.line : 1;
    const list = byFile.get(ev.file) ?? [];
    list.push({
      hallucinationClass: mapping.hallucinationClass,
      rule: mapping.rule,
      line,
      column: 1,
      detail: `${ev.symbol ? `[${ev.symbol}] ` : ''}${ev.detail}`,
    });
    byFile.set(ev.file, list);
  }

  // Also fail closed when a G2 signal is asserted at summary level with no evidence row.
  if (byFile.size === 0) {
    const fallbackFindings: AstAuditFinding[] = [];
    for (const sig of summary.signals) {
      if (!Object.prototype.hasOwnProperty.call(ASP_SIGNAL_TO_G2_FINDING, sig)) continue;
      const mapping = ASP_SIGNAL_TO_G2_FINDING[sig]!;
      fallbackFindings.push({
        hallucinationClass: mapping.hallucinationClass,
        rule: mapping.rule,
        line: 1,
        column: 1,
        detail: `ASP Open-EDB reported G2 signal '${sig}'`,
      });
    }
    if (fallbackFindings.length > 0) {
      return [buildAuditReportFromFindings(filterFile ?? '<asp-open-edb>', fallbackFindings)];
    }
  }

  return [...byFile.entries()].map(([file, findings]) =>
    buildAuditReportFromFindings(file, findings),
  );
}
