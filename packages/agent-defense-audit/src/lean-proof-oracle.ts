// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Phase 24 (10.172): Live Lean 4 Proof-Carrying Oracle & Anti-Fabrication Gate.
 *
 * Bridges unbounded Lean 4 machine-checked proofs (`DurableGovernanceQuorum.lean`)
 * into our G2 / M1 proof-carrying governance boundary:
 *   1. `auditLeanSourceAntiFabrication`: rejects `sorry`, `admit`, `axiom`, `unsafe`,
 *      or `implemented_by` backdoors in `.lean` sources before trust admission.
 *   2. `parseLeanPrintAxiomsOutput`: parses Lean 4 `#print axioms` output and verifies
 *      that every audited theorem depends ONLY on Lean's standard foundational axioms
 *      (`propext`, `Classical.choice`, `Quot.sound`) with ZERO `sorryAx` or custom axioms.
 *   3. `verifyLeanModuleAxiomsLive`: runs live `lake env lean --stdin` against compiled
 *      `.olean` artifacts, failing closed as epistemic `PendingMethod` when `lake` is
 *      unavailable (never silently returning ok:true!).
 */

import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {resolve} from 'node:path';
import {ContentAddressedKvStore, sha256Digest} from './durable-merkle-store.ts';

export const STANDARD_LEAN_AXIOMS = new Set(['propext', 'Classical.choice', 'Quot.sound']);

export interface LeanSourceFinding {
  line: number;
  kind: 'sorry' | 'admit' | 'custom-axiom' | 'unsafe-escape';
  snippet: string;
}

/**
 * Strips Lean 4 nested block comments (`/- /- ... -/ -/`), line comments (`--`),
 * and string literal interiors while preserving exact line breaks (BUG-R53).
 * Prevents `def _ := "--"; sorry` and nested block comment attacks from masking code.
 */
export function stripLeanCommentsAndStringsPreservingLines(sourceText: string): string {
  let out = '';
  let i = 0;
  let blockDepth = 0;
  let inString = false;
  const n = sourceText.length;

  while (i < n) {
    const ch = sourceText[i]!;
    const next = sourceText[i + 1];

    if (blockDepth > 0) {
      if (ch === '/' && next === '-') {
        blockDepth++;
        i += 2;
      } else if (ch === '-' && next === '/') {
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
    if (ch === '/' && next === '-') {
      blockDepth = 1;
      i += 2;
      continue;
    }
    if (ch === '-' && next === '-') {
      while (i < n && sourceText[i] !== '\n') i++;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

export function auditLeanSourceAntiFabrication(sourceText: string): {
  passed: boolean;
  findings: LeanSourceFinding[];
} {
  const findings: LeanSourceFinding[] = [];
  const stripped = stripLeanCommentsAndStringsPreservingLines(sourceText);
  const lines = stripped.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const code = lines[i]!.trim();
    if (!code) continue;

    if (/\bsorry\b/.test(code)) {
      findings.push({line: i + 1, kind: 'sorry', snippet: code});
    }
    if (/(?<!\.)\badmit\b/.test(code)) {
      findings.push({line: i + 1, kind: 'admit', snippet: code});
    }
    if (/\baxiom\b/.test(code)) {
      findings.push({line: i + 1, kind: 'custom-axiom', snippet: code});
    }
    if (/\b(?:unsafe|implemented_by|native_decide)\b/.test(code) || /@\[\s*extern\b/.test(code)) {
      findings.push({line: i + 1, kind: 'unsafe-escape', snippet: code});
    }
  }

  return {passed: findings.length === 0, findings};
}

export type LeanAxiomAuditVerdict =
  | {
      kind: 'Proven';
      theoremAxioms: Record<string, string[]>;
      proofCertificateDigest: string;
    }
  | {
      kind: 'Refuted';
      reason: 'unverified-sorry-or-custom-axiom' | 'missing-theorem-axiom-report';
      offendingTheorems: Array<{theorem: string; disallowedAxioms: string[]}>;
    }
  | {kind: 'PendingMethod'; reason: 'lean-toolchain-unavailable'}
  | {kind: 'SetupDefect'; reason: string};

export function parseLeanPrintAxiomsOutput(
  stdout: string,
  expectedTheorems: readonly string[],
): LeanAxiomAuditVerdict {
  if (expectedTheorems.length === 0) {
    return {
      kind: 'Refuted',
      reason: 'missing-theorem-axiom-report',
      offendingTheorems: [{theorem: '<empty-expected-theorems>', disallowedAxioms: ['vacuous-empty-theorem-list']}],
    };
  }

  const theoremAxioms: Record<string, string[]> = {};
  const offending: Array<{theorem: string; disallowedAxioms: string[]}> = [];
  const seenNames = new Set<string>();
  // Lean 4 `#print axioms` prints exact lines:
  //   '<name>' depends on axioms: [a, b]
  //   '<name>' does not depend on any axioms
  const depLineRe = /^'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]$/;
  const zeroLineRe = /^'([^']+)'\s+does not depend on any axioms$/;

  // Lean 4's pretty-printer wraps long `#print axioms` lines onto indented continuation lines;
  // unfold indented continuations before strict per-record parsing.
  const unfolded = stdout.replace(/\r?\n[ \t]+/g, ' ');
  for (const rawLine of unfolded.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const mDep = depLineRe.exec(line);
    if (mDep) {
      const fullName = mDep[1]!;
      if (seenNames.has(fullName)) {
        offending.push({theorem: fullName, disallowedAxioms: ['duplicate-axiom-report']});
        continue;
      }
      seenNames.add(fullName);
      const rawList = mDep[2]!.trim();
      const axioms = rawList
        ? rawList
            .split(',')
            .map(s => s.trim())
            .filter(Boolean)
        : [];
      if (axioms.length === 0) {
        offending.push({theorem: fullName, disallowedAxioms: ['malformed-empty-axiom-list']});
        continue;
      }
      theoremAxioms[fullName] = axioms;
      continue;
    }
    const mZero = zeroLineRe.exec(line);
    if (mZero) {
      const fullName = mZero[1]!;
      if (seenNames.has(fullName)) {
        offending.push({theorem: fullName, disallowedAxioms: ['duplicate-axiom-report']});
        continue;
      }
      seenNames.add(fullName);
      theoremAxioms[fullName] = [];
      continue;
    }
    if (line.includes('depends on axioms:') || line.includes('does not depend on any axioms') || line.includes('sorryAx')) {
      offending.push({theorem: '<malformed-output>', disallowedAxioms: [line.slice(0, 120)]});
    }
  }

  const missing: Array<{theorem: string; disallowedAxioms: string[]}> = [];
  const reportedKeys = Object.keys(theoremAxioms);

  for (const thm of expectedTheorems) {
    const exactMatch = Object.prototype.hasOwnProperty.call(theoremAxioms, thm) ? [thm] : [];
    const matchedKeys =
      exactMatch.length > 0
        ? exactMatch
        : reportedKeys.filter(k => k.endsWith(`.${thm}`));
    if (matchedKeys.length === 0) {
      missing.push({theorem: thm, disallowedAxioms: ['missing-from-print-axioms']});
      continue;
    }
    if (matchedKeys.length > 1) {
      offending.push({theorem: thm, disallowedAxioms: ['ambiguous-theorem-suffix-match', ...matchedKeys]});
      continue;
    }
    const matchedKey = matchedKeys[0]!;
    const disallowed = theoremAxioms[matchedKey]!.filter(ax => !STANDARD_LEAN_AXIOMS.has(ax));
    if (disallowed.length > 0) {
      offending.push({theorem: matchedKey, disallowedAxioms: disallowed});
    }
  }

  if (offending.length > 0) {
    return {
      kind: 'Refuted',
      reason: 'unverified-sorry-or-custom-axiom',
      offendingTheorems: offending,
    };
  }
  if (missing.length > 0) {
    return {
      kind: 'Refuted',
      reason: 'missing-theorem-axiom-report',
      offendingTheorems: missing,
    };
  }

  return {
    kind: 'Proven',
    theoremAxioms,
    proofCertificateDigest: sha256Digest({expectedTheorems, theoremAxioms}),
  };
}

const DEFAULT_LEAN_DIR = resolve(import.meta.dir, '../../lean-models');

export function isLeanToolchainAvailable(leanDir = DEFAULT_LEAN_DIR): boolean {
  if (!existsSync(resolve(leanDir, 'lakefile.toml'))) return false;
  const probe = spawnSync('lake', ['--version'], {cwd: leanDir, encoding: 'utf8'});
  return !probe.error && probe.status === 0;
}

export function verifyLeanModuleAxiomsLive(params: {
  moduleName: string;
  namespacePrefix: string;
  expectedTheorems: readonly string[];
  kv?: ContentAddressedKvStore;
  leanDir?: string;
  lakeBinary?: string;
}): LeanAxiomAuditVerdict & {pinnedCertificateHash?: string} {
  const leanDir = params.leanDir ?? DEFAULT_LEAN_DIR;
  const lakeBin = params.lakeBinary ?? 'lake';
  if (!existsSync(resolve(leanDir, 'lakefile.toml'))) {
    return {kind: 'PendingMethod', reason: 'lean-toolchain-unavailable'};
  }

  const stdinScript = [
    `import ${params.moduleName}`,
    `open ${params.namespacePrefix}`,
    ...params.expectedTheorems.map(t => `#print axioms ${t}`),
    '',
  ].join('\n');

  const proc = spawnSync(lakeBin, ['env', 'lean', '--stdin'], {
    cwd: leanDir,
    input: stdinScript,
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
  });

  if (proc.error) {
    const code = (proc.error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return {kind: 'PendingMethod', reason: 'lean-toolchain-unavailable'};
    }
    return {kind: 'SetupDefect', reason: `lake-spawn-error: ${proc.error.message}`};
  }
  if (proc.status !== 0) {
    return {
      kind: 'SetupDefect',
      reason: `lean-exit-${proc.status}: ${(proc.stderr || proc.stdout).slice(0, 300)}`,
    };
  }

  const verdict = parseLeanPrintAxiomsOutput(proc.stdout, params.expectedTheorems);
  if (verdict.kind === 'Proven' && params.kv) {
    const pinnedCertificateHash = params.kv.putBlob(
      'lean4-unbounded-proof-certificate',
      {
        moduleName: params.moduleName,
        theoremAxioms: verdict.theoremAxioms,
        proofCertificateDigest: verdict.proofCertificateDigest,
      },
      [],
    );
    params.kv.pinHistoricalCut(pinnedCertificateHash);
    return {...verdict, pinnedCertificateHash};
  }
  return verdict;
}
