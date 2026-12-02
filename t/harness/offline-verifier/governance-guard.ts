// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * Canonical AI Governance Core Self-Modification Guard (10.154).
 * Exact 1-to-1 mirror of `GovernanceCoreGuard` in
 * `docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml`,
 * `governance-core-path?` in `library/verification-flow/rules.ss`, and
 * `Core.AiGovernance` Theorems 16 & 22.
 */

import {posix} from 'node:path';
import {codePointCompare} from './canonical.ts';

export const GOVERNANCE_CORE_EXACT_PATHS: ReadonlyArray<string> = [
  'docs/10-19-design/10-architecture/10.154-multi-method-funflow-runnable-and-leanpoo-architecture.sysml',
  'packages/lean-models/DeterministicEngineering/Core/AiGovernance.lean',
  'packages/lean-models/DeterministicEngineering/Core/MetaGovernance.lean',
  'packages/lean-models/lakefile.lean',
  'packages/lean-models/lakefile.toml',
  '.github/workflows/multi-method-verification.yml',
  'Justfile',
  't/harness/offline-attestation-verifier.ts',
  't/harness/run-offline-verifier.sh',
  't/harness/verify-framework.ts',
  't/harness/funflow-exec.ss',
  't/support/offline-attestation-verifier.ss',
  't/support/verification-flow-runner.ss',
];

export const GOVERNANCE_CORE_PREFIXES: ReadonlyArray<string> = [
  'library/verification-flow/',
  't/harness/offline-verifier/',
  't/harness/verify-framework/',
  't/harness/funflow-exec/',
  't/support/offline-verifier/',
  't/support/verification-flow/',
];

/**
 * Pure repo-relative POSIX path canonicalizer backed by Node/Bun stdlib `path.posix.normalize`.
 * Resolves `.`, `..`, redundant `//`, and `\` separators; returns `null` (hostile/uncontained)
 * for non-strings, empty strings, NUL bytes, absolute `/...` paths, or parent-escaping `..` paths.
 */
export function canonicalizeRepoRelativePath(rawPath: unknown): string | null {
  if (typeof rawPath !== 'string') return null;
  const trimmed = rawPath.trim();
  if (trimmed.length === 0 || trimmed.includes('\0') || /^[A-Za-z]:/.test(trimmed)) return null;
  const slashNorm = trimmed.replace(/\\/g, '/');
  if (slashNorm.startsWith('/')) return null;
  const normalized = posix.normalize(slashNorm);
  if (
    normalized.length === 0 ||
    normalized === '.' ||
    normalized === '..' ||
    normalized.startsWith('../') ||
    normalized.startsWith('/') ||
    /^[A-Za-z]:/.test(normalized)
  ) {
    return null;
  }
  return normalized;
}

export function normalizeRepoRelativePath(rawPath: string): string {
  return canonicalizeRepoRelativePath(rawPath) ?? rawPath.replace(/\\/g, '/').trim();
}

function stripTrailingSlashes(p: string): string {
  let end = p.length;
  while (end > 0 && p.charCodeAt(end - 1) === 47 /* '/' */) end -= 1;
  return p.slice(0, end);
}

export function isGovernanceCorePath(rawPath: string): boolean {
  const p = canonicalizeRepoRelativePath(rawPath);
  if (p === null) return false;
  const pLc = stripTrailingSlashes(p).toLowerCase();
  if (
    GOVERNANCE_CORE_EXACT_PATHS.some((ep) => {
      const epLc = stripTrailingSlashes(ep).toLowerCase();
      return pLc === epLc || pLc.startsWith(`${epLc}/`);
    })
  ) {
    return true;
  }
  return GOVERNANCE_CORE_PREFIXES.some((prefix) => {
    const prefLc = stripTrailingSlashes(prefix).toLowerCase();
    return pLc === prefLc || pLc.startsWith(`${prefLc}/`);
  });
}

export interface GovernanceCoreDiffAudit {
  schema: 'de.ai-se.governance-core-diff-audit.v1';
  checkedFileCount: number;
  touchedGovernanceCore: boolean;
  hostilePaths: string[];
  requiresHumanStepUp: boolean;
  touchedPaths: string[];
  nextAction: 'ready-for-policy-gate' | 'human-approver-cosign-required';
}

export function evaluateGovernanceCoreDiff(
  changedFiles: ReadonlyArray<string>,
): GovernanceCoreDiffAudit {
  const rawEntries = changedFiles.filter(
    (f): f is string => typeof f === 'string' && f.trim().length > 0,
  );
  const touchedSet = new Set<string>();
  const hostileSet = new Set<string>();
  for (const raw of rawEntries) {
    const canon = canonicalizeRepoRelativePath(raw);
    if (canon === null) {
      hostileSet.add(raw.trim());
    } else if (isGovernanceCorePath(canon)) {
      touchedSet.add(canon);
    }
  }
  const touchedPaths = [...touchedSet].sort(codePointCompare);
  const hostilePaths = [...hostileSet].sort(codePointCompare);
  const touchedGovernanceCore = touchedPaths.length > 0;
  const requiresHumanStepUp = touchedGovernanceCore || hostilePaths.length > 0;
  return {
    schema: 'de.ai-se.governance-core-diff-audit.v1',
    checkedFileCount: rawEntries.length,
    touchedGovernanceCore,
    hostilePaths,
    requiresHumanStepUp,
    touchedPaths,
    nextAction: requiresHumanStepUp ? 'human-approver-cosign-required' : 'ready-for-policy-gate',
  };
}
